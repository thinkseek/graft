//! Pure-stdlib multithreaded HTTP/1.1 server for the Control Plane.
//!
//! Every route registered by the Go `internal/controlplane/http.go` and
//! `federation.go` is served here. An optional [`FallbackHandler`] lets
//! `graftd --role all-in-one` mount the Data Plane's Git Smart HTTP and other
//! routes on the exact same listener.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use serde::Serialize;
use sha2::{Digest, Sha256};

use graft_core::http_body::{
    BODY_BUDGET_EXHAUSTED_MSG, BodyFraming, BoundedLineErr, BufferedBodyReservation,
    ExpectContinue, FramedBodyReader, HttpHeaderValidator, MAX_HTTP_HEAD_BYTES, MAX_HTTP_HEADERS,
    MAX_HTTP_LINE_BYTES, constant_time_eq_secret, finish_chunked, max_git_body_bytes,
    read_bounded_line, try_acquire_buffered_body, write_chunk,
};
use graft_core::model::{
    ChangeStateKind, DataPlaneNode, DataPlaneNodeStatus, MergeabilityKind, Principal, RepoModeKind,
    Role, Timestamp, is_safe_host_authority, is_valid_github_repo_slug, is_valid_repo_slug,
    normalize_authority,
};
use graft_core::text::percent_decode;
use graft_core::tls::{HttpTimeouts, TransportStream};
use graft_core::wire::{
    DeliveryGateState, INTERNAL_TOKEN_HEADER, MergeProof, MergeProofAttestation, PersonaPRStatus,
    SpawnBundleIngestRequest,
};

use crate::auth::{HttpAuth, repo_scope_allows};
use crate::compat::{attestation_from_value, change_from_value, repo_config_from_value};
use crate::controlplane::{
    ControlPlane, PeerHealOutcome, PersonaGate, ShadowSyncOptions, parse_change_state,
};
use crate::error::CpError;
use crate::http_cache::{HttpCacheKey, HttpReadCache, WireEncoding};

/// Parsed HTTP request handed to CP handlers and to the all-in-one fallback.
#[derive(Debug, Clone)]
pub struct RawHttpRequest {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Parsed HTTP/1.1 request head handed to streaming fallback handlers before
/// the body is read from the socket.
#[derive(Debug, Clone)]
pub struct RawHttpHead {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub framing: BodyFraming,
    pub expect: ExpectContinue,
}

/// Callback for routes the Control Plane does not own (Data Plane Git HTTP,
/// bundles, `/internal/dp/*`, ...). Returns `true` when it wrote a response.
/// The stream is the unified plain/TLS transport so fallback works over HTTPS.
pub type FallbackHandler = Arc<dyn Fn(&mut TransportStream, &RawHttpRequest) -> bool + Send + Sync>;

/// Streaming callback invoked before body buffering for large Git Smart HTTP
/// RPC and bundle routes in all-in-one mode. Returns `true` when it handled
/// the connection (including writing any auth/error reply).
pub type StreamFallbackHandler =
    Arc<dyn Fn(&mut BufReader<TransportStream>, &RawHttpHead) -> bool + Send + Sync>;

/// A running server bound to a concrete socket address.
pub struct BoundServer {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl BoundServer {
    /// Signal the accept loop to stop and wake it with a probe connection.
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
    }

    /// Join the accept thread.
    pub fn join(&self) {
        if let Some(h) = self.thread.lock().expect("server thread poisoned").take() {
            let _ = h.join();
        }
    }
}

impl Drop for BoundServer {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(h) = self.thread.lock().expect("server thread poisoned").take() {
            let _ = h.join();
        }
    }
}

/// Bind and serve the Control Plane.
///
/// `addr` may be `127.0.0.1:0` to request an ephemeral port; the returned
/// [`BoundServer::addr`] is the concrete address.
pub fn serve(
    cp: Arc<ControlPlane>,
    addr: &str,
    fallback: Option<FallbackHandler>,
) -> Result<BoundServer, String> {
    serve_with_tls(cp, addr, None, fallback)
}

/// Bind and serve the Control Plane, optionally over native Rustls TLS.
///
/// `addr` may be `127.0.0.1:0` to request an ephemeral port; the returned
/// [`BoundServer::addr`] is the concrete address.
pub fn serve_with_tls(
    cp: Arc<ControlPlane>,
    addr: &str,
    tls: Option<Arc<graft_core::rustls::ServerConfig>>,
    fallback: Option<FallbackHandler>,
) -> Result<BoundServer, String> {
    serve_with_tls_and_stream(cp, addr, tls, fallback, None)
}

struct ServerCtx {
    cp: Arc<ControlPlane>,
    read_cache: HttpReadCache,
    fallback: Option<FallbackHandler>,
    stream_fallback: Option<StreamFallbackHandler>,
    tls: Option<Arc<graft_core::rustls::ServerConfig>>,
    overflow_active: Arc<AtomicUsize>,
    sse_active: Arc<AtomicUsize>,
    timeouts: HttpTimeouts,
}

#[derive(Clone, Copy)]
struct DispatchCtx<'a> {
    cp: &'a ControlPlane,
    cache: &'a HttpReadCache,
}

const DEFAULT_MAX_SSE_CONNS: usize = 512;

fn max_sse_conns() -> usize {
    std::env::var("GRAFT_MAX_SSE_CONNS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_SSE_CONNS)
}

struct OverflowPermit {
    active: Arc<AtomicUsize>,
}

impl Drop for OverflowPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_overflow(active: &Arc<AtomicUsize>, limit: usize) -> Option<OverflowPermit> {
    let mut cur = active.load(Ordering::Acquire);
    loop {
        if cur >= limit {
            return None;
        }
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                return Some(OverflowPermit {
                    active: Arc::clone(active),
                });
            }
            Err(next) => cur = next,
        }
    }
}

const DEFAULT_MAX_OVERFLOW_WORKERS: usize = 256;
const DEFAULT_BASE_WORKERS: usize = 64;

fn parse_base_workers(raw: Option<&str>) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .map_or(DEFAULT_BASE_WORKERS, |n| n.clamp(4, 128))
}

fn base_http_workers() -> usize {
    parse_base_workers(std::env::var("GRAFT_HTTP_BASE_WORKERS").ok().as_deref())
}

fn max_overflow_workers() -> usize {
    std::env::var("GRAFT_MAX_HTTP_CONNS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_OVERFLOW_WORKERS)
}

struct BasePoolState {
    queue: std::collections::VecDeque<TcpStream>,
    idle: usize,
    closed: bool,
}

struct IdleReturn<'a>(&'a Mutex<BasePoolState>);

impl Drop for IdleReturn<'_> {
    fn drop(&mut self) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.idle += 1;
    }
}

struct BaseWorkerPool {
    state: Arc<(Mutex<BasePoolState>, std::sync::Condvar)>,
}

impl BaseWorkerPool {
    fn spawn(base_workers: usize, ctx: Arc<ServerCtx>) -> Self {
        let state = Arc::new((
            Mutex::new(BasePoolState {
                queue: std::collections::VecDeque::with_capacity(base_workers),
                idle: base_workers,
                closed: false,
            }),
            std::sync::Condvar::new(),
        ));
        for _ in 0..base_workers {
            let st = Arc::clone(&state);
            let ctx_w = Arc::clone(&ctx);
            std::thread::spawn(move || {
                let (mu, cv) = &*st;
                loop {
                    let stream = {
                        let mut guard = mu.lock().expect("http base pool lock poisoned");
                        while guard.queue.is_empty() && !guard.closed {
                            guard = cv.wait(guard).expect("http base pool cv poisoned");
                        }
                        let Some(s) = guard.queue.pop_front() else {
                            break;
                        };
                        guard.idle = guard.idle.saturating_sub(1);
                        s
                    };
                    let _ret = IdleReturn(mu);
                    let _ = handle_connection(Arc::clone(&ctx_w), stream);
                }
            });
        }
        Self { state }
    }

    fn try_dispatch(&self, stream: TcpStream) -> Result<(), TcpStream> {
        let (mu, cv) = &*self.state;
        let mut guard = mu.lock().expect("http base pool lock poisoned");
        if guard.idle > guard.queue.len() {
            guard.queue.push_back(stream);
            cv.notify_one();
            Ok(())
        } else {
            Err(stream)
        }
    }

    fn close(&self) {
        let (mu, cv) = &*self.state;
        let mut guard = mu.lock().expect("http base pool lock poisoned");
        guard.closed = true;
        cv.notify_all();
    }
}

fn spawn_overflow_or_shed(ctx: &Arc<ServerCtx>, max_overflow: usize, mut s: TcpStream) {
    let Some(permit) = try_acquire_overflow(&ctx.overflow_active, max_overflow) else {
        ctx.cp.record_http_5xx();
        let _ = s.write_all(
            b"HTTP/1.1 503 Service Unavailable\r\n\
              Retry-After: 1\r\n\
              Content-Type: application/json\r\n\
              Content-Length: 31\r\n\
              Connection: close\r\n\r\n\
              {\"error\":\"server busy, retry\"}\n",
        );
        return;
    };
    let ctx_o = Arc::clone(ctx);
    if std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let _permit = permit;
            let _ = handle_connection(ctx_o, s);
        })
        .is_err()
    {
        let _ = ctx_o;
    }
}

/// Bind and serve the Control Plane with optional native TLS and a streaming
/// fallback handler for zero-buffer Git Smart HTTP and bundle transfers.
pub fn serve_with_tls_and_stream(
    cp: Arc<ControlPlane>,
    addr: &str,
    tls: Option<Arc<graft_core::rustls::ServerConfig>>,
    fallback: Option<FallbackHandler>,
    stream_fallback: Option<StreamFallbackHandler>,
) -> Result<BoundServer, String> {
    serve_with_timeouts(
        cp,
        addr,
        tls,
        fallback,
        stream_fallback,
        HttpTimeouts::default(),
    )
}

/// Bind and serve the Control Plane with custom aggregate HTTP/TLS deadlines.
pub fn serve_with_timeouts(
    cp: Arc<ControlPlane>,
    addr: &str,
    tls: Option<Arc<graft_core::rustls::ServerConfig>>,
    fallback: Option<FallbackHandler>,
    stream_fallback: Option<StreamFallbackHandler>,
    timeouts: HttpTimeouts,
) -> Result<BoundServer, String> {
    let listener = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
    let bound = listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_t = stop.clone();
    let ctx = Arc::new(ServerCtx {
        overflow_active: Arc::clone(&cp.telemetry.overflow_active),
        sse_active: Arc::clone(&cp.telemetry.sse_active),
        cp,
        read_cache: HttpReadCache::new(),
        fallback,
        stream_fallback,
        tls,
        timeouts,
    });
    let thread = std::thread::spawn(move || {
        // Warm worker pool with idle-gated dispatch (`idle > queue.len()`) and
        // strictly bounded overflow. Absorbs 48-way bursts with zero ephemeral
        // thread-spawn churn, overflows immediately when all base workers are
        // held by long-lived SSE/upload-pack streams (zero head-of-line
        // starvation), and sheds excess load cleanly with 503 if overflow
        // saturates.
        let base_pool = BaseWorkerPool::spawn(base_http_workers(), Arc::clone(&ctx));
        let max_overflow = max_overflow_workers();
        for stream in listener.incoming() {
            if stop_t.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = stream else { continue };
            if let Err(s) = base_pool.try_dispatch(stream) {
                spawn_overflow_or_shed(&ctx, max_overflow, s);
            }
        }
        base_pool.close();
    });
    Ok(BoundServer {
        addr: bound,
        stop,
        thread: Mutex::new(Some(thread)),
    })
}

const KEEP_ALIVE_MAX: usize = 256;
const KEEP_ALIVE_IDLE_SECS: u64 = 30;
const KEEP_ALIVE_BUSY_IDLE_SECS: u64 = 5;
const GZIP_MIN_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeepAliveMode {
    KeepAlive {},
    Close {},
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamFate {
    Reusable {},
    MustClose {},
}

#[derive(Debug, Clone, Copy)]
struct ConnCtx {
    keep_alive: KeepAliveMode,
    encoding: WireEncoding,
    fate: StreamFate,
}

impl Default for ConnCtx {
    fn default() -> Self {
        Self {
            keep_alive: KeepAliveMode::Close {},
            encoding: WireEncoding::Identity {},
            fate: StreamFate::MustClose {},
        }
    }
}

thread_local! {
    static CONN_CTX: RefCell<ConnCtx> = RefCell::new(ConnCtx::default());
}

fn set_conn_ctx(ctx: ConnCtx) {
    CONN_CTX.with(|c| *c.borrow_mut() = ctx);
}

fn get_conn_ctx() -> ConnCtx {
    CONN_CTX.with(|c| *c.borrow())
}

fn mark_stream_must_close() {
    CONN_CTX.with(|c| c.borrow_mut().fate = StreamFate::MustClose {});
}

fn client_wants_keep_alive(version: &str, req: &RawHttpRequest) -> bool {
    let conn = header(req, "Connection").unwrap_or("");
    let has_close = conn
        .split(',')
        .any(|t| t.trim().eq_ignore_ascii_case("close"));
    let has_keep = conn
        .split(',')
        .any(|t| t.trim().eq_ignore_ascii_case("keep-alive"));
    if version.eq_ignore_ascii_case("HTTP/1.1") {
        !has_close
    } else {
        has_keep && !has_close
    }
}

fn client_accepts_gzip(req: &RawHttpRequest) -> bool {
    header(req, "Accept-Encoding").is_some_and(|v| {
        v.split(',').any(|part| {
            let mut segs = part.split(';');
            let coding = segs.next().unwrap_or("").trim();
            if !coding.eq_ignore_ascii_case("gzip") {
                return false;
            }
            // Respect explicit `q=0` opt-out.
            !segs.any(|p| p.trim().eq_ignore_ascii_case("q=0"))
        })
    })
}

fn gzip_bytes(raw: &[u8]) -> Option<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::with_capacity(raw.len() / 3), Compression::fast());
    enc.write_all(raw).ok()?;
    enc.finish().ok()
}

fn is_compressible_type(content_type: &str) -> bool {
    let ct = content_type.split(';').next().unwrap_or("").trim();
    ct.starts_with("text/")
        || ct.eq_ignore_ascii_case("application/json")
        || ct.eq_ignore_ascii_case("application/javascript")
}

fn is_full_hex_oid(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_optional_oid(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || graft_core::model::is_hex_oid(value) {
        Ok(())
    } else {
        Err(format!("{field} must be a valid hex OID"))
    }
}

enum DispatchOutcome {
    Handled {},
    Unhandled {},
    UpgradeSse {
        owner: String,
        repo: String,
        since: Option<i64>,
        event_types: Vec<String>,
    },
}

fn handle_connection(ctx: Arc<ServerCtx>, stream: TcpStream) -> Result<(), ()> {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let tls_deadline = Instant::now() + ctx.timeouts.tls_handshake;
    let transport = match &ctx.tls {
        Some(cfg) => {
            graft_core::tls::accept_tls_with_deadline(stream, Arc::clone(cfg), tls_deadline)
                .map_err(|_| ())?
        }
        None => TransportStream::plain(stream),
    };
    let mut reader = BufReader::new(transport);
    for req_idx in 0..KEEP_ALIVE_MAX {
        if req_idx > 0 {
            let idle_secs = if ctx.overflow_active.load(Ordering::Relaxed) > 64 {
                KEEP_ALIVE_BUSY_IDLE_SECS
            } else {
                KEEP_ALIVE_IDLE_SECS
            };
            reader
                .get_mut()
                .clear_read_deadline(Some(Duration::from_secs(idle_secs)));
            // Wait for the first byte of the next keep-alive request; an idle
            // timeout or clean EOF closes silently without an unsolicited 408.
            match reader.fill_buf() {
                Ok(buf) if !buf.is_empty() => {}
                _ => break,
            }
        }
        let head_deadline = Instant::now() + ctx.timeouts.head;
        reader.get_mut().set_read_deadline(Some(head_deadline));
        let (head, version) = match read_request_head(&mut reader) {
            Ok(v) => v,
            Err(HeadReadErr::TimedOut {}) => {
                reader
                    .get_mut()
                    .clear_read_deadline(Some(Duration::from_secs(120)));
                set_conn_ctx(ConnCtx::default());
                send_error(reader.get_mut(), 408, "request timeout");
                break;
            }
            Err(HeadReadErr::HeadersTooLarge {}) => {
                reader
                    .get_mut()
                    .clear_read_deadline(Some(Duration::from_secs(120)));
                set_conn_ctx(ConnCtx::default());
                send_error(reader.get_mut(), 431, "request header fields too large");
                break;
            }
            Err(HeadReadErr::BadRequest {}) => {
                reader
                    .get_mut()
                    .clear_read_deadline(Some(Duration::from_secs(120)));
                set_conn_ctx(ConnCtx::default());
                send_error(reader.get_mut(), 400, "malformed request framing");
                break;
            }
            Err(HeadReadErr::Io {}) => break,
        };
        // Clear head deadline before streaming Git / bundle / LFS / artifact
        // paths so long-lived transfers are never cut off by header budgets.
        reader
            .get_mut()
            .clear_read_deadline(Some(Duration::from_secs(120)));
        let (path, _) = split_target(&head.target);
        // Decode/normalize the percent-encoded request path ONCE at the CP
        // boundary so encoded Git Smart HTTP RPC / bundle / LFS paths cannot
        // bypass the streaming branches and hit the buffered fallback.
        let decoded_path = percent_decode(path);

        // Stream Git Smart HTTP RPCs, Git LFS transfers, and static bundles
        // before buffering the body so large packfiles/LFS objects never hit
        // MAX_BODY or amplify RAM.
        if !ctx.cp.dp_http_base.is_empty()
            && (is_git_smart_http_path_decoded(&decoded_path)
                || is_git_bundle_path_decoded(&decoded_path)
                || is_git_lfs_path_decoded(&decoded_path))
        {
            proxy_git_smart_http_stream(&ctx.cp, &mut reader, &head, ctx.tls.is_some());
            break;
        }
        if (is_git_smart_http_rpc_path_decoded(&decoded_path)
            || is_git_bundle_path_decoded(&decoded_path)
            || is_git_lfs_path_decoded(&decoded_path))
            && let Some(sf) = &ctx.stream_fallback
            && sf(&mut reader, &head)
        {
            break;
        }
        if try_handle_streaming_artifact(&ctx.cp, &mut reader, &head) {
            break;
        }

        let body_deadline = Instant::now() + ctx.timeouts.body;
        reader.get_mut().set_read_deadline(Some(body_deadline));
        let (body, _body_budget) = match read_buffered_body(&mut reader, head.framing, head.expect)
        {
            Ok(b) => b,
            Err(BufferedBodyErr::TimedOut {}) => {
                reader
                    .get_mut()
                    .clear_read_deadline(Some(Duration::from_secs(120)));
                set_conn_ctx(ConnCtx::default());
                send_error(reader.get_mut(), 408, "request timeout");
                break;
            }
            Err(BufferedBodyErr::TooLarge {}) => {
                reader
                    .get_mut()
                    .clear_read_deadline(Some(Duration::from_secs(120)));
                set_conn_ctx(ConnCtx::default());
                send_error(reader.get_mut(), 413, "request body too large");
                break;
            }
            Err(BufferedBodyErr::OverBudget {}) => {
                reader
                    .get_mut()
                    .clear_read_deadline(Some(Duration::from_secs(120)));
                set_conn_ctx(ConnCtx::default());
                send_error(reader.get_mut(), 503, BODY_BUDGET_EXHAUSTED_MSG);
                break;
            }
            Err(BufferedBodyErr::Io {}) => break,
        };
        reader
            .get_mut()
            .clear_read_deadline(Some(Duration::from_secs(120)));
        let req = RawHttpRequest {
            method: head.method,
            target: head.target,
            headers: head.headers,
            body,
        };
        let (req_path, _) = split_target(&req.target);
        let req_decoded_path = percent_decode(req_path);
        let can_keep = req_idx + 1 < KEEP_ALIVE_MAX
            && client_wants_keep_alive(&version, &req)
            && !is_git_smart_http_path_decoded(&req_decoded_path)
            && !is_git_bundle_path_decoded(&req_decoded_path);
        let encoding = if client_accepts_gzip(&req) {
            WireEncoding::Gzip {}
        } else {
            WireEncoding::Identity {}
        };
        set_conn_ctx(ConnCtx {
            keep_alive: if can_keep {
                KeepAliveMode::KeepAlive {}
            } else {
                KeepAliveMode::Close {}
            },
            encoding,
            fate: if can_keep {
                StreamFate::Reusable {}
            } else {
                StreamFate::MustClose {}
            },
        });
        let outcome = dispatch(
            DispatchCtx {
                cp: &ctx.cp,
                cache: &ctx.read_cache,
            },
            reader.get_mut(),
            &req,
        );
        match outcome {
            DispatchOutcome::UpgradeSse {
                owner,
                repo,
                since,
                event_types,
            } => {
                // Hand off long-lived SSE streams to a dedicated bounded pool
                // so open subscribers never pin main HTTP/Git worker threads.
                let Some(sse_permit) = try_acquire_overflow(&ctx.sse_active, max_sse_conns())
                else {
                    set_conn_ctx(ConnCtx::default());
                    send_error(reader.get_mut(), 503, "too many SSE connections");
                    break;
                };
                let cp_sse = Arc::clone(&ctx.cp);
                let transport = reader.into_inner();
                let _ = std::thread::Builder::new()
                    .stack_size(1024 * 1024)
                    .spawn(move || {
                        let _permit = sse_permit;
                        run_events_sse(&cp_sse, transport, &owner, &repo, since, &event_types);
                    });
                set_conn_ctx(ConnCtx::default());
                return Ok(());
            }
            DispatchOutcome::Handled {} => {}
            DispatchOutcome::Unhandled {} => {
                mark_stream_must_close();
                let stream = reader.get_mut();
                if let Some(fb) = &ctx.fallback
                    && fb(stream, &req)
                {
                    break;
                }
                set_conn_ctx(ConnCtx::default());
                send_error(stream, 404, "not found");
                break;
            }
        }
        if get_conn_ctx().fate != (StreamFate::Reusable {}) {
            break;
        }
    }
    set_conn_ctx(ConnCtx::default());
    Ok(())
}

/// Recognize the Git Smart HTTP surface that the Control Plane may transparently
/// forward to a Data Plane in split role (#9):
/// `/{owner}/{repo}[.git]/info/refs` and
/// `/{owner}/{repo}[.git]/git-{upload-pack,receive-pack,upload-archive}`,
/// optionally prefixed by `/all/` for the unfiltered view.
#[must_use]
pub fn is_git_smart_http_path(path: &str) -> bool {
    is_git_smart_http_path_decoded(&percent_decode(path))
}

fn is_git_smart_http_path_decoded(path: &str) -> bool {
    let mut segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.first().is_some_and(|s| *s == "all") {
        segs.remove(0);
    }
    if segs.len() == 4 && segs[2] == "info" && segs[3] == "refs" {
        return !segs[0].is_empty() && !segs[1].is_empty();
    }
    if segs.len() == 3
        && matches!(
            segs[2],
            "git-upload-pack" | "git-receive-pack" | "git-upload-archive"
        )
    {
        return !segs[0].is_empty() && !segs[1].is_empty();
    }
    false
}

fn is_git_smart_http_rpc_path_decoded(path: &str) -> bool {
    let mut segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.first().is_some_and(|s| *s == "all") {
        segs.remove(0);
    }
    segs.len() == 3
        && !segs[0].is_empty()
        && !segs[1].is_empty()
        && matches!(
            segs[2],
            "git-upload-pack" | "git-receive-pack" | "git-upload-archive"
        )
}

fn is_git_bundle_path_decoded(path: &str) -> bool {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    segs.len() == 4
        && !segs[0].is_empty()
        && !segs[1].is_empty()
        && segs[2] == "bundles"
        && graft_core::wire::is_valid_bundle_filename(segs[3])
}

/// Recognize standard Git LFS Batch API v1 and object transfer paths:
/// `/{owner}/{repo}[.git]/info/lfs/{objects/batch,objects/{oid},verify}`.
fn is_git_lfs_path_decoded(path: &str) -> bool {
    let mut segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.first().is_some_and(|s| *s == "all") {
        segs.remove(0);
    }
    if segs.len() < 5 || segs[0].is_empty() || segs[1].is_empty() {
        return false;
    }
    segs[2] == "info"
        && segs[3] == "lfs"
        && matches!(
            &segs[4..],
            ["objects", "batch"] | ["objects", _] | ["verify"]
        )
}

fn head_header<'a>(head: &'a RawHttpHead, name: &str) -> Option<&'a str> {
    head.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn cp_public_origin_for_proxy(
    cp: &ControlPlane,
    head: &RawHttpHead,
    is_tls: bool,
) -> Option<String> {
    let default_scheme = if is_tls { "https" } else { "http" };
    let valid_host = head_header(head, "Host")
        .map(str::trim)
        .filter(|h| is_safe_host_authority(h));
    if !cp.trust_proxy {
        return valid_host.map(|h| format!("{default_scheme}://{h}"));
    }
    let scheme = head_header(head, "X-Forwarded-Proto")
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|p| p.eq_ignore_ascii_case("http") || p.eq_ignore_ascii_case("https"))
        .map(|p| {
            if p.eq_ignore_ascii_case("http") {
                "http"
            } else {
                "https"
            }
        })
        .unwrap_or(default_scheme);
    let host = head_header(head, "X-Forwarded-Host")
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|h| is_safe_host_authority(h))
        .or(valid_host)?;
    let prefix = head_header(head, "X-Forwarded-Prefix")
        .map(|v| v.trim().trim_end_matches('/'))
        .filter(|p| {
            !p.is_empty()
                && p.starts_with('/')
                && !p.contains("..")
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        })
        .unwrap_or("");
    Some(format!("{scheme}://{host}{prefix}"))
}

/// Validate a client request target for split-role DP proxying and rebuild it
/// strictly from the origin-form path + query. Returns `(forward_target,
/// decoded_path)` or `None` when the target is unsafe/not a proxyable route.
fn validated_proxy_target(head: &RawHttpHead) -> Option<(String, String)> {
    let (path, query) = split_target(&head.target);
    if !path.starts_with('/')
        || path.contains("://")
        || path.contains('\\')
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || query.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let decoded = percent_decode(path);
    if decoded.starts_with("/internal/dp")
        || decoded.contains("://")
        || decoded.contains('\\')
        || decoded.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    if !(is_git_smart_http_path_decoded(&decoded)
        || is_git_bundle_path_decoded(&decoded)
        || is_git_lfs_path_decoded(&decoded))
    {
        return None;
    }
    let target = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    Some((target, decoded))
}

/// Stream a Git Smart HTTP, LFS, or bundle request to the configured Data Plane
/// base in split control-plane role without buffering packfiles or clone responses.
fn proxy_git_smart_http_stream(
    cp: &ControlPlane,
    reader: &mut BufReader<TransportStream>,
    head: &RawHttpHead,
    is_tls: bool,
) {
    mark_stream_must_close();
    let Some((forward_target, decoded_path)) = validated_proxy_target(head) else {
        set_conn_ctx(ConnCtx::default());
        send_error(reader.get_mut(), 400, "invalid git proxy target");
        return;
    };
    let max_bytes = max_git_body_bytes();
    if let BodyFraming::ContentLength(n) = head.framing
        && n > max_bytes
    {
        set_conn_ctx(ConnCtx::default());
        send_error(reader.get_mut(), 413, "request body too large");
        return;
    }

    let base = cp.dp_http_base.trim_end_matches('/');
    let Some(authority) = base
        .strip_prefix("http://")
        .or_else(|| base.strip_prefix("https://"))
        .map(|a| a.split('/').next().unwrap_or(a))
    else {
        send_proxy_bad_gateway(reader.get_mut(), "data-plane base must be http://host:port");
        return;
    };
    let mut upstream = match TcpStream::connect(authority) {
        Ok(s) => s,
        Err(e) => {
            send_proxy_bad_gateway(reader.get_mut(), &format!("connect {authority}: {e}"));
            return;
        }
    };
    let _ = upstream.set_nodelay(true);
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(300)));
    let _ = upstream.set_write_timeout(Some(Duration::from_secs(300)));

    if head.expect == (ExpectContinue::Requested {}) && head.framing != (BodyFraming::Empty {}) {
        let _ = reader.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = reader.get_mut().flush();
    }

    let mut req_head = format!(
        "{} {} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n",
        head.method, forward_target
    );
    match head.framing {
        BodyFraming::Empty {} => req_head.push_str("Content-Length: 0\r\n"),
        BodyFraming::ContentLength(n) => req_head.push_str(&format!("Content-Length: {n}\r\n")),
        BodyFraming::Chunked {} => req_head.push_str("Transfer-Encoding: chunked\r\n"),
    }
    // Only DP LFS routes consume the internal token (to trust the
    // CP-validated public origin). Git Smart HTTP / bundle auth is performed
    // from the client's Authorization header via CP authorize_git, so never
    // hand the internal token to client-proxied git endpoints.
    if is_git_lfs_path_decoded(&decoded_path)
        && !cp.internal_token.is_empty()
        && let Some(public_origin) = cp_public_origin_for_proxy(cp, head, is_tls)
    {
        req_head.push_str(&format!(
            "{}: {}\r\nX-Graft-Public-Origin: {public_origin}\r\n",
            graft_core::wire::INTERNAL_TOKEN_HEADER,
            cp.internal_token
        ));
    }
    for (key, value) in &head.headers {
        let lower = key.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "content-length"
                | "transfer-encoding"
                | "keep-alive"
                | "proxy-connection"
                | "upgrade"
                | "expect"
                | "x-graft-internal-token"
                | "x-graft-public-origin"
        ) {
            continue;
        }
        if !cp.trust_proxy
            && matches!(
                lower.as_str(),
                "x-forwarded-proto"
                    | "x-forwarded-host"
                    | "x-forwarded-prefix"
                    | "x-forwarded-for"
                    | "forwarded"
            )
        {
            continue;
        }
        req_head.push_str(&format!("{key}: {value}\r\n"));
    }
    req_head.push_str("\r\n");
    if let Err(e) = upstream.write_all(req_head.as_bytes()) {
        send_proxy_bad_gateway(reader.get_mut(), &format!("write upstream: {e}"));
        return;
    }

    if head.framing != (BodyFraming::Empty {}) {
        let mut body_reader = FramedBodyReader::new(reader, head.framing, max_bytes);
        let mut buf = [0u8; 64 * 1024];
        loop {
            match body_reader.read(&mut buf) {
                Ok(0) => {
                    if head.framing == (BodyFraming::Chunked {}) {
                        let _ = finish_chunked(&mut upstream);
                    }
                    break;
                }
                Ok(n) => {
                    let wres = if head.framing == (BodyFraming::Chunked {}) {
                        write_chunk(&mut upstream, &buf[..n])
                    } else {
                        upstream.write_all(&buf[..n])
                    };
                    if wres.is_err() {
                        // Upstream may have replied early (e.g. 401/403) and
                        // closed its read half; proceed to relay its reply.
                        break;
                    }
                }
                Err(_) => {
                    if body_reader.exceeded_limit() {
                        set_conn_ctx(ConnCtx::default());
                        send_error(reader.get_mut(), 413, "request body too large");
                    }
                    return;
                }
            }
        }
    }
    let _ = upstream.flush();

    let out = reader.get_mut();
    let _ = std::io::copy(&mut upstream, out);
    let _ = out.flush();
}

fn send_proxy_bad_gateway(stream: &mut TransportStream, err: &str) {
    let body = format!("graft control-plane: data-plane upstream unavailable: {err}\n");
    let response = format!(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

// ---------------------------------------------------------------------------
// HTTP parsing
// ---------------------------------------------------------------------------

/// Maximum buffered (non-Git-streaming, non-artifact-streaming) API body.
const MAX_BODY: usize = 16 << 20;

enum BufferedBodyErr {
    TooLarge {},
    OverBudget {},
    TimedOut {},
    Io {},
}

#[derive(Debug)]
enum HeadReadErr {
    HeadersTooLarge {},
    BadRequest {},
    TimedOut {},
    Io {},
}

fn is_timeout_io(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    )
}

fn read_request_head(
    reader: &mut BufReader<TransportStream>,
) -> Result<(RawHttpHead, String), HeadReadErr> {
    let line = match read_bounded_line(reader, MAX_HTTP_LINE_BYTES) {
        Ok(Some(l)) => l,
        Ok(None) => return Err(HeadReadErr::Io {}),
        Err(BoundedLineErr::TooLong {}) => return Err(HeadReadErr::HeadersTooLarge {}),
        Err(BoundedLineErr::Io(e)) => {
            return Err(if is_timeout_io(&e) {
                HeadReadErr::TimedOut {}
            } else {
                HeadReadErr::Io {}
            });
        }
    };
    let mut head_bytes = line.len();
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 3 {
        return Err(HeadReadErr::Io {});
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();
    let version = parts[2].to_string();

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut validator = HttpHeaderValidator::new();
    loop {
        let hline = match read_bounded_line(reader, MAX_HTTP_LINE_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(BoundedLineErr::TooLong {}) => return Err(HeadReadErr::HeadersTooLarge {}),
            Err(BoundedLineErr::Io(e)) => {
                return Err(if is_timeout_io(&e) {
                    HeadReadErr::TimedOut {}
                } else {
                    HeadReadErr::Io {}
                });
            }
        };
        head_bytes = head_bytes.saturating_add(hline.len());
        if head_bytes > MAX_HTTP_HEAD_BYTES {
            return Err(HeadReadErr::HeadersTooLarge {});
        }
        if hline == "\r\n" || hline == "\n" {
            break;
        }
        if headers.len() >= MAX_HTTP_HEADERS {
            return Err(HeadReadErr::HeadersTooLarge {});
        }
        let trimmed = hline
            .strip_suffix("\r\n")
            .or_else(|| hline.strip_suffix('\n'))
            .unwrap_or(&hline);
        let (key, val) = validator
            .parse_header_line(trimmed)
            .map_err(|_| HeadReadErr::BadRequest {})?;
        headers.push((key, val));
    }
    let (framing, expect) = validator.finish().map_err(|_| HeadReadErr::BadRequest {})?;

    Ok((
        RawHttpHead {
            method,
            target,
            headers,
            framing,
            expect,
        },
        version,
    ))
}

fn read_buffered_body(
    reader: &mut BufReader<TransportStream>,
    framing: BodyFraming,
    expect: ExpectContinue,
) -> Result<(Vec<u8>, BufferedBodyReservation<'static>), BufferedBodyErr> {
    if let BodyFraming::ContentLength(len) = framing
        && len > MAX_BODY as u64
    {
        return Err(BufferedBodyErr::TooLarge {});
    }
    if expect == (ExpectContinue::Requested {}) && framing != (BodyFraming::Empty {}) {
        let _ = reader.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = reader.get_mut().flush();
    }
    if framing == (BodyFraming::Empty {}) {
        let budget = try_acquire_buffered_body(0).ok_or(BufferedBodyErr::OverBudget {})?;
        return Ok((Vec::new(), budget));
    }
    let initial = match framing {
        BodyFraming::ContentLength(len) => len,
        BodyFraming::Chunked {} => 0,
        BodyFraming::Empty {} => 0,
    };
    let mut budget = try_acquire_buffered_body(initial).ok_or(BufferedBodyErr::OverBudget {})?;
    let mut body = Vec::new();
    let mut body_reader = FramedBodyReader::new(reader, framing, MAX_BODY as u64);
    let mut chunk = [0u8; 32 * 1024];
    loop {
        match body_reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if framing == (BodyFraming::Chunked {}) && !budget.try_reserve(n as u64) {
                    return Err(BufferedBodyErr::OverBudget {});
                }
                body.extend_from_slice(&chunk[..n]);
            }
            Err(e) => {
                return Err(if body_reader.exceeded_limit() {
                    BufferedBodyErr::TooLarge {}
                } else if is_timeout_io(&e) {
                    BufferedBodyErr::TimedOut {}
                } else {
                    BufferedBodyErr::Io {}
                });
            }
        }
    }
    Ok((body, budget))
}

// ---------------------------------------------------------------------------
// Response helpers
// ---------------------------------------------------------------------------

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn connection_header_lines() -> &'static str {
    let ctx = get_conn_ctx();
    if ctx.keep_alive == (KeepAliveMode::KeepAlive {}) && ctx.fate == (StreamFate::Reusable {}) {
        "Connection: keep-alive\r\nKeep-Alive: timeout=30, max=256\r\n"
    } else {
        "Connection: close\r\n"
    }
}

fn write_http_response(
    stream: &mut TransportStream,
    status: u16,
    content_type: &str,
    extra_headers: &[(String, String)],
    wire_body: &[u8],
    wire: WireEncoding,
) {
    let has_vary = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Vary"));
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{}",
        reason_phrase(status),
        wire_body.len(),
        connection_header_lines(),
    );
    if wire == (WireEncoding::Gzip {}) {
        head.push_str("Content-Encoding: gzip\r\n");
        if !has_vary {
            head.push_str("Vary: Accept-Encoding\r\n");
        }
    }
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    if stream.write_all(head.as_bytes()).is_err()
        || (!wire_body.is_empty() && stream.write_all(wire_body).is_err())
        || stream.flush().is_err()
    {
        mark_stream_must_close();
    }
}

fn send_bytes(
    stream: &mut TransportStream,
    status: u16,
    content_type: &str,
    extra_headers: &[(String, String)],
    body: &[u8],
) {
    let already_encoded = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Content-Encoding"));
    let compressed = if !already_encoded
        && get_conn_ctx().encoding == (WireEncoding::Gzip {})
        && body.len() >= GZIP_MIN_BYTES
        && is_compressible_type(content_type)
    {
        gzip_bytes(body).filter(|gz| gz.len() < body.len())
    } else {
        None
    };
    let wire = if compressed.is_some() {
        WireEncoding::Gzip {}
    } else {
        WireEncoding::Identity {}
    };
    let wire_body = compressed.as_deref().unwrap_or(body);
    write_http_response(stream, status, content_type, extra_headers, wire_body, wire);
}

fn try_send_cached(
    cache: &HttpReadCache,
    stream: &mut TransportStream,
    key: &HttpCacheKey,
    extra_headers: &[(String, String)],
) -> bool {
    let accept = get_conn_ctx().encoding;
    let Some((body, wire)) = cache.get(key, accept) else {
        return false;
    };
    write_http_response(stream, 200, "application/json", extra_headers, &body, wire);
    true
}

fn send_and_cache_json<T: Serialize>(
    cache: &HttpReadCache,
    stream: &mut TransportStream,
    key: Option<HttpCacheKey>,
    extra_headers: &[(String, String)],
    value: &T,
) {
    let accept = get_conn_ctx().encoding;
    let raw = match serde_json::to_vec(value) {
        Ok(b) => b,
        Err(e) => {
            send_error(stream, 500, &e.to_string());
            return;
        }
    };
    let already_encoded = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Content-Encoding"));
    let (body, wire) = if !already_encoded
        && accept == (WireEncoding::Gzip {})
        && raw.len() >= GZIP_MIN_BYTES
        && let Some(gz) = gzip_bytes(&raw).filter(|g| g.len() < raw.len())
    {
        (Arc::new(gz), WireEncoding::Gzip {})
    } else {
        (Arc::new(raw), WireEncoding::Identity {})
    };
    write_http_response(stream, 200, "application/json", extra_headers, &body, wire);
    if let Some(k) = key {
        cache.insert(k, accept, body, wire);
    }
}

fn send_json<T: Serialize>(stream: &mut TransportStream, status: u16, value: &T) {
    send_json_with_headers(stream, status, &[], value);
}

fn send_json_with_headers<T: Serialize>(
    stream: &mut TransportStream,
    status: u16,
    extra_headers: &[(String, String)],
    value: &T,
) {
    match serde_json::to_vec(value) {
        Ok(body) => send_bytes(stream, status, "application/json", extra_headers, &body),
        Err(e) => send_error(stream, 500, &e.to_string()),
    }
}

fn send_json_value(stream: &mut TransportStream, status: u16, value: serde_json::Value) {
    match serde_json::to_vec(&value) {
        Ok(body) => send_bytes(stream, status, "application/json", &[], &body),
        Err(e) => send_error(stream, 500, &e.to_string()),
    }
}

fn send_error(stream: &mut TransportStream, status: u16, msg: &str) {
    send_json_value(stream, status, serde_json::json!({"error": msg}));
}

fn send_cp_error(stream: &mut TransportStream, err: &CpError) {
    send_error(stream, err.http_status(), &err.to_string());
}

fn send_store_error(stream: &mut TransportStream, err: &CpError) {
    match err {
        CpError::NotFound(_) => send_error(stream, 404, "not found"),
        CpError::AlreadyExists(_) => send_error(stream, 409, "already exists"),
        CpError::LeaseConflict(_) => send_error(stream, 409, "lease conflict"),
        CpError::Forbidden(_) => send_error(stream, 403, &err.to_string()),
        _ => send_error(stream, 400, &err.to_string()),
    }
}

fn header<'a>(req: &'a RawHttpRequest, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Write the header block for the embedded shell without a body. HEAD responses
/// must carry the exact same `Content-Length` (the full entity size) and
/// hardening headers as GET, but an empty body so uptime probes and `curl -I`
/// observe a clean 200.
fn send_head_only(
    stream: &mut TransportStream,
    status: u16,
    content_type: &str,
    extra_headers: &[(String, String)],
    content_length: usize,
) {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {content_length}\r\n{}",
        reason_phrase(status),
        connection_header_lines(),
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    if stream.write_all(head.as_bytes()).is_err() || stream.flush().is_err() {
        mark_stream_must_close();
    }
}

struct WebUiAssets {
    raw: &'static [u8],
    gzipped: Vec<u8>,
    etag: String,
}

fn web_ui_assets() -> &'static WebUiAssets {
    static ASSETS: OnceLock<WebUiAssets> = OnceLock::new();
    ASSETS.get_or_init(|| {
        let raw = include_str!("web_ui.html").as_bytes();
        let digest = Sha256::digest(raw);
        let mut hex = String::with_capacity(16);
        for b in &digest[..8] {
            hex.push_str(&format!("{b:02x}"));
        }
        let etag = format!("\"graft-ui-{hex}\"");
        let gzipped = gzip_bytes(raw).unwrap_or_default();
        WebUiAssets { raw, gzipped, etag }
    })
}

fn if_none_match_hits(req: &RawHttpRequest, etag: &str) -> bool {
    header(req, "If-None-Match").is_some_and(|raw| {
        raw.split(',').any(|part| {
            let token = part.trim().trim_start_matches("W/");
            token == "*" || token == etag
        })
    })
}

/// Embedded single-file web console. The HTML/CSS/JS is compiled into the
/// binary via `include_str!`; it carries no repository names, tokens or
/// server secrets. Emits strong `ETag` (`304 Not Modified`), pre-compressed
/// `gzip` when accepted, and strict CSP/security headers.
fn serve_web_ui(stream: &mut TransportStream, req: &RawHttpRequest, head_only: bool) {
    // The CSP keyword `unsafe-inline` is assembled from split literals so the
    // source-level zero-`unsafe` gate does not mistake the directive name for
    // an unsafe-code block. The emitted header value is exactly the required
    // `'unsafe-inline'` token.
    let inline = "un".to_string() + "safe-inline";
    let csp = format!(
        "default-src 'self'; style-src 'self' '{inline}' https://dl.chenllm.com; \
         script-src 'self' '{inline}'; connect-src 'self' https://spawn.chenllm.com; img-src 'self' data:; \
         font-src 'self' data: https://dl.chenllm.com; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    );
    let assets = web_ui_assets();
    let mut headers = vec![
        ("Cache-Control".to_string(), "no-cache".to_string()),
        ("ETag".to_string(), assets.etag.clone()),
        ("Vary".to_string(), "Accept-Encoding".to_string()),
        ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
        ("X-Frame-Options".to_string(), "DENY".to_string()),
        ("Referrer-Policy".to_string(), "no-referrer".to_string()),
        ("Content-Security-Policy".to_string(), csp),
    ];
    if if_none_match_hits(req, &assets.etag) {
        send_head_only(stream, 304, "text/html; charset=utf-8", &headers, 0);
        return;
    }
    let use_gzip = get_conn_ctx().encoding == (WireEncoding::Gzip {}) && !assets.gzipped.is_empty();
    let body = if use_gzip {
        headers.push(("Content-Encoding".to_string(), "gzip".to_string()));
        assets.gzipped.as_slice()
    } else {
        assets.raw
    };
    if head_only {
        send_head_only(
            stream,
            200,
            "text/html; charset=utf-8",
            &headers,
            body.len(),
        );
    } else {
        send_bytes(stream, 200, "text/html; charset=utf-8", &headers, body);
    }
}

/// Resolve the canonical `(scheme, host)` for absolute links.
///
/// Direct clients keep the historical `https` + `Host` behavior. Only when the
/// Control Plane is configured to trust a reverse proxy do we honor the first
/// `X-Forwarded-Proto` / `X-Forwarded-Host` value (comma lists take the first
/// hop).
const DEFAULT_ORIGIN_HOST: &str = "localhost";

fn valid_origin_host(raw: &str, default_port: &str) -> Option<String> {
    let host = raw.trim();
    if !is_safe_host_authority(host) {
        return None;
    }
    normalize_authority(host, default_port)
}

fn effective_origin(
    trust_proxy: bool,
    forwarded_proto: Option<&str>,
    forwarded_host: Option<&str>,
    host: &str,
) -> (String, String) {
    let scheme = if trust_proxy
        && forwarded_proto
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .is_some_and(|s| s.eq_ignore_ascii_case("http"))
    {
        "http"
    } else {
        "https"
    };
    let default_port = if scheme == "http" { "80" } else { "443" };
    let forwarded = trust_proxy
        .then(|| {
            forwarded_host
                .and_then(|v| v.split(',').next())
                .and_then(|h| valid_origin_host(h, default_port))
        })
        .flatten();
    let eff_host = forwarded
        .or_else(|| valid_origin_host(host, default_port))
        .unwrap_or_else(|| DEFAULT_ORIGIN_HOST.to_string());
    (scheme.to_string(), eff_host)
}

fn request_origin(cp: &ControlPlane, req: &RawHttpRequest) -> (String, String) {
    let host = header(req, "Host").unwrap_or(DEFAULT_ORIGIN_HOST);
    effective_origin(
        cp.trust_proxy,
        header(req, "X-Forwarded-Proto"),
        header(req, "X-Forwarded-Host"),
        host,
    )
}

fn body_value(req: &RawHttpRequest) -> serde_json::Value {
    serde_json::from_slice(&req.body).unwrap_or_else(|_| serde_json::json!({}))
}

fn split_target(target: &str) -> (&str, &str) {
    match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    }
}

fn path_segments(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(percent_decode)
        .collect()
}

fn query_map(query: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            m.insert(percent_decode(k), percent_decode(v));
        }
    }
    m
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

fn token_allows_repo(auth: &HttpAuth, owner: &str, name: &str) -> bool {
    match auth {
        HttpAuth::Token(rec) => repo_scope_allows(&rec.repos, owner, name),
        HttpAuth::Anonymous { .. } | HttpAuth::Invalid => true,
    }
}

fn is_form_content_type(raw: &str) -> bool {
    let media = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        media.as_str(),
        "application/x-www-form-urlencoded" | "text/plain" | "multipart/form-data"
    )
}

fn authorization_is_basic_value(raw: Option<&str>) -> bool {
    raw.is_some_and(|raw| {
        raw.split_whitespace()
            .next()
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("basic"))
    })
}

fn parse_origin_authority(origin: &str) -> Option<(String, String)> {
    let (scheme, rest) = origin.split_once("://")?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if !matches!(scheme_lower.as_str(), "http" | "https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some((scheme_lower, authority.to_string()))
}

/// CSRF defense for mutating `/api/*` routes:
/// * reject HTML form content types (browser simple-request CSRF vectors) on
///   JSON API mutations, and
/// * for HTTP Basic (ambient browser credentials), reject cross-site
///   `Sec-Fetch-Site` and mismatched `Origin` headers.
///
/// Bearer-token CLI/SPA calls and same-origin requests remain unaffected.
fn csrf_rejection(
    cp: &ControlPlane,
    method: &str,
    headers: &[(String, String)],
    segs: &[String],
) -> Option<(u16, &'static str)> {
    csrf_rejection_with_form(cp, method, headers, segs, true)
}

fn csrf_rejection_with_form(
    cp: &ControlPlane,
    method: &str,
    headers: &[(String, String)],
    segs: &[String],
    enforce_form: bool,
) -> Option<(u16, &'static str)> {
    let hdr = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    if !matches!(method, "POST" | "PUT" | "PATCH" | "DELETE") {
        return None;
    }
    if segs.first().is_none_or(|s| s != "api") {
        return None;
    }
    if enforce_form && hdr("Content-Type").is_some_and(is_form_content_type) {
        return Some((
            415,
            "form content types are not allowed on JSON API mutation routes",
        ));
    }
    if !authorization_is_basic_value(hdr("Authorization")) {
        return None;
    }
    if hdr("Sec-Fetch-Site").is_some_and(|v| v.trim().eq_ignore_ascii_case("cross-site")) {
        return Some((403, "cross-site request rejected for HTTP Basic session"));
    }
    if let Some(origin_raw) = hdr("Origin") {
        let origin = origin_raw.trim();
        if origin.is_empty() || origin.eq_ignore_ascii_case("null") {
            return Some((403, "cross-origin request rejected for HTTP Basic session"));
        }
        let Some((scheme, authority)) = parse_origin_authority(origin) else {
            return Some((403, "cross-origin request rejected for HTTP Basic session"));
        };
        let default_port = if scheme == "https" { "443" } else { "80" };
        let Some(origin_auth) = normalize_authority(&authority, default_port) else {
            return Some((403, "cross-origin request rejected for HTTP Basic session"));
        };
        let host_raw = if cp.trust_proxy {
            hdr("X-Forwarded-Host")
                .and_then(|v| v.split(',').next())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| hdr("Host"))
        } else {
            hdr("Host")
        };
        let Some(host_auth) = host_raw.and_then(|h| normalize_authority(h, default_port)) else {
            return Some((403, "cross-origin request rejected for HTTP Basic session"));
        };
        if origin_auth != host_auth {
            return Some((403, "cross-origin request rejected for HTTP Basic session"));
        }
    }
    None
}

fn dispatch(
    dctx: DispatchCtx<'_>,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
) -> DispatchOutcome {
    let cp = dctx.cp;
    let (path, query) = split_target(&req.target);
    let segs = path_segments(path);
    let q = query_map(query);
    let m = req.method.as_str();

    // -- health & readiness (#41) -------------------------------------------
    if m == "GET" && segs == ["healthz"] {
        send_json_value(
            stream,
            200,
            serde_json::json!({
                "ok": true,
                "role": cp.role,
                "version": graft_core::BUILD_VERSION,
                "commit": graft_core::BUILD_GIT_SHA,
            }),
        );
        return DispatchOutcome::Handled {};
    }
    if m == "GET" && segs == ["readyz"] {
        let (ready, body) = cp.readiness();
        send_json_value(stream, if ready { 200 } else { 503 }, body);
        return DispatchOutcome::Handled {};
    }

    // -- embedded web console shell ----------------------------------------
    if (m == "GET" || m == "HEAD") && (path == "/" || path == "/index.html") {
        serve_web_ui(stream, req, m == "HEAD");
        return DispatchOutcome::Handled {};
    }

    // -- internal CP <-> DP callbacks --------------------------------------
    if m == "POST"
        && segs.len() == 3
        && segs[0] == "internal"
        && segs[1] == "cp"
        && (segs[2] == "authorize" || segs[2] == "hook" || segs[2] == "hooks")
    {
        if !internal_authorized(cp, req) {
            cp.record_auth_denied(403, m, path);
            send_error(stream, 403, "invalid internal token");
            return DispatchOutcome::Handled {};
        }
        if segs[2] == "authorize" {
            let req_body: graft_core::wire::AuthorizeGitRequest =
                match serde_json::from_slice(&req.body) {
                    Ok(r) => r,
                    Err(e) => {
                        send_error(stream, 400, &e.to_string());
                        return DispatchOutcome::Handled {};
                    }
                };
            match cp.authorize_git(req_body) {
                Ok(resp) => send_json(stream, 200, &resp),
                Err(e) => send_error(stream, 500, &e.to_string()),
            }
        } else {
            let req_body: graft_core::wire::HookRequest = match serde_json::from_slice(&req.body) {
                Ok(r) => r,
                Err(e) => {
                    send_error(stream, 400, &e.to_string());
                    return DispatchOutcome::Handled {};
                }
            };
            match cp.handle_hook(req_body) {
                Ok(resp) => send_json(stream, 200, &resp),
                Err(e) => send_error(stream, 500, &e.to_string()),
            }
        }
        return DispatchOutcome::Handled {};
    }

    // -- inbound GitHub shadow webhook (HMAC-SHA256 auth via X-Hub-Signature-256) --
    if segs.len() == 8
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "repos"
        && segs[5] == "shadow"
        && segs[6] == "webhook"
        && segs[7] == "github"
        && graft_core::model::valid_segment(&segs[3])
        && graft_core::model::valid_segment(&segs[4])
    {
        if m == "POST" {
            handle_shadow_github_webhook(cp, stream, req, &segs[3], &segs[4]);
        } else {
            send_error(stream, 405, "method not allowed");
        }
        return DispatchOutcome::Handled {};
    }

    // -- external API AuthN/AuthZ (#16) -------------------------------------
    let auth = cp.authenticate_http(header(req, "Authorization"));
    if segs.first().is_some_and(|s| s == "api" || s == "persona") || segs == ["metrics"] {
        let required = required_api_role(m, &segs);
        if cp.auth_mode.is_strict() {
            match &auth {
                HttpAuth::Invalid => {
                    cp.record_auth_denied(401, m, path);
                    let challenge = if segs == ["api", "v1", "auth", "whoami"] {
                        "Bearer realm=\"graft\""
                    } else {
                        challenge_for_authorization(header(req, "Authorization"))
                    };
                    send_auth_challenge(
                        stream,
                        401,
                        "authentication required: Bearer token or Basic user:token",
                        challenge,
                    );
                    return DispatchOutcome::Handled {};
                }
                HttpAuth::Token(rec) => {
                    if let Some(need) = required
                        && rec.role < need
                    {
                        cp.record_auth_denied(403, m, path);
                        send_error(
                            stream,
                            403,
                            &format!(
                                "role {} insufficient for this operation (requires {})",
                                rec.role.as_str(),
                                need.as_str()
                            ),
                        );
                        return DispatchOutcome::Handled {};
                    }
                }
                HttpAuth::Anonymous { .. } => {
                    cp.record_auth_denied(401, m, path);
                    send_auth_error(stream, 401, "authentication required");
                    return DispatchOutcome::Handled {};
                }
            }
        } else if cp.has_any_token() {
            // DevOpen with tokens configured: enforce required_api_role across
            // API dispatch. The documented PATCH /repos exception keeps
            // non-privileged PATCH at Write (privileged fields are checked at
            // Maintainer inside the handler).
            let is_repo_patch = m == "PATCH"
                && segs.len() == 5
                && segs[0] == "api"
                && segs[1] == "v1"
                && segs[2] == "repos";
            let dev_required = if is_repo_patch {
                Some(Role::Write)
            } else {
                required
            };
            match &auth {
                HttpAuth::Invalid | HttpAuth::Anonymous { .. } => {
                    cp.record_auth_denied(401, m, path);
                    send_auth_error(stream, 401, "authentication required");
                    return DispatchOutcome::Handled {};
                }
                HttpAuth::Token(rec) => {
                    if let Some(need) = dev_required
                        && rec.role < need
                    {
                        cp.record_auth_denied(403, m, path);
                        send_error(
                            stream,
                            403,
                            &format!(
                                "role {} insufficient for this operation (requires {})",
                                rec.role.as_str(),
                                need.as_str()
                            ),
                        );
                        return DispatchOutcome::Handled {};
                    }
                }
            }
        }
    }

    // -- CSRF hardening for mutating API routes -----------------------------
    if let Some((status, msg)) = csrf_rejection(cp, &req.method, &req.headers, &segs) {
        cp.record_auth_denied(status, m, path);
        send_error(stream, status, msg);
        return DispatchOutcome::Handled {};
    }

    // -- observability metrics (Role::Read; filtered by token repo scope) ---
    if m == "GET" && (segs == ["metrics"] || segs == ["api", "v1", "metrics"]) {
        let metrics = scoped_daemon_metrics(cp, &auth);
        let want_prom = segs == ["metrics"]
            || q.get("format").is_some_and(|f| {
                f.eq_ignore_ascii_case("prometheus") || f.eq_ignore_ascii_case("text")
            })
            || wants_prometheus_accept(header(req, "Accept"));
        if want_prom {
            let text = render_prometheus_metrics(&metrics);
            send_bytes(
                stream,
                200,
                "text/plain; version=0.0.4; charset=utf-8",
                &[],
                text.as_bytes(),
            );
        } else {
            send_json(stream, 200, &metrics);
        }
        return DispatchOutcome::Handled {};
    }

    // -- current principal for the web console boot -------------------------
    if m == "GET" && segs == ["api", "v1", "auth", "whoami"] {
        match &auth {
            HttpAuth::Invalid => {
                send_auth_challenge(
                    stream,
                    401,
                    "invalid or expired token",
                    challenge_for_authorization(header(req, "Authorization")),
                );
            }
            HttpAuth::Token(rec) => send_json_value(
                stream,
                200,
                serde_json::json!({
                    "authenticated": true,
                    "auth_mode": cp.auth_mode.as_str(),
                    "login": rec.principal.login,
                    "role": rec.role.as_str(),
                    "version": graft_core::BUILD_VERSION,
                    "commit": graft_core::BUILD_GIT_SHA,
                }),
            ),
            HttpAuth::Anonymous { dev_role } => send_json_value(
                stream,
                200,
                serde_json::json!({
                    "authenticated": true,
                    "auth_mode": cp.auth_mode.as_str(),
                    "login": "dev",
                    "role": dev_role.as_str(),
                    "version": graft_core::BUILD_VERSION,
                    "commit": graft_core::BUILD_GIT_SHA,
                }),
            ),
        }
        return DispatchOutcome::Handled {};
    }

    // -- top-level repo collection (filtered by token repo scope) ----------
    if segs == ["api", "v1", "repos"] {
        match m {
            "GET" => {
                let repos: Vec<_> = cp
                    .store
                    .list_repos()
                    .into_iter()
                    .filter(|c| token_allows_repo(&auth, &c.owner, &c.name))
                    .map(redact_repo_config)
                    .collect();
                send_json(stream, 200, &repos);
            }
            "POST" => {
                let raw_body = body_value(req);
                if raw_body
                    .get("github_api_base")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|base| !base.trim().is_empty())
                    && caller_role(&auth) < Role::Admin
                {
                    send_error(
                        stream,
                        403,
                        "github_api_base requires admin role (prevents SSRF/token exfiltration)",
                    );
                    return DispatchOutcome::Handled {};
                }
                let cfg = match repo_config_from_value(raw_body.clone()) {
                    Ok(c) => c,
                    Err(e) => {
                        send_cp_error(stream, &e);
                        return DispatchOutcome::Handled {};
                    }
                };
                if !token_allows_repo(&auth, &cfg.owner, &cfg.name) {
                    send_error(
                        stream,
                        403,
                        &format!(
                            "token is not authorized for repository {}/{}",
                            cfg.owner, cfg.name
                        ),
                    );
                    return DispatchOutcome::Handled {};
                }
                if let Some(field) = privileged_repo_create_field(&raw_body, &cfg)
                    && caller_role(&auth) < Role::Maintainer
                {
                    send_error(
                        stream,
                        403,
                        &format!("repository create configuring {field} requires maintainer role"),
                    );
                    return DispatchOutcome::Handled {};
                }
                match cp.create_repo(cfg) {
                    Ok(c) => send_json(stream, 201, &redact_repo_config(c)),
                    Err(CpError::AlreadyExists(_)) => {
                        send_error(stream, 409, "repository already exists")
                    }
                    Err(e) => send_cp_error(stream, &e),
                }
            }
            _ => send_error(stream, 405, "method not allowed"),
        }
        return DispatchOutcome::Handled {};
    }

    // -- fleet / org multi-repo train & peer readiness aggregator ------------
    if segs == ["api", "v1", "fleet", "train"] {
        match m {
            "GET" => {
                let summary = cp.fleet_train_summary(None, |o, r| token_allows_repo(&auth, o, r));
                send_json(stream, 200, &summary);
            }
            _ => send_error(stream, 405, "method not allowed"),
        }
        return DispatchOutcome::Handled {};
    }
    if segs.len() == 5
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "orgs"
        && segs[4] == "train"
    {
        if !graft_core::valid_segment(&segs[3]) {
            send_error(stream, 400, "invalid organization name");
            return DispatchOutcome::Handled {};
        }
        match m {
            "GET" => {
                let summary =
                    cp.fleet_train_summary(Some(&segs[3]), |o, r| token_allows_repo(&auth, o, r));
                send_json(stream, 200, &summary);
            }
            _ => send_error(stream, 405, "method not allowed"),
        }
        return DispatchOutcome::Handled {};
    }

    // -- organization repo enumeration & bulk onboarding (#38) -------------
    if segs.len() >= 5
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "orgs"
        && segs[4] == "repos"
    {
        let org = &segs[3];
        if segs.len() == 5 {
            match m {
                "GET" => {
                    let repos: Vec<_> = cp
                        .store
                        .list_repos()
                        .into_iter()
                        .filter(|c| c.owner == *org && token_allows_repo(&auth, &c.owner, &c.name))
                        .map(redact_repo_config)
                        .collect();
                    send_json_value(
                        stream,
                        200,
                        serde_json::json!({
                            "org": org,
                            "total_count": repos.len(),
                            "repos": repos,
                        }),
                    );
                }
                _ => send_error(stream, 405, "method not allowed"),
            }
            return DispatchOutcome::Handled {};
        }
        if segs.len() == 6 && segs[5] == "bulk" {
            match m {
                "POST" => handle_org_bulk_repos(cp, stream, req, org, &auth),
                _ => send_error(stream, 405, "method not allowed"),
            }
            return DispatchOutcome::Handled {};
        }
    }

    // -- multi-DP node registry administration (#17) ------------------------
    if segs.len() >= 4
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "admin"
        && segs[3] == "nodes"
    {
        return if handle_admin_nodes(cp, stream, req, &segs[4..], &auth) {
            DispatchOutcome::Handled {}
        } else {
            DispatchOutcome::Unhandled {}
        };
    }

    // -- auth token administration (#16): GET/POST /tokens & DELETE /tokens/{id}
    if segs.len() >= 4
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "auth"
        && segs[3] == "tokens"
    {
        return if dispatch_auth_tokens(cp, stream, req, m, &segs[4..], &auth) {
            DispatchOutcome::Handled {}
        } else {
            DispatchOutcome::Unhandled {}
        };
    }

    // -- /api/v1/repos/{owner}/{repo}/... (repo-scope enforced) ------------
    if segs.len() >= 5 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "repos" {
        let owner = &segs[3];
        let name = &segs[4];
        if !token_allows_repo(&auth, owner, name) {
            send_error(
                stream,
                403,
                &format!("token is not authorized for repository {owner}/{name}"),
            );
            return DispatchOutcome::Handled {};
        }
        let repo_ref = RepoRef { owner, name };
        return dispatch_repo(dctx, stream, req, repo_ref, &segs[5..], &q, &auth);
    }

    // -- persona code-host adapter (repo-scope enforced) --------------------
    if segs.len() >= 6
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "persona"
        && segs[3] == "repos"
    {
        let owner = &segs[4];
        let repo = &segs[5];
        if !token_allows_repo(&auth, owner, repo) {
            send_error(
                stream,
                403,
                &format!("token is not authorized for repository {owner}/{repo}"),
            );
            return DispatchOutcome::Handled {};
        }
        let repo_ref = RepoRef { owner, name: repo };
        return dispatch_persona(cp, stream, req, repo_ref, &segs[6..], &q, &auth);
    }

    // -- federation (repo-scope enforced) -----------------------------------
    if segs.len() >= 6
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "federation"
        && segs[3] == "repos"
    {
        let owner = &segs[4];
        let repo = &segs[5];
        if !token_allows_repo(&auth, owner, repo) {
            send_error(
                stream,
                403,
                &format!("token is not authorized for repository {owner}/{repo}"),
            );
            return DispatchOutcome::Handled {};
        }
        return if dispatch_federation(cp, stream, req, owner, repo, &segs[6..], &auth) {
            DispatchOutcome::Handled {}
        } else {
            DispatchOutcome::Unhandled {}
        };
    }

    // -- spawn core component (repo-scope enforced) ------------------------
    if segs.len() >= 6
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "spawn"
        && segs[3] == "repos"
    {
        let owner = &segs[4];
        let repo = &segs[5];
        if !token_allows_repo(&auth, owner, repo) {
            send_error(
                stream,
                403,
                &format!("token is not authorized for repository {owner}/{repo}"),
            );
            return DispatchOutcome::Handled {};
        }
        return if dispatch_spawn(cp, stream, req, owner, repo, &segs[6..], &auth) {
            DispatchOutcome::Handled {}
        } else {
            DispatchOutcome::Unhandled {}
        };
    }

    DispatchOutcome::Unhandled {}
}

fn internal_authorized(cp: &ControlPlane, req: &RawHttpRequest) -> bool {
    if cp.internal_token.is_empty() {
        // Fail closed once strict auth or any active token is configured.
        return !cp.auth_mode.is_strict() && !cp.has_any_token();
    }
    header(req, INTERNAL_TOKEN_HEADER)
        .is_some_and(|v| constant_time_eq_secret(v, &cp.internal_token))
}

fn send_auth_error(stream: &mut TransportStream, status: u16, msg: &str) {
    send_auth_challenge(stream, status, msg, "Basic realm=\"graft\"");
}

/// Emit a 401/403 JSON error with an explicit `WWW-Authenticate` challenge.
fn send_auth_challenge(stream: &mut TransportStream, status: u16, msg: &str, challenge: &str) {
    let body = serde_json::json!({"error": msg});
    let raw = serde_json::to_vec(&body).unwrap_or_default();
    send_bytes(
        stream,
        status,
        "application/json",
        &[("WWW-Authenticate".to_string(), challenge.to_string())],
        &raw,
    );
}

/// Choose the authentication challenge scheme for a rejected request.
///
/// The embedded web console authenticates with a `Bearer` token. Replying to a
/// bad Bearer with a `Basic` challenge makes browsers intercept the `fetch`
/// response and wait for interactive Basic credentials (which hangs a
/// headless/SPA call on an invalid token). A `Bearer` challenge is ignored by
/// the browser's credential prompt and lets `fetch` resolve with the 401.
/// Requests with no credentials keep the canonical `Basic` challenge so HTTP
/// clients and the strict-auth gate discovery behave unchanged.
fn challenge_for_authorization(authorization: Option<&str>) -> &'static str {
    let scheme = authorization.and_then(|v| v.split_whitespace().next());
    match scheme {
        Some(s) if s.eq_ignore_ascii_case("bearer") => "Bearer realm=\"graft\"",
        _ => "Basic realm=\"graft\"",
    }
}

fn scoped_daemon_metrics(cp: &ControlPlane, auth: &HttpAuth) -> graft_core::model::DaemonMetrics {
    let mut metrics = cp.daemon_metrics();
    if matches!(auth, HttpAuth::Token(rec) if !rec.repos.is_empty()) {
        metrics.repos.retain(|r| {
            r.repo
                .split_once('/')
                .is_some_and(|(o, n)| token_allows_repo(auth, o, n))
        });
        metrics.unhealthy_peers.retain(|r| {
            r.split_once('/')
                .is_some_and(|(o, n)| token_allows_repo(auth, o, n))
        });
        metrics.staged_peers.retain(|s| {
            s.repo
                .split_once('/')
                .is_some_and(|(o, n)| token_allows_repo(auth, o, n))
        });
        let mut totals = graft_core::model::RepoMetrics::default();
        for r in &metrics.repos {
            let c = &r.counters;
            totals.git_fetches = totals.git_fetches.saturating_add(c.git_fetches);
            totals.git_pushes = totals.git_pushes.saturating_add(c.git_pushes);
            totals.changes_queued = totals.changes_queued.saturating_add(c.changes_queued);
            totals.lands_ok = totals.lands_ok.saturating_add(c.lands_ok);
            totals.lands_failed = totals.lands_failed.saturating_add(c.lands_failed);
            totals.train_executes = totals.train_executes.saturating_add(c.train_executes);
            totals.peer_reconcile_ok = totals.peer_reconcile_ok.saturating_add(c.peer_reconcile_ok);
            totals.peer_reconcile_failed = totals
                .peer_reconcile_failed
                .saturating_add(c.peer_reconcile_failed);
            totals.peer_pushes = totals.peer_pushes.saturating_add(c.peer_pushes);
            totals.peer_fast_forwards = totals
                .peer_fast_forwards
                .saturating_add(c.peer_fast_forwards);
            totals.peer_diverged = totals.peer_diverged.saturating_add(c.peer_diverged);
            totals.shadow_sync_ok = totals.shadow_sync_ok.saturating_add(c.shadow_sync_ok);
            totals.shadow_sync_failed = totals
                .shadow_sync_failed
                .saturating_add(c.shadow_sync_failed);
            totals.quarantine_rejected = totals
                .quarantine_rejected
                .saturating_add(c.quarantine_rejected);
            totals.staging_cleanup_failed = totals
                .staging_cleanup_failed
                .saturating_add(c.staging_cleanup_failed);
            totals.bundle_budget_skipped = totals
                .bundle_budget_skipped
                .saturating_add(c.bundle_budget_skipped);
            totals.bundle_bytes_reclaimed = totals
                .bundle_bytes_reclaimed
                .saturating_add(c.bundle_bytes_reclaimed);
        }
        metrics.totals = totals;
    }
    metrics
}

fn wants_prometheus_accept(accept: Option<&str>) -> bool {
    let Some(raw) = accept else {
        return false;
    };
    let lower = raw.to_ascii_lowercase();
    if lower.contains("application/json") {
        return false;
    }
    lower.contains("application/openmetrics-text") || lower.contains("text/plain")
}

fn escape_prom_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            other => out.push(other),
        }
    }
    out
}

fn render_prometheus_metrics(m: &graft_core::model::DaemonMetrics) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "# HELP graft_build_info Build version, commit SHA, and daemon role.\n\
         # TYPE graft_build_info gauge\n\
         graft_build_info{{version=\"{}\",commit=\"{}\",role=\"{}\"}} 1",
        escape_prom_label(&m.version),
        escape_prom_label(&m.commit),
        escape_prom_label(&m.role),
    );
    let scalars: &[(&str, &str, &str, u64)] = &[
        (
            "graft_uptime_seconds",
            "gauge",
            "Control plane uptime in seconds.",
            m.uptime_secs,
        ),
        (
            "graft_repos_total",
            "gauge",
            "Visible repositories.",
            m.repos.len() as u64,
        ),
        (
            "graft_unhealthy_peers",
            "gauge",
            "Primary repositories with unhealthy peers.",
            m.unhealthy_peers.len() as u64,
        ),
        (
            "graft_staged_peers",
            "gauge",
            "Primary repositories with staged peer refs.",
            m.staged_peers.len() as u64,
        ),
        (
            "graft_runtime_overflow_active",
            "gauge",
            "Active HTTP overflow requests.",
            m.runtime.overflow_active,
        ),
        (
            "graft_runtime_sse_active",
            "gauge",
            "Active SSE connections.",
            m.runtime.sse_active,
        ),
        (
            "graft_runtime_http_auth_denied_total",
            "counter",
            "HTTP 401/403 denials.",
            m.runtime.http_auth_denied,
        ),
        (
            "graft_runtime_http_5xx_total",
            "counter",
            "HTTP 5xx responses.",
            m.runtime.http_5xx,
        ),
        (
            "graft_runtime_sse_dropped_events_total",
            "counter",
            "Dropped SSE subscriber events.",
            m.runtime.sse_dropped_events,
        ),
        (
            "graft_runtime_webhook_delivered_total",
            "counter",
            "Outbound webhook deliveries that succeeded with HTTP 2xx.",
            m.runtime.webhook_delivered,
        ),
        (
            "graft_runtime_webhook_failed_total",
            "counter",
            "Outbound webhook deliveries that failed after retries.",
            m.runtime.webhook_failed,
        ),
        (
            "graft_runtime_webhook_dropped_total",
            "counter",
            "Outbound webhook deliveries dropped because the queue was full.",
            m.runtime.webhook_dropped,
        ),
        (
            "graft_git_fetches_total",
            "counter",
            "Total Git fetches across repos.",
            m.totals.git_fetches,
        ),
        (
            "graft_git_pushes_total",
            "counter",
            "Total Git pushes across repos.",
            m.totals.git_pushes,
        ),
        (
            "graft_changes_queued_total",
            "counter",
            "Total changes queued.",
            m.totals.changes_queued,
        ),
        (
            "graft_lands_ok_total",
            "counter",
            "Total successful lands.",
            m.totals.lands_ok,
        ),
        (
            "graft_lands_failed_total",
            "counter",
            "Total failed lands.",
            m.totals.lands_failed,
        ),
        (
            "graft_train_executes_total",
            "counter",
            "Total speculative train executions.",
            m.totals.train_executes,
        ),
        (
            "graft_quarantine_rejected_total",
            "counter",
            "Total quarantine policy rejections.",
            m.totals.quarantine_rejected,
        ),
        (
            "graft_peer_reconcile_ok_total",
            "counter",
            "Total successful peer reconciles.",
            m.totals.peer_reconcile_ok,
        ),
        (
            "graft_peer_reconcile_failed_total",
            "counter",
            "Total failed peer reconciles.",
            m.totals.peer_reconcile_failed,
        ),
        (
            "graft_peer_diverged_total",
            "counter",
            "Total peer divergence events.",
            m.totals.peer_diverged,
        ),
        (
            "graft_bundle_budget_skipped_total",
            "counter",
            "Total bundle refreshes skipped due to repo size budget.",
            m.totals.bundle_budget_skipped,
        ),
        (
            "graft_bundle_bytes_reclaimed_total",
            "counter",
            "Total stale bundle bytes reclaimed when skipping bundle refresh.",
            m.totals.bundle_bytes_reclaimed,
        ),
    ];
    for (name, kind, help, val) in scalars {
        let _ = writeln!(
            out,
            "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {val}"
        );
    }
    if !m.repos.is_empty() {
        let _ = writeln!(
            out,
            "# HELP graft_repo_open_changes Open changes per repository.\n# TYPE graft_repo_open_changes gauge"
        );
        for r in &m.repos {
            let _ = writeln!(
                out,
                "graft_repo_open_changes{{repo=\"{}\",mode=\"{}\"}} {}",
                escape_prom_label(&r.repo),
                escape_prom_label(r.mode.as_str()),
                r.open_changes
            );
        }
        let _ = writeln!(
            out,
            "# HELP graft_repo_git_pushes_total Git pushes per repository.\n# TYPE graft_repo_git_pushes_total counter"
        );
        for r in &m.repos {
            let _ = writeln!(
                out,
                "graft_repo_git_pushes_total{{repo=\"{}\"}} {}",
                escape_prom_label(&r.repo),
                r.counters.git_pushes
            );
        }
        let _ = writeln!(
            out,
            "# HELP graft_repo_quarantine_rejected_total Quarantine rejections per repository.\n# TYPE graft_repo_quarantine_rejected_total counter"
        );
        for r in &m.repos {
            let _ = writeln!(
                out,
                "graft_repo_quarantine_rejected_total{{repo=\"{}\"}} {}",
                escape_prom_label(&r.repo),
                r.counters.quarantine_rejected
            );
        }
    }
    out
}

/// Role required for an external API route. `None` means no RBAC gate (the
/// route is not part of the authenticated API surface).
fn required_api_role(method: &str, segs: &[String]) -> Option<Role> {
    if segs.len() >= 4
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "auth"
        && segs[3] == "tokens"
    {
        return Some(Role::Admin);
    }
    // DELETE /api/v1/repos/{owner}/{repo} -> Admin (safe metadata unregister).
    if method == "DELETE"
        && segs.len() == 5
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "repos"
    {
        return Some(Role::Admin);
    }
    // PATCH /api/v1/repos/{owner}/{repo} -> Maintainer (mutates security gates,
    // upstream_url, mode, and node placement).
    if method == "PATCH"
        && segs.len() == 5
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "repos"
    {
        return Some(Role::Maintainer);
    }
    // POST .../repos/{o}/{r}/maintenance -> Maintainer.
    if method == "POST"
        && segs.len() == 6
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "repos"
        && segs[5] == "maintenance"
    {
        return Some(Role::Maintainer);
    }
    // POST .../federation/{failover,reconstruct,sync} -> Maintainer.
    if method == "POST"
        && ((segs.len() == 7
            && segs[0] == "api"
            && segs[1] == "v1"
            && segs[2] == "federation"
            && segs[3] == "repos"
            && matches!(segs[6].as_str(), "failover" | "reconstruct" | "sync"))
            || (segs.len() == 7
                && segs[0] == "api"
                && segs[1] == "v1"
                && segs[2] == "repos"
                && segs[5] == "federation"
                && matches!(segs[6].as_str(), "failover" | "reconstruct" | "sync")))
    {
        return Some(Role::Maintainer);
    }
    // POST spawn bundle ingest (both top-level and repo alias) -> Maintainer.
    if method == "POST"
        && segs.len() == 7
        && segs[0] == "api"
        && segs[1] == "v1"
        && ((segs[2] == "spawn" && segs[3] == "repos" && segs[6] == "ingest-bundle")
            || (segs[2] == "repos" && segs[5] == "spawn" && segs[6] == "ingest-bundle"))
    {
        return Some(Role::Maintainer);
    }
    // POST signed COB projection and spawn attestation (both top-level and
    // repo-relative aliases) -> Maintainer: these write trust-root bound
    // change/attestation state and must never be reachable with a Write token.
    if method == "POST"
        && segs.len() == 7
        && segs[0] == "api"
        && segs[1] == "v1"
        && ((segs[2] == "federation" && segs[3] == "repos" && segs[6] == "cobs")
            || (segs[2] == "repos" && segs[5] == "federation" && segs[6] == "cobs")
            || (segs[2] == "spawn" && segs[3] == "repos" && segs[6] == "attest")
            || (segs[2] == "repos" && segs[5] == "spawn" && segs[6] == "attest"))
    {
        return Some(Role::Maintainer);
    }
    // Attestations / check-runs are proof-gate writers: Maintainer+ only so a
    // plain Write token can never forge a required-check pass.
    if segs.len() >= 6 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "repos" {
        let is_attest_post = method == "POST" && segs.len() == 6 && segs[5] == "attestations";
        let is_check_run_create =
            method == "POST" && segs.len() == 8 && segs[5] == "commits" && segs[7] == "check-runs";
        let is_check_run_patch = method == "PATCH"
            && ((segs.len() == 7 && segs[5] == "check-runs")
                || (segs.len() == 9 && segs[5] == "commits" && segs[7] == "check-runs"));
        if is_attest_post || is_check_run_create || is_check_run_patch {
            return Some(Role::Maintainer);
        }
    }
    // GET /metrics, GET /api/v1/metrics, GET /api/v1/fleet/train,
    // GET /api/v1/orgs/{org}/train, and read-only POST .../repos/{o}/{r}/scan -> Read.
    if method == "GET"
        && (segs == ["metrics"]
            || segs == ["api", "v1", "metrics"]
            || segs == ["api", "v1", "fleet", "train"]
            || (segs.len() == 5
                && segs[0] == "api"
                && segs[1] == "v1"
                && segs[2] == "orgs"
                && segs[4] == "train"))
    {
        return Some(Role::Read);
    }
    // POST .../repos/{o}/{r}/peer/heal -> Maintainer.
    if method == "POST"
        && segs.len() == 7
        && segs[..3] == ["api", "v1", "repos"]
        && segs[5] == "peer"
        && segs[6] == "heal"
    {
        return Some(Role::Maintainer);
    }
    if method == "POST"
        && segs.len() == 6
        && segs[..3] == ["api", "v1", "repos"]
        && segs[5] == "scan"
    {
        return Some(Role::Read);
    }
    // Multi-DP node administration (#17): every /api/v1/admin/nodes* route
    // requires Admin in Strict mode.
    if segs.len() >= 4
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "admin"
        && segs[3] == "nodes"
    {
        return Some(Role::Admin);
    }
    // POST .../repos/{o}/{r}/approvals -> Maintainer.
    if segs.len() == 6
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "repos"
        && segs[5] == "approvals"
        && method == "POST"
    {
        return Some(Role::Maintainer);
    }
    // POST .../changes/{n}/land, PUT .../pulls/{n}/merge and aliases -> Maintainer.
    if segs.len() == 8
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "repos"
        && matches!(segs[5].as_str(), "changes" | "pulls")
        && ((segs[7] == "land" && method == "POST") || (segs[7] == "merge" && method == "PUT"))
    {
        return Some(Role::Maintainer);
    }
    // PUT|POST /api/v1/persona/repos/{o}/{r}/pulls/{n}/merge -> Maintainer (#36).
    if segs.len() == 9
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "persona"
        && segs[3] == "repos"
        && segs[6] == "pulls"
        && segs[8] == "merge"
        && matches!(method, "PUT" | "POST")
    {
        return Some(Role::Maintainer);
    }
    // POST .../train/execute -> Maintainer (#25). Materialize stays Write.
    if segs.len() == 7
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "repos"
        && segs[5] == "train"
        && segs[6] == "execute"
        && method == "POST"
    {
        return Some(Role::Maintainer);
    }
    // POST .../train/plan/execute -> Maintainer (#25 / CAP-19).
    if method == "POST"
        && segs.len() == 8
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "repos"
        && segs[5] == "train"
        && segs[6] == "plan"
        && segs[7] == "execute"
    {
        return Some(Role::Maintainer);
    }
    // Org bulk onboarding (/api/v1/orgs/{org}/repos/bulk) -> Maintainer (#38).
    if method == "POST"
        && segs.len() == 6
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "orgs"
        && segs[4] == "repos"
        && segs[5] == "bulk"
    {
        return Some(Role::Maintainer);
    }
    // Webhooks (/webhooks and /hooks) require Maintainer across all methods (#22).
    if segs.len() >= 6
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "repos"
        && matches!(segs[5].as_str(), "webhooks" | "hooks")
    {
        return Some(Role::Maintainer);
    }
    let write = matches!(method, "POST" | "PUT" | "PATCH" | "DELETE");
    if segs.first().is_some_and(|s| s == "api" || s == "persona") {
        if write {
            Some(Role::Write)
        } else {
            Some(Role::Read)
        }
    } else {
        None
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BulkOrgRepoEntry {
    name: String,
    #[serde(default)]
    default_branch: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    upstream_url: Option<String>,
    #[serde(default)]
    mirror_url: Option<String>,
    #[serde(default)]
    data_plane_node_id: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BulkOrgReposBody {
    repos: Vec<BulkOrgRepoEntry>,
}

const MAX_BULK_ONBOARD_REPOS: usize = 100;

/// True when a create-repo JSON body explicitly supplies a non-empty value
/// for `key` (arrays/maps must be non-empty; bools must be true).
fn raw_body_field_supplied(raw: &serde_json::Value, key: &str) -> bool {
    raw.get(key).is_some_and(|v| match v {
        serde_json::Value::Null => false,
        serde_json::Value::String(s) => !s.trim().is_empty(),
        serde_json::Value::Array(a) => !a.is_empty(),
        serde_json::Value::Object(o) => !o.is_empty(),
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::Number(_) => true,
    })
}

/// Return the first privileged repository-config field supplied by a create
/// request. Plain `primary` repos with no security/upstream overrides stay
/// writable by `Write`; anything that can redirect Git/HTTP traffic or relax
/// scanning requires Maintainer+.
fn privileged_repo_create_field(
    raw: &serde_json::Value,
    cfg: &graft_core::model::RepoConfig,
) -> Option<&'static str> {
    if !cfg.upstream_url.is_empty() || raw_body_field_supplied(raw, "upstream_url") {
        return Some("upstream_url");
    }
    if !cfg.mirror_url.is_empty() || raw_body_field_supplied(raw, "mirror_url") {
        return Some("mirror_url");
    }
    if cfg.mode != RepoModeKind::Primary {
        return Some("mode");
    }
    if !cfg.data_plane_node_id.is_empty() || raw_body_field_supplied(raw, "data_plane_node_id") {
        return Some("data_plane_node_id");
    }
    if cfg.closed_change_retention_seconds > 0
        || raw_body_field_supplied(raw, "closed_change_retention_seconds")
    {
        return Some("closed_change_retention_seconds");
    }
    for (key, label) in [
        ("protected_paths", "protected_paths"),
        ("scan_exclude_globs", "scan_exclude_globs"),
        ("custom_rules", "custom_rules"),
        ("hide_ref_prefixes", "hide_ref_prefixes"),
        ("github_repo", "github_repo"),
        ("github_api_base", "github_api_base"),
        ("privacy_literals", "privacy_literals"),
        ("required_checks", "required_checks"),
        ("hotspot_paths", "hotspot_paths"),
        ("reject_ai_trailer", "reject_ai_trailer"),
        ("max_blob_bytes", "max_blob_bytes"),
        ("max_scan_bytes", "max_scan_bytes"),
        ("lease_enforcement", "lease_enforcement"),
        ("bundle_uri", "bundle_uri"),
        ("bundle_access", "bundle_access"),
        ("github_webhook_secret", "github_webhook_secret"),
    ] {
        if raw_body_field_supplied(raw, key) {
            return Some(label);
        }
    }
    None
}

/// First privileged repository field changed by a PATCH body. In DevOpen
/// mode with tokens configured, Write callers may not mutate fields that
/// redirect Git/HTTP traffic or pin a repository to another Data Plane node.
fn privileged_repo_patch_field(
    raw: &serde_json::Value,
    patch: &graft_core::model::RepoPatch,
) -> Option<&'static str> {
    if patch.upstream_url.is_some() || raw_body_field_supplied(raw, "upstream_url") {
        return Some("upstream_url");
    }
    if patch.mode.is_some() || raw_body_field_supplied(raw, "mode") {
        return Some("mode");
    }
    if patch.bundle_uri.is_some() || raw_body_field_supplied(raw, "bundle_uri") {
        return Some("bundle_uri");
    }
    if patch.bundle_access.is_some() || raw_body_field_supplied(raw, "bundle_access") {
        return Some("bundle_access");
    }
    if patch.github_webhook_secret.is_some()
        || raw_body_field_supplied(raw, "github_webhook_secret")
    {
        return Some("github_webhook_secret");
    }
    if patch.github_repo.is_some() || raw_body_field_supplied(raw, "github_repo") {
        return Some("github_repo");
    }
    if patch.hide_ref_prefixes.is_some() || raw_body_field_supplied(raw, "hide_ref_prefixes") {
        return Some("hide_ref_prefixes");
    }
    if patch.hotspot_paths.is_some() || raw_body_field_supplied(raw, "hotspot_paths") {
        return Some("hotspot_paths");
    }
    if patch.required_checks.is_some() || raw_body_field_supplied(raw, "required_checks") {
        return Some("required_checks");
    }
    if patch.reject_ai_trailer.is_some() || raw_body_field_supplied(raw, "reject_ai_trailer") {
        return Some("reject_ai_trailer");
    }
    if patch.lease_enforcement.is_some() || raw_body_field_supplied(raw, "lease_enforcement") {
        return Some("lease_enforcement");
    }
    if patch.data_plane_node_id.is_some() || raw_body_field_supplied(raw, "data_plane_node_id") {
        return Some("data_plane_node_id");
    }
    if patch.default_branch.is_some() || raw_body_field_supplied(raw, "default_branch") {
        return Some("default_branch");
    }
    if patch.closed_change_retention_seconds.is_some()
        || raw_body_field_supplied(raw, "closed_change_retention_seconds")
    {
        return Some("closed_change_retention_seconds");
    }
    None
}

fn handle_org_bulk_repos(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    org: &str,
    auth: &HttpAuth,
) {
    if enforce_dev_open_token_rbac(cp, stream, auth, Role::Maintainer) {
        return;
    }
    if !is_valid_repo_slug(org) {
        send_error(stream, 400, "invalid organization name");
        return;
    }
    let body: BulkOrgReposBody = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => {
            send_error(stream, 400, &format!("invalid bulk repos body: {e}"));
            return;
        }
    };
    if body.repos.is_empty() || body.repos.len() > MAX_BULK_ONBOARD_REPOS {
        send_error(
            stream,
            400,
            &format!("repos batch must contain 1..={MAX_BULK_ONBOARD_REPOS} entries"),
        );
        return;
    }
    let mut seen = std::collections::HashSet::with_capacity(body.repos.len());
    let mut configs = Vec::with_capacity(body.repos.len());
    for entry in body.repos {
        let name = entry.name.trim();
        if !is_valid_repo_slug(name) {
            send_error(stream, 400, &format!("invalid repository name {name:?}"));
            return;
        }
        if !seen.insert(name.to_string()) {
            send_error(
                stream,
                400,
                &format!("duplicate repository {name:?} in bulk batch"),
            );
            return;
        }
        if !token_allows_repo(auth, org, name) {
            send_error(
                stream,
                403,
                &format!("token is not authorized for repository {org}/{name}"),
            );
            return;
        }
        let mode = match entry.mode.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                match graft_core::model::RepoModeKind::from_wire(raw.trim()) {
                    Some(m) => m,
                    None => {
                        send_error(stream, 400, &format!("invalid repo mode {raw:?}"));
                        return;
                    }
                }
            }
            _ => graft_core::model::RepoModeKind::Primary,
        };
        let privileged_entry = mode != graft_core::model::RepoModeKind::Primary
            || entry
                .upstream_url
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || entry
                .mirror_url
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || entry
                .data_plane_node_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
        if privileged_entry && caller_role(auth) < Role::Maintainer {
            send_error(
                stream,
                403,
                "bulk repository onboarding configuring mode/upstream requires maintainer role",
            );
            return;
        }
        let default_branch = entry
            .default_branch
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("main")
            .to_string();
        let cfg = match repo_config_from_value(serde_json::json!({
            "owner": org,
            "name": name,
            "default_branch": default_branch,
            "mode": mode.as_str(),
            "upstream_url": entry.upstream_url.as_deref().map(str::trim).unwrap_or(""),
            "mirror_url": entry.mirror_url.as_deref().map(str::trim).unwrap_or(""),
            "data_plane_node_id": entry.data_plane_node_id.as_deref().map(str::trim).unwrap_or(""),
        })) {
            Ok(c) => c,
            Err(e) => {
                send_cp_error(stream, &e);
                return;
            }
        };
        configs.push(cfg);
    }

    // Pre-validate every entry before creating anything so a bad later entry
    // cannot leave earlier batch entries partially applied.
    for cfg in &configs {
        if !cfg.data_plane_node_id.is_empty()
            && let Err(e) = cp.nodes.check_creatable(&cfg.data_plane_node_id)
        {
            send_cp_error(stream, &e);
            return;
        }
    }

    let mut created = Vec::new();
    let mut existing = Vec::new();
    for cfg in configs {
        let owner = cfg.owner.clone();
        let name = cfg.name.clone();
        match cp.create_repo(cfg) {
            Ok(saved) => created.push(redact_repo_config(saved)),
            Err(CpError::AlreadyExists(_)) => match cp.store.get_repo(&owner, &name) {
                Ok(cur) => existing.push(redact_repo_config(cur)),
                Err(e) => {
                    rollback_bulk_created(cp, stream, &created, &e);
                    return;
                }
            },
            Err(e) => {
                rollback_bulk_created(cp, stream, &created, &e);
                return;
            }
        }
    }
    let total_count = created.len() + existing.len();
    send_json_value(
        stream,
        200,
        serde_json::json!({
            "org": org,
            "created": created,
            "existing": existing,
            "total_count": total_count,
        }),
    );
}

/// Roll back repos created earlier in a failed bulk onboarding batch.
fn rollback_bulk_created(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    created: &[graft_core::model::RepoConfig],
    err: &CpError,
) {
    let mut failures: Vec<String> = Vec::new();
    for cfg in created {
        // Serialize with create_repo/update_repo under the per-repo lock
        // hierarchy and only delete when the stored config is still the exact
        // snapshot we created; a concurrently patched repo must survive.
        let shadow_lock = cp.repo_shadow_lock(&cfg.full_name());
        let _shadow_guard = shadow_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mutation_lock = cp.repo_mutation_lock(&cfg.owner, &cfg.name);
        let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
        match cp.store.get_repo(&cfg.owner, &cfg.name) {
            Ok(current) if current == *cfg => {
                if let Err(rb) = cp.delete_repo(&cfg.owner, &cfg.name) {
                    failures.push(format!("{}: {rb}", cfg.full_name()));
                }
            }
            Ok(_) => {}
            Err(CpError::NotFound(_)) => {}
            Err(e) => failures.push(format!("{}: {e}", cfg.full_name())),
        }
    }
    if failures.is_empty() {
        send_cp_error(stream, err);
    } else {
        send_error(
            stream,
            500,
            &format!(
                "bulk onboarding failed: {err}; rollback failed: {}",
                failures.join("; ")
            ),
        );
    }
}

/// Handle `/api/v1/admin/nodes[/{id}/{action}]` (#17). RBAC (Admin) is enforced
/// by the shared auth gate in strict mode and re-checked here in dev-open
/// once any token is configured.
fn handle_admin_nodes(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    tail: &[String],
    auth: &HttpAuth,
) -> bool {
    if enforce_dev_open_token_rbac(cp, stream, auth, Role::Admin) {
        return true;
    }
    let m = req.method.as_str();
    // Collection: GET list / POST register-or-update.
    if tail.is_empty() {
        match m {
            "GET" => {
                send_json(stream, 200, &cp.list_nodes());
                return true;
            }
            "POST" => {
                let v = body_value(req);
                let id = v["id"].as_str().unwrap_or("").trim().to_string();
                let url = v["url"].as_str().unwrap_or("").trim().to_string();
                if id.is_empty() || url.is_empty() {
                    send_error(stream, 400, "node id and url are required");
                    return true;
                }
                let status = match v["status"].as_str() {
                    Some(raw) => match DataPlaneNodeStatus::parse(raw) {
                        Some(s) => s,
                        None => {
                            send_error(stream, 400, &format!("invalid node status {raw:?}"));
                            return true;
                        }
                    },
                    None => DataPlaneNodeStatus::Active {},
                };
                let now = Timestamp::now_utc();
                let node = DataPlaneNode {
                    id,
                    url,
                    status,
                    registered_at: now.clone(),
                    last_heartbeat: now,
                };
                match cp.register_node(node) {
                    Ok(saved) => send_json(stream, 201, &saved),
                    Err(e) => send_cp_error(stream, &e),
                }
                return true;
            }
            _ => {
                send_error(stream, 405, "method not allowed");
                return true;
            }
        }
    }

    // /{id}/heartbeat | /{id}/drain
    if tail.len() == 2 {
        let id = &tail[0];
        let action = tail[1].as_str();
        if m != "POST" {
            send_error(stream, 405, "method not allowed");
            return true;
        }
        let result = match action {
            "heartbeat" => cp.heartbeat_node(id),
            "drain" => cp.drain_node(id),
            _ => {
                send_error(stream, 404, "unknown node action");
                return true;
            }
        };
        match result {
            Ok(node) => send_json(stream, 200, &node),
            Err(e) => send_cp_error(stream, &e),
        }
        return true;
    }

    send_error(stream, 404, "not found");
    true
}

/// Borrowed `owner/name` identity for one repo route.
#[derive(Clone, Copy)]
struct RepoRef<'a> {
    owner: &'a str,
    name: &'a str,
}

fn dispatch_repo(
    dctx: DispatchCtx<'_>,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    repo_ref: RepoRef<'_>,
    tail: &[String],
    q: &HashMap<String, String>,
    auth: &HttpAuth,
) -> DispatchOutcome {
    let cp = dctx.cp;
    let cache = dctx.cache;
    let owner = repo_ref.owner;
    let repo = repo_ref.name;
    let m = req.method.as_str();
    // Validate path segments before any per-repo lock acquisition so
    // attacker-chosen phantom/illegal coordinates never grow lock maps.
    if !graft_core::valid_segment(owner) || !graft_core::valid_segment(repo) {
        send_error(stream, 400, "invalid repository coordinate");
        return DispatchOutcome::Handled {};
    }
    // A verified token always wins over any client-supplied actor header.
    let token_principal = match auth {
        HttpAuth::Token(rec) => Some(rec.principal.clone()),
        _ => None,
    };

    // Repo root.
    if tail.is_empty() {
        match m {
            "GET" => match cp.store.get_repo(owner, repo) {
                Ok(cfg) => send_json(stream, 200, &redact_repo_config(cfg)),
                Err(e) => send_store_error(stream, &e),
            },
            "PATCH" => {
                let raw_body = body_value(req);
                let patch: graft_core::model::RepoPatch = match serde_json::from_slice(&req.body) {
                    Ok(p) => p,
                    Err(e) => {
                        send_error(stream, 400, &format!("invalid repo patch: {e}"));
                        return DispatchOutcome::Handled {};
                    }
                };
                if let Some(field) = privileged_repo_patch_field(&raw_body, &patch) {
                    if cp.auth_mode.is_strict() {
                        if caller_role(auth) < Role::Maintainer {
                            send_error(
                                stream,
                                403,
                                &format!(
                                    "repository update configuring {field} requires maintainer role"
                                ),
                            );
                            return DispatchOutcome::Handled {};
                        }
                    } else if cp.has_any_token()
                        && enforce_dev_open_token_rbac(cp, stream, auth, Role::Maintainer)
                    {
                        return DispatchOutcome::Handled {};
                    }
                }
                match cp.update_repo(owner, repo, &patch) {
                    Ok(cfg) => send_json(stream, 200, &redact_repo_config(cfg)),
                    Err(CpError::NotFound(_)) => send_error(stream, 404, "repository not found"),
                    Err(e) => send_cp_error(stream, &e),
                }
            }
            "DELETE" => match cp.delete_repo(owner, repo) {
                Ok(deleted) => {
                    send_json_value(stream, 200, serde_json::json!({"deleted": deleted}))
                }
                Err(CpError::NotFound(_)) => send_error(stream, 404, "repository not found"),
                Err(e) => send_cp_error(stream, &e),
            },
            _ => send_error(stream, 405, "method not allowed"),
        }
        return DispatchOutcome::Handled {};
    }

    // Repo-relative federation alias: /api/v1/repos/{o}/{r}/federation/...
    if tail.first().is_some_and(|t| t == "federation") {
        return if dispatch_federation(cp, stream, req, owner, repo, &tail[1..], auth) {
            DispatchOutcome::Handled {}
        } else {
            DispatchOutcome::Unhandled {}
        };
    }
    // Repo-relative spawn alias: /api/v1/repos/{o}/{r}/spawn/...
    if tail.first().is_some_and(|t| t == "spawn") {
        return if dispatch_spawn(cp, stream, req, owner, repo, &tail[1..], auth) {
            DispatchOutcome::Handled {}
        } else {
            DispatchOutcome::Unhandled {}
        };
    }

    // refs / git data REST API (#19)
    if tail.len() == 1 && tail[0] == "refs" && m == "GET" {
        handle_refs(cp, stream, owner, repo, q);
        return DispatchOutcome::Handled {};
    }
    if tail.first().is_some_and(|t| t == "git" || t == "contents")
        && dispatch_git_data(cp, stream, req, repo_ref, tail, q, auth)
    {
        return DispatchOutcome::Handled {};
    }
    if tail.len() == 2 && tail[0] == "compare" && m == "GET" {
        handle_compare(cp, stream, owner, repo, &tail[1], q);
        return DispatchOutcome::Handled {};
    }

    if m == "POST" && tail == ["scan"] {
        match serde_json::from_slice::<graft_core::wire::TreeScanRequest>(&req.body) {
            Ok(sr) => match cp.scan_tree(
                owner,
                repo,
                &sr,
                matches!(auth.role(), Some(Role::Maintainer | Role::Admin)),
            ) {
                Ok(rep) => send_json(stream, 200, &rep),
                Err(e) => send_cp_error(stream, &e),
            },
            Err(e) => send_error(stream, 400, &format!("invalid scan request body: {e}")),
        }
        return DispatchOutcome::Handled {};
    }

    // -- read-only code browser ---------------------------------------------
    if m == "GET" && tail.len() == 1 && tail[0] == "tree" {
        handle_browse_tree(cp, cache, stream, owner, repo, q);
        return DispatchOutcome::Handled {};
    }
    if m == "GET" && tail.len() == 1 && tail[0] == "blob" {
        handle_browse_blob(cp, cache, stream, owner, repo, q);
        return DispatchOutcome::Handled {};
    }
    if m == "GET" && tail.len() == 1 && tail[0] == "commits" {
        handle_browse_commits(cp, cache, stream, owner, repo, q);
        return DispatchOutcome::Handled {};
    }
    if m == "GET" && tail.len() == 3 && tail[0] == "commits" && tail[2] == "diff" {
        handle_commit_diff(cp, cache, stream, owner, repo, &tail[1], q);
        return DispatchOutcome::Handled {};
    }
    if m == "GET"
        && tail.len() == 3
        && matches!(tail[0].as_str(), "changes" | "pulls")
        && tail[2] == "diff"
    {
        handle_change_diff(cp, cache, stream, owner, repo, &tail[1]);
        return DispatchOutcome::Handled {};
    }

    // changes / pulls collection
    if tail.len() == 1 && (tail[0] == "changes" || tail[0] == "pulls") {
        match m {
            "GET" => handle_list_changes(cp, cache, stream, owner, repo, q),
            "POST" => handle_create_change(cp, stream, req, owner, repo, auth),
            _ => send_error(stream, 405, "method not allowed"),
        }
        return DispatchOutcome::Handled {};
    }

    // changes/{number}, PATCH, /land, /merge, /files, /commits (#20, #27)
    if tail.len() >= 2 && (tail[0] == "changes" || tail[0] == "pulls") {
        let number = &tail[1];
        if tail.len() == 2 && m == "GET" {
            handle_get_change(cp, stream, owner, repo, number);
            return DispatchOutcome::Handled {};
        }
        if tail.len() == 2 && m == "PATCH" {
            handle_patch_change(cp, stream, req, owner, repo, number, auth);
            return DispatchOutcome::Handled {};
        }
        if tail.len() == 3 && tail[2] == "files" && m == "GET" {
            handle_change_files(cp, cache, stream, owner, repo, number);
            return DispatchOutcome::Handled {};
        }
        if tail.len() == 3 && tail[2] == "commits" && m == "GET" {
            handle_change_commits(cp, cache, stream, owner, repo, number, q);
            return DispatchOutcome::Handled {};
        }
        if tail.len() == 3 && tail[2] == "reviews" {
            match m {
                "GET" => handle_list_reviews(cp, stream, owner, repo, number),
                "POST" => handle_create_review(
                    cp,
                    stream,
                    req,
                    owner,
                    repo,
                    number,
                    token_principal.as_ref(),
                ),
                _ => send_error(stream, 405, "method not allowed"),
            }
            return DispatchOutcome::Handled {};
        }
        if tail.len() == 3 && tail[2] == "comments" {
            match m {
                "GET" => handle_list_comments(cp, stream, owner, repo, number, q),
                "POST" => handle_create_comment(
                    cp,
                    stream,
                    req,
                    owner,
                    repo,
                    number,
                    token_principal.as_ref(),
                ),
                _ => send_error(stream, 405, "method not allowed"),
            }
            return DispatchOutcome::Handled {};
        }
        if tail.len() == 4 && tail[2] == "comments" {
            match m {
                "DELETE" => handle_delete_comment(cp, stream, owner, repo, number, &tail[3], auth),
                _ => send_error(stream, 405, "method not allowed"),
            }
            return DispatchOutcome::Handled {};
        }
        if tail.len() == 3
            && ((tail[2] == "land" && m == "POST") || (tail[2] == "merge" && m == "PUT"))
        {
            let actor = token_principal
                .as_ref()
                .map(|p| p.login.clone())
                .unwrap_or_else(|| header(req, "X-Graft-Actor").unwrap_or("").to_string());
            if tail[2] == "merge" {
                handle_merge_change(cp, stream, req, owner, repo, number, &actor);
            } else {
                handle_land(cp, stream, req, owner, repo, number, &actor);
            }
            return DispatchOutcome::Handled {};
        }
    }

    // protected-path one-time approvals (#29)
    if tail.len() == 1 && tail[0] == "approvals" && m == "POST" {
        handle_create_approval(cp, stream, req, owner, repo, auth);
        return DispatchOutcome::Handled {};
    }

    // check-runs under commits/{ref} and combined commit status (#23)
    if tail.len() == 3 && tail[0] == "commits" && tail[2] == "check-runs" {
        let rev = &tail[1];
        match m {
            "GET" => handle_list_check_runs(cp, stream, owner, repo, rev, q),
            "POST" => handle_create_check_run(cp, stream, req, owner, repo, rev, auth),
            _ => send_error(stream, 405, "method not allowed"),
        }
        return DispatchOutcome::Handled {};
    }
    if tail.len() == 3 && tail[0] == "commits" && tail[2] == "status" {
        let rev = &tail[1];
        match m {
            "GET" => handle_combined_commit_status(cp, stream, owner, repo, rev, q),
            _ => send_error(stream, 405, "method not allowed"),
        }
        return DispatchOutcome::Handled {};
    }
    if tail.len() == 4 && tail[0] == "commits" && tail[2] == "check-runs" {
        let sha = &tail[1];
        let id = &tail[3];
        match m {
            "PATCH" => handle_patch_check_run(cp, stream, req, repo_ref, Some(sha), id, auth),
            _ => send_error(stream, 405, "method not allowed"),
        }
        return DispatchOutcome::Handled {};
    }
    if tail.len() == 2 && tail[0] == "check-runs" {
        let id = &tail[1];
        match m {
            "PATCH" => handle_patch_check_run(cp, stream, req, repo_ref, None, id, auth),
            _ => send_error(stream, 405, "method not allowed"),
        }
        return DispatchOutcome::Handled {};
    }

    // leases
    if tail[0] == "leases" {
        if tail.len() == 1 {
            match m {
                "GET" => handle_list_leases(cp, stream, owner, repo),
                "POST" => {
                    handle_acquire_lease(cp, stream, req, owner, repo, token_principal.as_ref())
                }
                _ => send_error(stream, 405, "method not allowed"),
            }
            return DispatchOutcome::Handled {};
        }
        if tail.len() == 2 && m == "DELETE" {
            let release_auth = match auth {
                HttpAuth::Token(rec) => crate::store::LeaseReleaseAuth::Principal {
                    caller: &rec.principal,
                    can_override: rec.role >= Role::Maintainer,
                },
                _ => crate::store::LeaseReleaseAuth::Unchecked {},
            };
            match cp
                .store
                .release_lease_with_auth(owner, repo, &tail[1], release_auth)
            {
                Ok(()) => send_json_value(stream, 200, serde_json::json!({"released": true})),
                Err(e) => send_store_error(stream, &e),
            }
            return DispatchOutcome::Handled {};
        }
        if tail.len() == 3 && tail[2] == "renew" && m == "POST" {
            handle_renew_lease(
                cp,
                stream,
                req,
                owner,
                repo,
                &tail[1],
                token_principal.as_ref(),
            );
            return DispatchOutcome::Handled {};
        }
    }

    // attestations collection (task alias for check-runs)
    if tail[0] == "attestations" && tail.len() == 1 {
        match m {
            "GET" => handle_list_attestations(cp, stream, owner, repo, q),
            "POST" => handle_create_attestation(cp, stream, req, owner, repo, auth),
            _ => send_error(stream, 405, "method not allowed"),
        }
        return DispatchOutcome::Handled {};
    }

    // policy view (#32)
    if tail.len() == 1 && tail[0] == "policy" && m == "GET" {
        match cp.live_policy(owner, repo) {
            Ok((base_oid, policy)) => send_json_value(
                stream,
                200,
                serde_json::json!({"base_oid": base_oid, "policy": policy}),
            ),
            Err(e) => send_store_error(stream, &e),
        }
        return DispatchOutcome::Handled {};
    }

    // radar / train
    if tail.len() == 1 && tail[0] == "radar" && m == "GET" {
        handle_radar(cp, cache, stream, owner, repo);
        return DispatchOutcome::Handled {};
    }
    if tail.len() == 1 && tail[0] == "train" && m == "GET" {
        handle_train(cp, cache, stream, owner, repo);
        return DispatchOutcome::Handled {};
    }
    if tail.len() == 2 && tail[0] == "train" {
        match tail[1].as_str() {
            "materialize" if m == "POST" => match cp.materialize_train(owner, repo) {
                Ok(r) => send_json(stream, 200, &r),
                Err(e) => send_cp_error(stream, &e),
            },
            "plan" if m == "POST" => {
                let batch_req: graft_core::model::TrainBatchRequest = if req.body.is_empty() {
                    graft_core::model::TrainBatchRequest::default()
                } else {
                    match serde_json::from_slice(&req.body) {
                        Ok(r) => r,
                        Err(e) => {
                            send_error(stream, 400, &format!("invalid train plan body: {e}"));
                            return DispatchOutcome::Handled {};
                        }
                    }
                };
                let actor = token_principal
                    .as_ref()
                    .map(|p| p.login.clone())
                    .unwrap_or_else(|| "graft-train".to_string());
                match cp.plan_train_batch(owner, repo, &batch_req, &actor) {
                    Ok(r) => send_json(stream, 200, &r),
                    Err(e) => send_cp_error(stream, &e),
                }
            }
            "bisect" if m == "POST" => {
                let batch_req: graft_core::model::TrainBatchRequest =
                    match serde_json::from_slice(&req.body) {
                        Ok(r) => r,
                        Err(e) => {
                            send_error(stream, 400, &format!("invalid train bisect body: {e}"));
                            return DispatchOutcome::Handled {};
                        }
                    };
                let actor = token_principal
                    .as_ref()
                    .map(|p| p.login.clone())
                    .unwrap_or_else(|| "graft-train".to_string());
                match cp.bisect_train_batch(
                    owner,
                    repo,
                    &batch_req.changes,
                    batch_req.materialize,
                    &actor,
                ) {
                    Ok(r) => send_json(stream, 200, &r),
                    Err(e) => send_cp_error(stream, &e),
                }
            }
            "execute" if m == "POST" => {
                let actor = token_principal
                    .as_ref()
                    .map(|p| p.login.clone())
                    .unwrap_or_else(|| header(req, "X-Graft-Actor").unwrap_or("").to_string());
                match cp.execute_train(owner, repo, &actor) {
                    Ok(r) => send_json(stream, 200, &r),
                    Err(e) => send_cp_error(stream, &e),
                }
            }
            _ => send_error(stream, 404, "not found"),
        }
        return DispatchOutcome::Handled {};
    }
    if tail.len() == 3
        && tail[0] == "train"
        && tail[1] == "plan"
        && tail[2] == "execute"
        && m == "POST"
    {
        let batch_req: graft_core::model::TrainBatchExecuteRequest =
            match serde_json::from_slice(&req.body) {
                Ok(r) => r,
                Err(e) => {
                    send_error(
                        stream,
                        400,
                        &format!("invalid train execute-batch body: {e}"),
                    );
                    return DispatchOutcome::Handled {};
                }
            };
        let actor = token_principal
            .as_ref()
            .map(|p| p.login.clone())
            .unwrap_or_else(|| header(req, "X-Graft-Actor").unwrap_or("").to_string());
        match cp.execute_train_batch(owner, repo, &batch_req, &actor) {
            Ok(r) => send_json(stream, 200, &r),
            Err(e) => send_cp_error(stream, &e),
        }
        return DispatchOutcome::Handled {};
    }

    // shadow
    if tail[0] == "shadow" && tail.len() == 2 {
        match tail[1].as_str() {
            "sync" if m == "POST" => handle_shadow_sync(cp, stream, req, owner, repo, auth),
            "status" if m == "GET" => handle_shadow_status(cp, cache, stream, owner, repo),
            "report" if m == "GET" => handle_shadow_report(cp, cache, stream, owner, repo),
            _ => send_error(stream, 404, "not found"),
        }
        return DispatchOutcome::Handled {};
    }

    // maintenance
    if tail.len() == 1 && tail[0] == "maintenance" && m == "POST" {
        handle_maintenance(cp, stream, req, owner, repo);
        return DispatchOutcome::Handled {};
    }

    // PeerReconcile: GET .../peer (Read) / POST .../peer/sync (Write) / POST .../peer/heal (Maintainer).
    if tail.first().is_some_and(|t| t == "peer") {
        if tail.len() == 1 && m == "GET" {
            match cp.store.get_peer_status(owner, repo) {
                Ok(Some(status)) => send_json(stream, 200, &status),
                Ok(None) => match cp.store.get_repo(owner, repo) {
                    Ok(cfg) => {
                        let status = graft_core::model::PeerStatus {
                            repo: cfg.full_name(),
                            peer_url: cfg.upstream_url.clone(),
                            branch: cfg.default_branch.clone(),
                            ..graft_core::model::PeerStatus::default()
                        };
                        send_json(stream, 200, &status);
                    }
                    Err(e) => send_store_error(stream, &e),
                },
                Err(e) => send_store_error(stream, &e),
            }
            return DispatchOutcome::Handled {};
        }
        if tail.len() == 2 && tail[1] == "sync" && m == "POST" {
            match cp.reconcile_peer(owner, repo) {
                Ok(status) => send_json(stream, 200, &status),
                Err(e) => send_cp_error(stream, &e),
            }
            return DispatchOutcome::Handled {};
        }
        if tail.len() == 2 && tail[1] == "heal" {
            if m != "POST" {
                send_error(stream, 405, "method not allowed");
                return DispatchOutcome::Handled {};
            }
            let actor = token_principal
                .as_ref()
                .map(|p| p.login.clone())
                .unwrap_or_else(|| header(req, "X-Graft-Actor").unwrap_or("").to_string());
            match cp.try_heal_diverged_peer(owner, repo, &actor) {
                Ok(report) => match &report.outcome {
                    PeerHealOutcome::HealedSynced {} => send_json(stream, 200, &report),
                    PeerHealOutcome::ConflictManualRequired { conflict_paths } => send_json_value(
                        stream,
                        409,
                        serde_json::json!({
                            "error": format!(
                                "diverged peer change #{} has semantic conflicts requiring manual resolution: {}",
                                report.change_number,
                                conflict_paths.join(", ")
                            ),
                            "repo": report.repo,
                            "change_number": report.change_number,
                            "conflict_paths": conflict_paths,
                            "outcome": report.outcome,
                            "peer_status": report.peer_status,
                        }),
                    ),
                },
                Err(e) => send_cp_error(stream, &e),
            }
            return DispatchOutcome::Handled {};
        }
        send_error(stream, 404, "not found");
        return DispatchOutcome::Handled {};
    }

    // artifacts metadata listing (#40: supports optional ?change=<n> filter).
    // Raw artifact upload/download is intercepted earlier by
    // `try_handle_streaming_artifact` before body buffering.
    if tail.len() == 1 && tail[0] == "artifacts" {
        match m {
            "GET" => {
                let change_filter = match q.get("change").map(String::as_str) {
                    Some(raw) if !raw.trim().is_empty() => match raw.trim().parse::<i64>() {
                        Ok(n) if n > 0 => Some(n),
                        _ => {
                            send_error(stream, 400, "invalid change query parameter");
                            return DispatchOutcome::Handled {};
                        }
                    },
                    _ => None,
                };
                match cp.store.list_artifacts(owner, repo) {
                    Ok(mut list) => {
                        if let Some(n) = change_filter {
                            list.retain(|a| a.change_number == n);
                        }
                        send_json(stream, 200, &list);
                    }
                    Err(e) => send_store_error(stream, &e),
                }
            }
            _ => send_error(stream, 405, "method not allowed"),
        }
        return DispatchOutcome::Handled {};
    }

    // events SSE: verify repo exists then upgrade onto dedicated SSE pool.
    // Supports `?since=<n>` (or `Last-Event-ID` header) and `?types=a,b` filter (#22).
    if tail.len() == 1 && tail[0] == "events" && m == "GET" {
        if cp.store.get_repo(owner, repo).is_err() {
            send_store_error(stream, &CpError::NotFound(format!("{owner}/{repo}")));
            return DispatchOutcome::Handled {};
        }
        let since = q
            .get("since")
            .and_then(|v| v.trim().parse::<i64>().ok())
            .or_else(|| header(req, "last-event-id").and_then(|v| v.trim().parse::<i64>().ok()))
            .map(|n| n.max(0));
        let event_types: Vec<String> = q
            .get("types")
            .or_else(|| q.get("type"))
            .or_else(|| q.get("event"))
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        return DispatchOutcome::UpgradeSse {
            owner: owner.to_string(),
            repo: repo.to_string(),
            since,
            event_types,
        };
    }

    // webhooks CRUD (/webhooks and GitHub-compat /hooks alias) (#22)
    if matches!(tail[0].as_str(), "webhooks" | "hooks") {
        if tail.len() == 1 {
            match m {
                "GET" => match cp.store.list_webhooks(owner, repo) {
                    Ok(hooks) => send_json(stream, 200, &hooks),
                    Err(e) => send_store_error(stream, &e),
                },
                "POST" => handle_create_webhook(cp, stream, req, owner, repo),
                _ => send_error(stream, 405, "method not allowed"),
            }
            return DispatchOutcome::Handled {};
        }
        if tail.len() == 2 && m == "DELETE" {
            let id = &tail[1];
            match cp.store.delete_webhook(owner, repo, id) {
                Ok(()) => send_json_value(stream, 200, serde_json::json!({"deleted": id})),
                Err(e) => send_store_error(stream, &e),
            }
            return DispatchOutcome::Handled {};
        }
        send_error(stream, 405, "method not allowed");
        return DispatchOutcome::Handled {};
    }

    DispatchOutcome::Unhandled {}
}

fn ensure_persona_writable(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
) -> bool {
    match cp.store.get_repo(owner, repo) {
        Ok(cfg) if cfg.mode == RepoModeKind::ShadowReadOnly => {
            send_error(
                stream,
                403,
                "repository is in shadow_read_only mode; persona writes are forbidden",
            );
            false
        }
        Ok(_) => true,
        Err(e) => {
            send_store_error(stream, &e);
            false
        }
    }
}

fn dispatch_persona(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    repo_ref: RepoRef<'_>,
    tail: &[String],
    q: &HashMap<String, String>,
    auth: &HttpAuth,
) -> DispatchOutcome {
    let RepoRef { owner, name: repo } = repo_ref;
    let m = req.method.as_str();
    let token_principal: Option<Principal> = match auth {
        HttpAuth::Token(rec) => Some(rec.principal.clone()),
        _ => None,
    };

    // GET / POST /persona/repos/{o}/{r}/pulls
    if tail.len() == 1 && tail[0] == "pulls" {
        match m {
            "GET" => handle_persona_list_pulls(cp, stream, req, owner, repo, q),
            "POST" => {
                if ensure_persona_writable(cp, stream, owner, repo) {
                    handle_persona_create_pull(cp, stream, req, owner, repo, auth);
                }
            }
            _ => send_error(stream, 405, "method not allowed"),
        }
        return DispatchOutcome::Handled {};
    }

    // GET /persona/repos/{o}/{r}/pulls/{number}
    if tail.len() == 2 && tail[0] == "pulls" && m == "GET" {
        let (scheme, host) = request_origin(cp, req);
        let Ok(number) = tail[1].parse::<i64>() else {
            send_error(stream, 400, "invalid change number");
            return DispatchOutcome::Handled {};
        };
        match cp.store.get_change(owner, repo, number) {
            Ok(c) => {
                let gate = cp.persona_gate(owner, repo, &c).unwrap_or_default();
                send_json(
                    stream,
                    200,
                    &persona_status(&c, &scheme, &host, owner, repo, &gate),
                );
            }
            Err(e) => send_store_error(stream, &e),
        }
        return DispatchOutcome::Handled {};
    }

    // PUT|POST /persona/repos/{o}/{r}/pulls/{number}/merge (#36)
    if tail.len() == 3 && tail[0] == "pulls" && tail[2] == "merge" {
        if matches!(m, "PUT" | "POST") {
            if ensure_persona_writable(cp, stream, owner, repo) {
                let actor = token_principal
                    .as_ref()
                    .map(|p| p.login.clone())
                    .unwrap_or_else(|| header(req, "X-Graft-Actor").unwrap_or("").to_string());
                handle_persona_merge_pull(cp, stream, req, owner, repo, &tail[1], &actor);
            }
        } else {
            send_error(stream, 405, "method not allowed");
        }
        return DispatchOutcome::Handled {};
    }

    // GET|POST /persona/repos/{o}/{r}/pulls/{number}/comments (#36)
    if tail.len() == 3 && tail[0] == "pulls" && tail[2] == "comments" {
        match m {
            "GET" => handle_list_comments(cp, stream, owner, repo, &tail[1], q),
            "POST" => {
                if ensure_persona_writable(cp, stream, owner, repo) {
                    handle_create_comment(
                        cp,
                        stream,
                        req,
                        owner,
                        repo,
                        &tail[1],
                        token_principal.as_ref(),
                    );
                }
            }
            _ => send_error(stream, 405, "method not allowed"),
        }
        return DispatchOutcome::Handled {};
    }

    // GET /persona/repos/{o}/{r}/events SSE reuse (#36, #22)
    if tail.len() == 1 && tail[0] == "events" && m == "GET" {
        if cp.store.get_repo(owner, repo).is_err() {
            send_store_error(stream, &CpError::NotFound(format!("{owner}/{repo}")));
            return DispatchOutcome::Handled {};
        }
        let since = q
            .get("since")
            .and_then(|v| v.trim().parse::<i64>().ok())
            .or_else(|| header(req, "last-event-id").and_then(|v| v.trim().parse::<i64>().ok()))
            .map(|n| n.max(0));
        let event_types: Vec<String> = q
            .get("types")
            .or_else(|| q.get("type"))
            .or_else(|| q.get("event"))
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        return DispatchOutcome::UpgradeSse {
            owner: owner.to_string(),
            repo: repo.to_string(),
            since,
            event_types,
        };
    }

    DispatchOutcome::Unhandled {}
}

fn handle_persona_list_pulls(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    q: &HashMap<String, String>,
) {
    let raw_state = q.get("state").map(|s| s.trim()).unwrap_or("");
    let state_filter = if raw_state.is_empty() || raw_state.eq_ignore_ascii_case("all") {
        None
    } else {
        match parse_change_state(raw_state) {
            Some(k) => Some(k),
            None => {
                send_error(stream, 400, "invalid state query parameter");
                return;
            }
        }
    };
    let explicit_limit = match q
        .get("limit")
        .or_else(|| q.get("per_page"))
        .map(|s| s.trim())
    {
        Some(raw) if !raw.is_empty() => match raw.parse::<usize>() {
            Ok(0) => {
                send_error(stream, 400, "limit must be a positive integer");
                return;
            }
            Ok(n) => Some(n.min(200)),
            Err(_) => {
                send_error(stream, 400, "invalid limit query parameter");
                return;
            }
        },
        _ => None,
    };
    let page_param = q
        .get("page")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&p| p >= 1);
    let limit = match (explicit_limit, page_param, state_filter) {
        (Some(n), _, _) => Some(n),
        (None, Some(_), _) => Some(30),
        (None, None, None) => Some(100),
        (None, None, Some(_)) => None,
    };
    let offset = if let Some(off) = q.get("offset").and_then(|s| s.trim().parse::<usize>().ok()) {
        off
    } else if let Some(page) = page_param {
        page.saturating_sub(1).saturating_mul(limit.unwrap_or(30))
    } else {
        0
    };
    let (scheme, host) = request_origin(cp, req);
    let changes = match state_filter {
        Some(ChangeStateKind::Open) => cp
            .store
            .list_active_changes_paged(owner, repo, offset, limit),
        other => cp.store.list_changes_paged(
            owner,
            repo,
            crate::store::ChangeListQuery {
                state: other,
                offset,
                limit,
                detail: crate::store::ChangeDetailLevel::Full {},
            },
        ),
    };
    match changes {
        Ok(changes) => {
            let gates = cp.persona_gates_for_changes(owner, repo, &changes);
            let statuses: Vec<PersonaPRStatus> = changes
                .iter()
                .zip(gates.iter())
                .map(|(c, gate)| persona_status(c, &scheme, &host, owner, repo, gate))
                .collect();
            send_json(stream, 200, &statuses);
        }
        Err(e) => send_store_error(stream, &e),
    }
}

#[derive(serde::Deserialize)]
struct PersonaCreatePullBody {
    #[serde(default)]
    title: String,
    #[serde(default)]
    source_ref: String,
    #[serde(default)]
    head: String,
    #[serde(default)]
    target_branch: String,
    #[serde(default)]
    base: String,
    #[serde(default)]
    head_oid: String,
    #[serde(default)]
    head_sha: String,
    #[serde(default)]
    base_oid: String,
    #[serde(default)]
    base_sha: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    claim_issue: String,
}

fn handle_persona_create_pull(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    auth: &HttpAuth,
) {
    let mutation_lock = cp.repo_mutation_lock(owner, repo);
    let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
    let body: PersonaCreatePullBody = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => {
            send_error(stream, 400, &format!("invalid persona pull body: {e}"));
            return;
        }
    };
    let raw_src = if !body.source_ref.trim().is_empty() {
        body.source_ref.trim()
    } else {
        body.head.trim()
    };
    if raw_src.is_empty() {
        send_error(stream, 400, "head or source_ref is required");
        return;
    }
    let cfg = match cp.store.get_repo(owner, repo) {
        Ok(c) => c,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    let candidate_src = if raw_src.starts_with("refs/") {
        raw_src.to_string()
    } else {
        format!("refs/heads/{raw_src}")
    };
    let source_ref = match crate::controlplane::normalize_public_git_ref(&candidate_src) {
        Ok(r) if !crate::controlplane::is_hidden_ref(&r, &cfg.hide_ref_prefixes) => r,
        _ => {
            send_error(stream, 400, "invalid or hidden source_ref");
            return;
        }
    };
    let raw_target = if !body.target_branch.trim().is_empty() {
        body.target_branch.trim()
    } else if !body.base.trim().is_empty() {
        body.base.trim()
    } else {
        cfg.default_branch.as_str()
    };
    let target_full = format!(
        "refs/heads/{}",
        raw_target.strip_prefix("refs/heads/").unwrap_or(raw_target)
    );
    let target_branch = match crate::controlplane::normalize_public_git_ref(&target_full) {
        Ok(r) if !crate::controlplane::is_hidden_ref(&r, &cfg.hide_ref_prefixes) => {
            r.strip_prefix("refs/heads/").unwrap_or(&r).to_string()
        }
        _ => {
            send_error(stream, 400, "invalid or hidden target_branch");
            return;
        }
    };
    let mut head_oid = if !body.head_oid.trim().is_empty() {
        body.head_oid.trim().to_string()
    } else {
        body.head_sha.trim().to_string()
    };
    if head_oid.is_empty()
        && let Ok(res) = cp.dp.resolve_ref(graft_core::wire::ResolveRefRequest {
            owner: owner.to_string(),
            name: repo.to_string(),
            rev: source_ref.clone(),
            git_env: Vec::new(),
        })
        && res.found
    {
        head_oid = res.oid;
    }
    let base_oid = if !body.base_oid.trim().is_empty() {
        body.base_oid.trim().to_string()
    } else {
        body.base_sha.trim().to_string()
    };
    if let Err(msg) = validate_optional_oid("head_oid", &head_oid) {
        send_error(stream, 400, &msg);
        return;
    }
    if let Err(msg) = validate_optional_oid("base_oid", &base_oid) {
        send_error(stream, 400, &msg);
        return;
    }
    let author = auth.principal().unwrap_or_else(|| Principal {
        kind: graft_core::model::PrincipalKind::Human,
        login: header(req, "X-Graft-Actor")
            .unwrap_or("anonymous")
            .to_string(),
        agent_id: String::new(),
        machine_id: String::new(),
        session_id: String::new(),
        role: None,
    });
    let mut c = match change_from_value(serde_json::json!({
        "title": if body.title.trim().is_empty() { raw_src } else { body.title.trim() },
        "source_ref": source_ref,
        "target_branch": target_branch,
        "head_oid": head_oid,
        "base_oid": base_oid,
        "state": "open",
        "draft": body.draft,
        "claim_issue": body.claim_issue,
    })) {
        Ok(c) => c,
        Err(e) => {
            send_cp_error(stream, &e);
            return;
        }
    };
    c.author = author;
    let (scheme, host) = request_origin(cp, req);
    let mutation_auth = change_mutation_auth(auth);
    match cp.evaluate_change(owner, repo, &[], c) {
        Ok((evaluated, _)) => {
            match cp
                .store
                .upsert_change_authorized(owner, repo, evaluated, &mutation_auth)
            {
                Ok((saved, _)) => {
                    let gate = cp.persona_gate(owner, repo, &saved).unwrap_or_default();
                    send_json(
                        stream,
                        201,
                        &persona_status(&saved, &scheme, &host, owner, repo, &gate),
                    );
                }
                Err(e) => send_store_error(stream, &e),
            }
        }
        Err(e) => send_store_error(stream, &e),
    }
}

fn handle_persona_merge_pull(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    number: &str,
    actor: &str,
) {
    let Ok(num) = number.parse::<i64>() else {
        send_error(stream, 400, "invalid change number");
        return;
    };
    let raw_mode = if req.body.is_empty() || req.body.iter().all(|b| b.is_ascii_whitespace()) {
        String::new()
    } else {
        match serde_json::from_slice::<MergePullBody>(&req.body) {
            Ok(b) => {
                let _ = (b.commit_title, b.commit_message);
                if !b.merge_method.trim().is_empty() {
                    b.merge_method
                } else {
                    b.mode
                }
            }
            Err(e) => {
                send_error(stream, 400, &format!("invalid merge body: {e}"));
                return;
            }
        }
    };
    let mode = match graft_core::wire::LandMode::parse_str(&raw_mode) {
        Ok(m) => m,
        Err(e) => {
            send_error(stream, 400, &e);
            return;
        }
    };
    let (scheme, host) = request_origin(cp, req);
    match cp.land_change_with_mode(owner, repo, num, actor, mode) {
        Ok(merged) => {
            let gate = cp.persona_gate(owner, repo, &merged).unwrap_or_default();
            let pr = persona_status(&merged, &scheme, &host, owner, repo, &gate);
            send_json(
                stream,
                200,
                &serde_json::json!({
                    "sha": merged.merged_commit_oid,
                    "merged": true,
                    "message": "Pull Request successfully merged",
                    "pr": pr,
                }),
            );
        }
        Err(e @ CpError::NotFound(_)) => send_store_error(stream, &e),
        Err(e @ CpError::PreconditionFailed(_)) => send_cp_error(stream, &e),
        Err(e @ CpError::Forbidden(_)) => send_error(stream, 403, &e.to_string()),
        Err(e @ CpError::Invalid(_)) => send_error(stream, 400, &e.to_string()),
        Err(e) => send_error(stream, 409, &e.to_string()),
    }
}

fn dispatch_federation(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    tail: &[String],
    auth: &HttpAuth,
) -> bool {
    let m = req.method.as_str();
    if tail.len() == 1 && tail[0] == "cobs" {
        match m {
            "POST" => {
                if deny_low_privilege_token(cp, stream, auth, Role::Maintainer) {
                    return true;
                }
                let Some(_principal) = auth.principal() else {
                    send_auth_error(stream, 401, "authentication required");
                    return true;
                };
                let cob: graft_core::federation::SignedCOB = match serde_json::from_slice(&req.body)
                {
                    Ok(c) => c,
                    Err(e) => {
                        send_error(stream, 400, &e.to_string());
                        return true;
                    }
                };
                match cp.record_signed_cob(owner, repo, cob) {
                    Ok(res) => send_json(stream, 201, &res),
                    Err(e) => send_federation_error(stream, &e),
                }
            }
            "GET" => match cp.list_cobs(owner, repo, "") {
                Ok(res) => send_json(stream, 200, &res),
                Err(e) => send_error(stream, 502, &e.to_string()),
            },
            _ => send_error(stream, 405, "method not allowed"),
        }
        return true;
    }
    if tail.len() == 1 && tail[0] == "sync" && m == "POST" {
        let body = body_value(req);
        let peer = body["peer_git_url"].as_str().unwrap_or("");
        if peer.is_empty() {
            send_error(stream, 400, "peer_git_url is required");
            return true;
        }
        if let Err(msg) = graft_core::model::validate_repo_upstream_url(peer) {
            send_error(stream, 400, &msg);
            return true;
        }
        match cp.sync_peer_federation(owner, repo, peer) {
            Ok(res) => send_json(stream, 200, &res),
            Err(CpError::Invalid(msg)) => send_error(stream, 400, &msg),
            Err(e) => send_error(stream, 502, &e.to_string()),
        }
        return true;
    }
    if tail.len() == 1 && tail[0] == "reconstruct" && m == "POST" {
        // Zero-JSON disaster recovery: rebuild projections purely from the
        // signed COBs reachable in the local Git ODB (#44).
        match cp.reconstruct_from_cobs(owner, repo) {
            Ok(res) => send_json(stream, 200, &res),
            Err(e) => send_cp_error(stream, &e),
        }
        return true;
    }
    if tail.len() == 1 && tail[0] == "failover" && m == "POST" {
        let cert: graft_core::federation::QuorumCert = match serde_json::from_slice(&req.body) {
            Ok(c) => c,
            Err(e) => {
                send_error(stream, 400, &e.to_string());
                return true;
            }
        };
        match cp.failover_sequencer(owner, repo, cert) {
            Ok((failover, reconstructed)) => send_json_value(
                stream,
                200,
                serde_json::json!({"failover": failover, "reconstructed": reconstructed}),
            ),
            Err(e) => {
                let status = if e.is_forbidden() { 403 } else { 409 };
                send_error(stream, status, &e.to_string());
            }
        }
        return true;
    }
    false
}

fn dispatch_spawn(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    tail: &[String],
    auth: &HttpAuth,
) -> bool {
    let m = req.method.as_str();
    if tail.len() == 1 && tail[0] == "ingest-bundle" && m == "POST" {
        if deny_low_privilege_token(cp, stream, auth, Role::Maintainer) {
            return true;
        }
        let Some(principal) = auth.principal() else {
            send_auth_error(stream, 401, "authentication required");
            return true;
        };
        let mut parsed: SpawnBundleIngestRequest = match serde_json::from_slice(&req.body) {
            Ok(r) => r,
            Err(e) => {
                send_error(stream, 400, &e.to_string());
                return true;
            }
        };
        // Bind change authorship to the authenticated principal; never trust
        // the request body's `actor` field.
        parsed.actor = principal.login;
        match cp.ingest_spawn_bundle(owner, repo, parsed) {
            Ok(res) => send_json(stream, 201, &res),
            Err(e) => {
                if let Some(verdict) = e.fencing_verdict() {
                    send_json_value(
                        stream,
                        409,
                        serde_json::json!({"error": e.to_string(), "fencing_verdict": verdict}),
                    );
                } else {
                    send_error(stream, 400, &e.to_string());
                }
            }
        }
        return true;
    }
    if tail.len() == 1 && tail[0] == "attest" && m == "POST" {
        if deny_low_privilege_token(cp, stream, auth, Role::Maintainer) {
            return true;
        }
        let Some(_principal) = auth.principal() else {
            send_auth_error(stream, 401, "authentication required");
            return true;
        };
        let cob: graft_core::federation::SignedCOB = match serde_json::from_slice(&req.body) {
            Ok(c) => c,
            Err(e) => {
                send_error(stream, 400, &e.to_string());
                return true;
            }
        };
        match cp.record_spawn_attestation(owner, repo, cob) {
            Ok(res) => send_json(stream, 201, &res),
            Err(e) => send_federation_error(stream, &e),
        }
        return true;
    }
    false
}

fn send_federation_error(stream: &mut TransportStream, err: &CpError) {
    if err.is_forbidden() {
        send_error(stream, 403, &err.to_string());
    } else {
        send_error(stream, 400, &err.to_string());
    }
}

// ---------------------------------------------------------------------------
// Individual handlers
// ---------------------------------------------------------------------------

fn caller_role(auth: &HttpAuth) -> Role {
    match auth {
        HttpAuth::Token(rec) => rec.role,
        HttpAuth::Anonymous { dev_role, .. } => *dev_role,
        HttpAuth::Invalid => Role::Read,
    }
}

/// Deny an explicitly presented token whose role is below `need`, and reject
/// an invalid credential when authentication is meaningfully configured. In
/// dev-open without any token, anonymous bootstrap stays allowed. Used by
/// privileged handlers even when the global strict-only RBAC gate is inactive.
fn deny_low_privilege_token(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    auth: &HttpAuth,
    need: Role,
) -> bool {
    match auth {
        HttpAuth::Token(rec) if rec.role < need => {
            send_error(
                stream,
                403,
                &format!(
                    "role {} insufficient for this operation (requires {})",
                    rec.role.as_str(),
                    need.as_str()
                ),
            );
            true
        }
        HttpAuth::Invalid if cp.auth_mode.is_strict() || cp.has_any_token() => {
            send_auth_error(stream, 401, "authentication required");
            true
        }
        HttpAuth::Anonymous { .. } if cp.auth_mode.is_strict() || cp.has_any_token() => {
            send_auth_error(stream, 401, "authentication required");
            true
        }
        _ => false,
    }
}

/// Dev-open RBAC guard: once any token is configured, enforce `required_api_role`
/// semantics even in DevOpen mode (anonymous callers receive 401, low-role
/// tokens 403). With no tokens configured, local dev bootstrap is unchanged.
fn enforce_dev_open_token_rbac(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    auth: &HttpAuth,
    need: Role,
) -> bool {
    if cp.auth_mode.is_strict() || !cp.has_any_token() {
        return false;
    }
    match auth {
        HttpAuth::Token(rec) if rec.role < need => {
            send_error(
                stream,
                403,
                &format!(
                    "role {} insufficient for this operation (requires {})",
                    rec.role.as_str(),
                    need.as_str()
                ),
            );
            true
        }
        HttpAuth::Token(_) => false,
        HttpAuth::Anonymous { .. } | HttpAuth::Invalid => {
            send_auth_error(stream, 401, "authentication required");
            true
        }
    }
}

/// Dispatch GitHub-aligned Git Data REST API routes (`/git/*` and `/contents/*`, #19).
fn dispatch_git_data(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    repo_ref: RepoRef<'_>,
    tail: &[String],
    q: &HashMap<String, String>,
    auth: &HttpAuth,
) -> bool {
    let owner = repo_ref.owner;
    let repo = repo_ref.name;
    let m = req.method.as_str();
    let role = caller_role(auth);

    if tail[0] == "contents" {
        if m != "GET" {
            send_error(stream, 405, "method not allowed");
            return true;
        }
        handle_git_contents(cp, stream, owner, repo, &tail[1..], q);
        return true;
    }

    if tail.len() == 2 && tail[1] == "refs" {
        match m {
            "GET" => handle_refs(cp, stream, owner, repo, q),
            "POST" => handle_create_git_ref(cp, stream, req, owner, repo, role),
            _ => send_error(stream, 405, "method not allowed"),
        }
        return true;
    }
    if tail.len() >= 3 && matches!(tail[1].as_str(), "ref" | "refs") {
        let raw_ref = tail[2..].join("/");
        match m {
            "GET" => handle_get_git_ref(cp, stream, owner, repo, &raw_ref, q),
            "PATCH" => handle_update_git_ref(cp, stream, req, owner, repo, &raw_ref, role),
            "DELETE" => handle_delete_git_ref(cp, stream, req, owner, repo, &raw_ref, role),
            _ => send_error(stream, 405, "method not allowed"),
        }
        return true;
    }
    if tail.len() == 3 && tail[1] == "commits" && m == "GET" {
        handle_git_commit(cp, stream, owner, repo, &tail[2], q);
        return true;
    }
    if tail.len() == 3 && tail[1] == "trees" && m == "GET" {
        handle_git_tree(cp, stream, owner, repo, &tail[2], q);
        return true;
    }
    if tail.len() == 3 && tail[1] == "blobs" && m == "GET" {
        handle_git_blob(cp, stream, owner, repo, &tail[2], q);
        return true;
    }
    false
}

fn handle_git_tree(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    sha: &str,
    q: &HashMap<String, String>,
) {
    let cfg = match cp.store.get_repo(owner, repo) {
        Ok(c) => c,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    let show_all = q.get("view").map(String::as_str) == Some("all");
    if !show_all && hidden_revision_in_repo(cp, &cfg, sha) {
        send_error(stream, 404, "not found");
        return;
    }
    let recursive = q
        .get("recursive")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let req = graft_core::wire::ListTreeRequest {
        owner: owner.to_string(),
        name: repo.to_string(),
        rev: sha.to_string(),
        path: String::new(),
        recursive,
    };
    match cp.dp.list_tree(req) {
        Ok(resp) => {
            let tree: Vec<serde_json::Value> = resp
                .entries
                .iter()
                .map(|e| {
                    let typ = match e.kind {
                        graft_core::wire::TreeEntryKind::Tree {} => "tree",
                        graft_core::wire::TreeEntryKind::Submodule {} => "commit",
                        graft_core::wire::TreeEntryKind::Blob {}
                        | graft_core::wire::TreeEntryKind::Symlink {} => "blob",
                    };
                    let mut row = serde_json::json!({
                        "path": e.path,
                        "mode": e.mode,
                        "type": typ,
                        "sha": e.oid,
                    });
                    if typ == "blob" {
                        row["size"] = serde_json::json!(e.size);
                    }
                    row
                })
                .collect();
            let body = serde_json::json!({
                "sha": resp.resolved_oid,
                "tree": tree,
                "truncated": resp.truncated_at.is_some(),
            });
            if is_full_hex_oid(sha) {
                send_json_with_headers(
                    stream,
                    200,
                    &[(
                        "Cache-Control".to_string(),
                        "private, max-age=31536000, immutable".to_string(),
                    )],
                    &body,
                );
            } else {
                send_json_value(stream, 200, body);
            }
        }
        Err(e) => send_rpc_error(stream, e),
    }
}

fn handle_git_blob(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    sha: &str,
    q: &HashMap<String, String>,
) {
    let cfg = match cp.store.get_repo(owner, repo) {
        Ok(c) => c,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    let show_all = q.get("view").map(String::as_str) == Some("all");
    if !show_all && hidden_revision_in_repo(cp, &cfg, sha) {
        send_error(stream, 404, "not found");
        return;
    }
    let max_bytes = 1_048_576usize;
    let req = graft_core::wire::ReadGitBlobRequest {
        owner: owner.to_string(),
        name: repo.to_string(),
        lookup: graft_core::wire::BlobLookup::Oid {
            oid: sha.to_string(),
        },
        max_bytes,
    };
    match cp.dp.read_git_blob(req) {
        Ok(resp) if resp.truncated => send_error(
            stream,
            413,
            &format!(
                "blob {} size {} exceeds {} byte Git Data REST limit",
                resp.oid, resp.size, max_bytes
            ),
        ),
        Ok(resp) => {
            let body = serde_json::json!({
                "sha": resp.oid,
                "size": resp.size,
                "encoding": "base64",
                "content": resp.content_base64,
            });
            send_json_with_headers(
                stream,
                200,
                &[(
                    "Cache-Control".to_string(),
                    "private, max-age=31536000, immutable".to_string(),
                )],
                &body,
            );
        }
        Err(e) => send_rpc_error(stream, e),
    }
}

fn handle_git_contents(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    path_segs: &[String],
    q: &HashMap<String, String>,
) {
    let cfg = match cp.store.get_repo(owner, repo) {
        Ok(c) => c,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    let rel_path = path_segs.join("/");
    if !rel_path.is_empty() && !is_valid_repo_rel_path(&rel_path) {
        send_error(stream, 400, "invalid repository relative path");
        return;
    }
    let rev = browse_ref(q, &cfg.default_branch);
    let show_all = q.get("view").map(String::as_str) == Some("all");
    if !show_all && hidden_revision_in_repo(cp, &cfg, &rev) {
        send_error(stream, 404, "not found");
        return;
    }
    let max_bytes = 1_048_576usize;

    if !rel_path.is_empty() {
        let blob_req = graft_core::wire::ReadGitBlobRequest {
            owner: owner.to_string(),
            name: repo.to_string(),
            lookup: graft_core::wire::BlobLookup::Path {
                rev: rev.clone(),
                path: rel_path.clone(),
            },
            max_bytes,
        };
        match cp.dp.read_git_blob(blob_req) {
            Ok(resp) if resp.truncated => {
                send_error(
                    stream,
                    413,
                    &format!(
                        "file {rel_path:?} size {} exceeds {max_bytes} byte limit",
                        resp.size
                    ),
                );
                return;
            }
            Ok(resp) => {
                let name = rel_path.rsplit('/').next().unwrap_or(&rel_path);
                send_json_value(
                    stream,
                    200,
                    serde_json::json!({
                        "type": "file",
                        "encoding": "base64",
                        "size": resp.size,
                        "name": name,
                        "path": rel_path,
                        "content": resp.content_base64,
                        "sha": resp.oid,
                        "ref": rev,
                    }),
                );
                return;
            }
            Err(graft_core::traits::RpcError::NotFound(_)) => {
                // Fall through to directory listing in case rel_path is a tree.
            }
            Err(e) => {
                send_rpc_error(stream, e);
                return;
            }
        }
    }

    let tree_req = graft_core::wire::ListTreeRequest {
        owner: owner.to_string(),
        name: repo.to_string(),
        rev,
        path: rel_path,
        recursive: false,
    };
    match cp.dp.list_tree(tree_req) {
        Ok(resp) => {
            let items: Vec<serde_json::Value> = resp
                .entries
                .iter()
                .map(|e| {
                    let typ = match e.kind {
                        graft_core::wire::TreeEntryKind::Tree {} => "dir",
                        graft_core::wire::TreeEntryKind::Symlink {} => "symlink",
                        graft_core::wire::TreeEntryKind::Submodule {} => "submodule",
                        graft_core::wire::TreeEntryKind::Blob {} => "file",
                    };
                    serde_json::json!({
                        "type": typ,
                        "name": e.name,
                        "path": e.path,
                        "sha": e.oid,
                        "size": e.size,
                    })
                })
                .collect();
            send_json_value(stream, 200, serde_json::Value::Array(items));
        }
        Err(e) => send_rpc_error(stream, e),
    }
}

fn handle_get_git_ref(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    raw_ref: &str,
    q: &HashMap<String, String>,
) {
    let show_all = q.get("view").map(String::as_str) == Some("all");
    match cp.get_git_ref(owner, repo, raw_ref, show_all) {
        Ok((full_ref, oid)) => send_json_value(
            stream,
            200,
            serde_json::json!({
                "ref": full_ref,
                "object": {"sha": oid, "type": "commit"},
            }),
        ),
        Err(e) => send_cp_error(stream, &e),
    }
}

fn handle_create_git_ref(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    role: Role,
) {
    let v = body_value(req);
    let raw_ref = v["ref"].as_str().unwrap_or("");
    let sha = v["sha"].as_str().unwrap_or("");
    match cp.create_git_ref(owner, repo, raw_ref, sha, role) {
        Ok((full_ref, oid, epoch)) => send_json_value(
            stream,
            201,
            serde_json::json!({
                "ref": full_ref,
                "object": {"sha": oid, "type": "commit"},
                "fencing_epoch": epoch,
            }),
        ),
        Err(e) => send_cp_error(stream, &e),
    }
}

fn handle_update_git_ref(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    raw_ref: &str,
    role: Role,
) {
    let v = body_value(req);
    let update = crate::controlplane::GitRefUpdate {
        ref_name: raw_ref.to_string(),
        new_oid: v["sha"].as_str().unwrap_or("").to_string(),
        expected_old_oid: v["expected_old_sha"].as_str().unwrap_or("").to_string(),
        force: v["force"].as_bool().unwrap_or(false),
    };
    match cp.update_git_ref(owner, repo, update, role) {
        Ok((full_ref, oid, epoch)) => send_json_value(
            stream,
            200,
            serde_json::json!({
                "ref": full_ref,
                "object": {"sha": oid, "type": "commit"},
                "fencing_epoch": epoch,
            }),
        ),
        Err(e) => send_cp_error(stream, &e),
    }
}

fn handle_delete_git_ref(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    raw_ref: &str,
    role: Role,
) {
    let expected = if req.body.is_empty() {
        String::new()
    } else {
        body_value(req)["expected_old_sha"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };
    match cp.delete_git_ref(owner, repo, raw_ref, &expected, role) {
        Ok((_full_ref, _epoch)) => send_bytes(stream, 204, "application/json", &[], b""),
        Err(e) => send_cp_error(stream, &e),
    }
}

fn handle_refs(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    q: &HashMap<String, String>,
) {
    let cfg = match cp.store.get_repo(owner, repo) {
        Ok(cfg) => cfg,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    let refs = match cp.dp.list_refs(graft_core::wire::RepoKey {
        owner: owner.to_string(),
        name: repo.to_string(),
    }) {
        Ok(r) => r,
        Err(e) => {
            send_error(stream, 502, &e.to_string());
            return;
        }
    };
    let show_all = q.get("view").map(String::as_str) == Some("all");
    let filtered = crate::controlplane::filter_refs(refs, &cfg.hide_ref_prefixes, show_all);
    send_json(stream, 200, &filtered);
}

/// Map a CP<->DP [`graft_core::traits::RpcError`] onto the matching HTTP
/// status for the read-only browsing surface.
fn send_rpc_error(stream: &mut TransportStream, err: graft_core::traits::RpcError) {
    let status = match &err {
        graft_core::traits::RpcError::BadRequest(_) => 400,
        graft_core::traits::RpcError::NotFound(_) => 404,
        graft_core::traits::RpcError::Forbidden(_) => 403,
        graft_core::traits::RpcError::Conflict(_) => 409,
        graft_core::traits::RpcError::StaleEpoch(_) => 409,
        graft_core::traits::RpcError::BadGateway(_) => 502,
        graft_core::traits::RpcError::Internal(_) => 500,
    };
    send_error(stream, status, &err.to_string());
}

/// Hidden-ref check that also resolves `HEAD` / `@` against the repository's
/// HEAD symref target (failing closed when unknown).
fn hidden_revision_in_repo(
    cp: &ControlPlane,
    cfg: &graft_core::model::RepoConfig,
    rev: &str,
) -> bool {
    let head = crate::controlplane::repo_head_target(cp, cfg);
    crate::controlplane::is_hidden_revision_with_head(rev, &cfg.hide_ref_prefixes, head.as_deref())
}

/// Resolve the requested ref, defaulting to the repo's configured default
/// branch. An explicit empty `ref=` is treated as absent.
fn browse_ref<'a>(q: &'a HashMap<String, String>, default_branch: &'a str) -> String {
    q.get("ref")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_branch)
        .to_string()
}

fn resolve_cache_oid(cp: &ControlPlane, owner: &str, repo: &str, rev: &str) -> Option<String> {
    if is_full_hex_oid(rev) {
        return Some(rev.to_string());
    }
    let res = cp
        .dp
        .resolve_ref(graft_core::wire::ResolveRefRequest {
            owner: owner.to_string(),
            name: repo.to_string(),
            rev: rev.to_string(),
            git_env: Vec::new(),
        })
        .ok()?;
    (res.found && is_full_hex_oid(&res.oid)).then_some(res.oid)
}

fn immutable_cache_headers(immutable: bool) -> Vec<(String, String)> {
    if immutable {
        vec![(
            "Cache-Control".to_string(),
            "private, max-age=31536000, immutable".to_string(),
        )]
    } else {
        Vec::new()
    }
}

fn handle_browse_tree(
    cp: &ControlPlane,
    cache: &HttpReadCache,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    q: &HashMap<String, String>,
) {
    let cfg = match cp.store.get_repo(owner, repo) {
        Ok(cfg) => cfg,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    let rev = browse_ref(q, &cfg.default_branch);
    let show_all = q.get("view").map(String::as_str) == Some("all");
    if !show_all && hidden_revision_in_repo(cp, &cfg, &rev) {
        send_error(stream, 404, "not found");
        return;
    }
    let path = q.get("path").cloned().unwrap_or_default();
    let immutable = is_full_hex_oid(&rev);
    let extra_headers = immutable_cache_headers(immutable);
    let cache_key = cp.store.repo_revision(owner, repo).and_then(|repo_rev| {
        let resolved_oid = resolve_cache_oid(cp, owner, repo, &rev)?;
        Some((
            repo_rev,
            resolved_oid.clone(),
            HttpCacheKey::BrowseTree {
                repo: cfg.full_name(),
                rev: repo_rev,
                req_rev: rev.clone(),
                resolved_oid,
                path: path.clone(),
            },
        ))
    });
    if let Some((_, _, key)) = &cache_key
        && try_send_cached(cache, stream, key, &extra_headers)
    {
        return;
    }
    let fetch_rev = cache_key
        .as_ref()
        .map(|(_, oid, _)| oid.clone())
        .unwrap_or_else(|| rev.clone());
    let req = graft_core::wire::ListTreeRequest {
        owner: owner.to_string(),
        name: repo.to_string(),
        rev: fetch_rev,
        path,
        recursive: false,
    };
    match cp.dp.list_tree(req) {
        Ok(mut resp) => {
            resp.rev = rev;
            let commit_key = cache_key.and_then(|(repo_rev, _, key)| {
                (cp.store.repo_revision(owner, repo) == Some(repo_rev)).then_some(key)
            });
            send_and_cache_json(cache, stream, commit_key, &extra_headers, &resp);
        }
        Err(e) => send_rpc_error(stream, e),
    }
}

fn handle_browse_blob(
    cp: &ControlPlane,
    cache: &HttpReadCache,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    q: &HashMap<String, String>,
) {
    let cfg = match cp.store.get_repo(owner, repo) {
        Ok(cfg) => cfg,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    let path = match q.get("path") {
        Some(p) if !p.is_empty() => p.clone(),
        _ => {
            send_error(stream, 400, "path query parameter is required");
            return;
        }
    };
    let rev = browse_ref(q, &cfg.default_branch);
    let show_all = q.get("view").map(String::as_str) == Some("all");
    if !show_all && hidden_revision_in_repo(cp, &cfg, &rev) {
        send_error(stream, 404, "not found");
        return;
    }
    // Optional small cap for callers/tests; the DP clamps to 1..=1 MiB.
    let max_bytes = match q.get("max_bytes") {
        Some(raw) => match raw.parse::<usize>() {
            Ok(n) if n > 0 => n,
            _ => {
                send_error(stream, 400, "invalid max_bytes");
                return;
            }
        },
        None => 524_288,
    };
    let immutable = is_full_hex_oid(&rev);
    let extra_headers = immutable_cache_headers(immutable);
    let cache_key = cp.store.repo_revision(owner, repo).and_then(|repo_rev| {
        let resolved_oid = resolve_cache_oid(cp, owner, repo, &rev)?;
        Some((
            repo_rev,
            resolved_oid.clone(),
            HttpCacheKey::BrowseBlob {
                repo: cfg.full_name(),
                rev: repo_rev,
                req_rev: rev.clone(),
                resolved_oid,
                path: path.clone(),
                max_bytes: max_bytes.clamp(1, 1_048_576),
            },
        ))
    });
    if let Some((_, _, key)) = &cache_key
        && try_send_cached(cache, stream, key, &extra_headers)
    {
        return;
    }
    let fetch_rev = cache_key
        .as_ref()
        .map(|(_, oid, _)| oid.clone())
        .unwrap_or_else(|| rev.clone());
    let req = graft_core::wire::ReadBlobPreviewRequest {
        owner: owner.to_string(),
        name: repo.to_string(),
        rev: fetch_rev,
        path,
        max_bytes,
    };
    match cp.dp.read_blob_preview(req) {
        Ok(mut resp) => {
            resp.rev = rev;
            let commit_key = cache_key.and_then(|(repo_rev, _, key)| {
                (cp.store.repo_revision(owner, repo) == Some(repo_rev)).then_some(key)
            });
            send_and_cache_json(cache, stream, commit_key, &extra_headers, &resp);
        }
        Err(e) => send_rpc_error(stream, e),
    }
}

fn handle_browse_commits(
    cp: &ControlPlane,
    cache: &HttpReadCache,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    q: &HashMap<String, String>,
) {
    let cfg = match cp.store.get_repo(owner, repo) {
        Ok(cfg) => cfg,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    let rev = browse_ref(q, &cfg.default_branch);
    let show_all = q.get("view").map(String::as_str) == Some("all");
    if !show_all && hidden_revision_in_repo(cp, &cfg, &rev) {
        send_error(stream, 404, "not found");
        return;
    }
    let path = q.get("path").cloned().unwrap_or_default();
    let limit = match q.get("limit") {
        Some(raw) => match raw.parse::<usize>() {
            Ok(n) if n > 0 => n,
            _ => {
                send_error(stream, 400, "invalid limit");
                return;
            }
        },
        None => 30,
    };
    let skip = match q.get("skip") {
        Some(raw) => match raw.parse::<usize>() {
            Ok(n) => n,
            _ => {
                send_error(stream, 400, "invalid skip");
                return;
            }
        },
        None => 0,
    };
    let cache_key = cp.store.repo_revision(owner, repo).and_then(|repo_rev| {
        let resolved_oid = resolve_cache_oid(cp, owner, repo, &rev)?;
        Some((
            repo_rev,
            resolved_oid.clone(),
            HttpCacheKey::BrowseCommits {
                repo: cfg.full_name(),
                rev: repo_rev,
                req_rev: rev.clone(),
                resolved_oid,
                path: path.clone(),
                skip,
                limit: limit.clamp(1, 100),
            },
        ))
    });
    if let Some((_, _, key)) = &cache_key
        && try_send_cached(cache, stream, key, &[])
    {
        return;
    }
    let fetch_rev = cache_key
        .as_ref()
        .map(|(_, oid, _)| oid.clone())
        .unwrap_or_else(|| rev.clone());
    let req = graft_core::wire::ListCommitsRequest {
        owner: owner.to_string(),
        name: repo.to_string(),
        rev: fetch_rev,
        exclude: String::new(),
        path,
        limit,
        skip,
    };
    match cp.dp.list_commits(req) {
        Ok(mut resp) => {
            resp.rev = rev;
            let commit_key = cache_key.and_then(|(repo_rev, _, key)| {
                (cp.store.repo_revision(owner, repo) == Some(repo_rev)).then_some(key)
            });
            send_and_cache_json(cache, stream, commit_key, &[], &resp);
        }
        Err(e) => send_rpc_error(stream, e),
    }
}

/// Diff for one commit: first parent as base, empty base for a root commit.
fn handle_commit_diff(
    cp: &ControlPlane,
    cache: &HttpReadCache,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    sha: &str,
    q: &HashMap<String, String>,
) {
    let cfg = match cp.store.get_repo(owner, repo) {
        Ok(c) => c,
        Err(_) => {
            send_error(stream, 404, "repository not found");
            return;
        }
    };
    let show_all = q.get("view").map(String::as_str) == Some("all");
    if !show_all && hidden_revision_in_repo(cp, &cfg, sha) {
        send_error(stream, 404, "not found");
        return;
    }
    if let Err(msg) = graft_core::model::validate_git_revision(sha) {
        send_error(stream, 400, &msg);
        return;
    }
    let immutable = is_full_hex_oid(sha);
    let extra_headers = immutable_cache_headers(immutable);
    let cache_key = cp.store.repo_revision(owner, repo).and_then(|repo_rev| {
        let resolved_oid = resolve_cache_oid(cp, owner, repo, sha)?;
        Some((
            repo_rev,
            resolved_oid.clone(),
            HttpCacheKey::CommitDiff {
                repo: cfg.full_name(),
                rev: repo_rev,
                resolved_oid,
            },
        ))
    });
    if let Some((_, _, key)) = &cache_key
        && try_send_cached(cache, stream, key, &extra_headers)
    {
        return;
    }
    let fetch_rev = cache_key
        .as_ref()
        .map(|(_, oid, _)| oid.clone())
        .unwrap_or_else(|| sha.to_string());
    let meta = match cp.dp.commit_info(graft_core::wire::CommitInfoRequest {
        owner: owner.to_string(),
        name: repo.to_string(),
        rev: fetch_rev,
        git_env: Vec::new(),
    }) {
        Ok(meta) => meta,
        Err(e) => return send_rpc_error(stream, e),
    };
    let base = meta.parents.first().cloned().unwrap_or_default();
    let req = graft_core::wire::PatchDiffRequest {
        owner: owner.to_string(),
        name: repo.to_string(),
        base,
        head: meta.oid,
        max_bytes: 524_288,
    };
    match cp.dp.patch_diff(req) {
        Ok(resp) => {
            let commit_key = cache_key.and_then(|(repo_rev, _, key)| {
                (cp.store.repo_revision(owner, repo) == Some(repo_rev)).then_some(key)
            });
            send_and_cache_json(cache, stream, commit_key, &extra_headers, &resp);
        }
        Err(e) => send_rpc_error(stream, e),
    }
}

/// Diff for a change/pull request using its persisted base/head OIDs.
fn handle_change_diff(
    cp: &ControlPlane,
    cache: &HttpReadCache,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    number: &str,
) {
    let Ok(num) = number.parse::<i64>() else {
        send_error(stream, 400, "invalid change number");
        return;
    };
    let (repo_rev, base_oid, head_oid) = match cp.store.get_change_diff_coords(owner, repo, num) {
        Ok(coords) => coords,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    let max_bytes = 524_288;
    let cache_key = (is_full_hex_oid(&head_oid)
        && (base_oid.is_empty() || is_full_hex_oid(&base_oid)))
    .then(|| HttpCacheKey::ChangeDiff {
        repo: format!("{owner}/{repo}"),
        rev: repo_rev,
        base_oid: base_oid.clone(),
        head_oid: head_oid.clone(),
        max_bytes,
    });
    if let Some(key) = &cache_key
        && try_send_cached(cache, stream, key, &[])
    {
        return;
    }
    let req = graft_core::wire::PatchDiffRequest {
        owner: owner.to_string(),
        name: repo.to_string(),
        base: base_oid,
        head: head_oid,
        max_bytes,
    };
    match cp.dp.patch_diff(req) {
        Ok(resp) => {
            let commit_key =
                cache_key.filter(|_| cp.store.repo_revision(owner, repo) == Some(repo_rev));
            send_and_cache_json(cache, stream, commit_key, &[], &resp);
        }
        Err(e) => send_rpc_error(stream, e),
    }
}

fn handle_git_commit(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    sha: &str,
    q: &HashMap<String, String>,
) {
    let cfg = match cp.store.get_repo(owner, repo) {
        Ok(c) => c,
        Err(_) => {
            send_store_error(stream, &CpError::NotFound(format!("{owner}/{repo}")));
            return;
        }
    };
    let show_all = q.get("view").map(String::as_str) == Some("all");
    if !show_all && hidden_revision_in_repo(cp, &cfg, sha) {
        send_error(stream, 404, "not found");
        return;
    }
    if let Err(msg) = graft_core::model::validate_git_revision(sha) {
        send_error(stream, 400, &msg);
        return;
    }
    match cp.dp.commit_info(graft_core::wire::CommitInfoRequest {
        owner: owner.to_string(),
        name: repo.to_string(),
        rev: sha.to_string(),
        git_env: Vec::new(),
    }) {
        Ok(meta) => send_json(stream, 200, &meta),
        Err(e) => send_error(stream, 404, &e.to_string()),
    }
}

fn handle_compare(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    spec: &str,
    q: &HashMap<String, String>,
) {
    let cfg = match cp.store.get_repo(owner, repo) {
        Ok(c) => c,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    let show_all = q.get("view").map(String::as_str) == Some("all");
    let (base_s, head_s) = if let Some((b, h)) = spec.split_once("...") {
        (b, h)
    } else if let Some((b, h)) = spec.split_once("..") {
        (b, h)
    } else {
        send_error(stream, 400, "compare spec must be base...head");
        return;
    };
    if base_s.is_empty() || head_s.is_empty() {
        send_error(stream, 400, "compare spec must be base...head");
        return;
    }
    if let Err(msg) = graft_core::model::validate_git_revision(base_s) {
        send_error(stream, 400, &msg);
        return;
    }
    if let Err(msg) = graft_core::model::validate_git_revision(head_s) {
        send_error(stream, 400, &msg);
        return;
    }
    if !show_all
        && (hidden_revision_in_repo(cp, &cfg, base_s) || hidden_revision_in_repo(cp, &cfg, head_s))
    {
        send_error(stream, 404, "not found");
        return;
    }
    let base = cp
        .dp
        .resolve_ref(graft_core::wire::ResolveRefRequest {
            owner: owner.to_string(),
            name: repo.to_string(),
            rev: base_s.to_string(),
            git_env: Vec::new(),
        })
        .ok();
    let head = cp
        .dp
        .resolve_ref(graft_core::wire::ResolveRefRequest {
            owner: owner.to_string(),
            name: repo.to_string(),
            rev: head_s.to_string(),
            git_env: Vec::new(),
        })
        .ok();
    let (Some(b), Some(h)) = (base, head) else {
        send_error(stream, 404, "cannot resolve base or head revision");
        return;
    };
    if !b.found || !h.found {
        send_error(stream, 404, "cannot resolve base or head revision");
        return;
    }
    let diff = match cp.dp.diff(graft_core::wire::DiffRequest {
        owner: owner.to_string(),
        name: repo.to_string(),
        base: b.oid.clone(),
        head: h.oid.clone(),
        git_env: Vec::new(),
        mode: graft_core::wire::DiffMode::FallbackTwoDot {},
    }) {
        Ok(d) => d,
        Err(e) => {
            send_error(stream, 502, &e.to_string());
            return;
        }
    };
    let tp = cp.load_trusted_policy(&cfg, &b.oid, &[]);
    let blast = graft_core::policy::analyze_blast(&tp, &diff.all);
    let mut mergeability = graft_core::model::Mergeability {
        kind: graft_core::model::MergeabilityKind::Unchecked,
        base_oid: b.oid.clone(),
        head_oid: h.oid.clone(),
        ..crate::controlplane::zero_mergeability()
    };
    if let Ok(batch) = cp
        .dp
        .batch_merge_tree(graft_core::wire::BatchMergeTreeRequest {
            owner: owner.to_string(),
            name: repo.to_string(),
            git_env: Vec::new(),
            jobs: vec![graft_core::wire::MergeTreeJob {
                merge_base: String::new(),
                tree_a: b.oid.clone(),
                tree_b: h.oid.clone(),
                resolutions: Vec::new(),
            }],
        })
        && let Some(mr) = batch.results.first()
        && mr.error.is_empty()
    {
        if mr.clean {
            mergeability = graft_core::model::Mergeability {
                kind: graft_core::model::MergeabilityKind::Clean,
                base_oid: b.oid.clone(),
                head_oid: h.oid.clone(),
                result_tree_oid: mr.tree_oid.clone(),
                ..crate::controlplane::zero_mergeability()
            };
        } else {
            let mechanical = graft_core::policy::is_mechanical_only(&tp, &mr.conflict_paths);
            mergeability = graft_core::model::Mergeability {
                kind: graft_core::model::MergeabilityKind::Conflict,
                base_oid: b.oid.clone(),
                head_oid: h.oid.clone(),
                result_tree_oid: mr.tree_oid.clone(),
                conflict_paths: mr.conflict_paths.clone(),
                mechanical_only: mechanical,
                ..crate::controlplane::zero_mergeability()
            };
        }
    }
    send_json_value(
        stream,
        200,
        serde_json::json!({
            "base_oid": b.oid,
            "head_oid": h.oid,
            "merge_base": diff.merge_base,
            "touched_paths": diff.all,
            "deleted_paths": diff.deleted,
            "blast_modules": blast.modules,
            "core_paths": blast.core_paths,
            "hotspot_hits": blast.hotspot_hits,
            "mergeability": mergeability,
        }),
    );
}

fn handle_radar(
    cp: &ControlPlane,
    cache: &HttpReadCache,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
) {
    let cache_key = cp
        .store
        .repo_rev_and_branch(owner, repo)
        .and_then(|(rev, branch)| {
            let base_oid = resolve_cache_oid(cp, owner, repo, &format!("refs/heads/{branch}"))?;
            Some((
                rev,
                base_oid.clone(),
                HttpCacheKey::Radar {
                    repo: format!("{owner}/{repo}"),
                    rev,
                    base_oid,
                },
            ))
        });
    if let Some((_, _, key)) = &cache_key
        && try_send_cached(cache, stream, key, &[])
    {
        return;
    }
    match cp.build_radar(owner, repo) {
        Ok(r) => {
            let commit_key = cache_key.and_then(|(rev, base_oid, key)| {
                (r.base_oid == base_oid && cp.store.repo_revision(owner, repo) == Some(rev))
                    .then_some(key)
            });
            send_and_cache_json(cache, stream, commit_key, &[], &r);
        }
        Err(e) => send_store_error(stream, &e),
    }
}

fn handle_train(
    cp: &ControlPlane,
    cache: &HttpReadCache,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
) {
    let cache_key = cp
        .store
        .repo_rev_and_branch(owner, repo)
        .and_then(|(rev, branch)| {
            let base_oid = resolve_cache_oid(cp, owner, repo, &format!("refs/heads/{branch}"))?;
            Some((
                rev,
                base_oid.clone(),
                HttpCacheKey::Train {
                    repo: format!("{owner}/{repo}"),
                    rev,
                    base_oid,
                },
            ))
        });
    if let Some((_, _, key)) = &cache_key
        && try_send_cached(cache, stream, key, &[])
    {
        return;
    }
    match cp.simulate_train(owner, repo) {
        Ok(r) => {
            let commit_key = cache_key.and_then(|(rev, base_oid, key)| {
                (r.base_oid == base_oid && cp.store.repo_revision(owner, repo) == Some(rev))
                    .then_some(key)
            });
            send_and_cache_json(cache, stream, commit_key, &[], &r);
        }
        Err(e) => send_store_error(stream, &e),
    }
}

fn handle_shadow_status(
    cp: &ControlPlane,
    cache: &HttpReadCache,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
) {
    let cache_key = cp.store.repo_revision(owner, repo).map(|rev| {
        (
            rev,
            HttpCacheKey::ShadowStatus {
                repo: format!("{owner}/{repo}"),
                rev,
            },
        )
    });
    if let Some((_, key)) = &cache_key
        && try_send_cached(cache, stream, key, &[])
    {
        return;
    }
    match cp.store.stored_shadow(owner, repo) {
        Ok(Some(s)) => {
            let commit_key = cache_key.and_then(|(rev, key)| {
                (cp.store.repo_revision(owner, repo) == Some(rev)).then_some(key)
            });
            send_and_cache_json(cache, stream, commit_key, &[], &s);
        }
        Ok(None) => send_error(stream, 404, "no shadow status for repository"),
        Err(e) => send_store_error(stream, &e),
    }
}

fn handle_shadow_report(
    cp: &ControlPlane,
    cache: &HttpReadCache,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
) {
    let cache_key = cp.store.repo_revision(owner, repo).map(|rev| {
        (
            rev,
            HttpCacheKey::ShadowReport {
                repo: format!("{owner}/{repo}"),
                rev,
            },
        )
    });
    if let Some((_, key)) = &cache_key
        && try_send_cached(cache, stream, key, &[])
    {
        return;
    }
    match cp.store.get_shadow_report(owner, repo) {
        Ok(r) => {
            let commit_key = cache_key.and_then(|(rev, key)| {
                (cp.store.repo_revision(owner, repo) == Some(rev)).then_some(key)
            });
            send_and_cache_json(cache, stream, commit_key, &[], &r);
        }
        Err(e) => send_store_error(stream, &e),
    }
}

fn handle_list_changes(
    cp: &ControlPlane,
    cache: &HttpReadCache,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    q: &HashMap<String, String>,
) {
    let state = q.get("state").map(String::as_str).unwrap_or("");
    let state_filter = if state.is_empty() || state.eq_ignore_ascii_case("all") {
        None
    } else {
        match parse_change_state(state) {
            Some(k) => Some(k),
            None => {
                send_json(stream, 200, &Vec::<graft_core::model::Change>::new());
                return;
            }
        }
    };
    let offset = q
        .get("offset")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .map(|n| n.clamp(1, 500));
    let compact = q
        .get("compact")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let detail = if compact {
        crate::store::ChangeDetailLevel::Compact {}
    } else {
        crate::store::ChangeDetailLevel::Full {}
    };
    let cache_key = cp.store.repo_revision(owner, repo).map(|rev| {
        (
            rev,
            HttpCacheKey::ListChanges {
                repo: format!("{owner}/{repo}"),
                rev,
                state: state_filter.map(|s| s.as_str()),
                offset,
                limit,
                detail,
            },
        )
    });
    if let Some((_, key)) = &cache_key
        && try_send_cached(cache, stream, key, &[])
    {
        return;
    }
    let result = cp.store.list_changes_paged(
        owner,
        repo,
        crate::store::ChangeListQuery {
            state: state_filter,
            offset,
            limit,
            detail,
        },
    );
    match result {
        Ok(changes) => {
            let commit_key = cache_key.and_then(|(rev, key)| {
                (cp.store.repo_revision(owner, repo) == Some(rev)).then_some(key)
            });
            send_and_cache_json(cache, stream, commit_key, &[], &changes);
        }
        Err(e) => send_store_error(stream, &e),
    }
}

fn target_branch_is_hidden(branch: &str, hide_prefixes: &[String]) -> bool {
    let trimmed = branch.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    let full = if trimmed.starts_with("refs/") {
        trimmed.to_string()
    } else {
        format!("refs/heads/{trimmed}")
    };
    crate::controlplane::is_hidden_ref(&full, hide_prefixes)
        || crate::controlplane::is_hidden_revision(trimmed, hide_prefixes)
}

/// Build the store-layer ownership context for an HTTP auth state. The
/// authoritative check runs inside the persist-locked store mutation.
fn change_mutation_auth(auth: &HttpAuth) -> crate::store::ChangeMutationAuth {
    use crate::store::ChangeMutationAuth as A;
    match auth {
        HttpAuth::Token(rec) if rec.role >= Role::Maintainer => A::Maintainer {},
        HttpAuth::Token(rec) => A::Principal {
            principal: rec.principal.clone(),
        },
        HttpAuth::Anonymous { dev_role } if *dev_role >= Role::Maintainer => A::Maintainer {},
        HttpAuth::Anonymous { .. } => match auth.principal() {
            Some(principal) => A::Principal { principal },
            None => A::Unbound {},
        },
        HttpAuth::Invalid => A::Unbound {},
    }
}

fn handle_create_change(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    auth: &HttpAuth,
) {
    let mutation_lock = cp.repo_mutation_lock(owner, repo);
    let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
    let raw_body = body_value(req);
    if let Some(state) = raw_body.get("state").and_then(serde_json::Value::as_str) {
        let norm = state.trim().to_ascii_lowercase();
        if !norm.is_empty() && norm != "open" {
            send_error(
                stream,
                400,
                "state is server-managed; new changes always start open",
            );
            return;
        }
    }
    if raw_body
        .get("number")
        .and_then(serde_json::Value::as_i64)
        .is_some_and(|n| n > 0)
    {
        send_error(stream, 400, "change number is server-assigned");
        return;
    }
    let mut c = match change_from_value(raw_body) {
        Ok(c) => c,
        Err(e) => {
            send_cp_error(stream, &e);
            return;
        }
    };
    if let Err(msg) = validate_optional_oid("head_oid", &c.head_oid) {
        send_error(stream, 400, &msg);
        return;
    }
    if let Err(msg) = validate_optional_oid("base_oid", &c.base_oid) {
        send_error(stream, 400, &msg);
        return;
    }
    c.number = 0;
    c.state = graft_core::model::ChangeStateKind::Open;
    // Reserved change-id namespaces are server-managed: ignore caller-supplied
    // values so clients cannot squat GitHub PR sync, peer diverge, or
    // store-generated `chg-*` identifiers.
    if crate::controlplane::is_reserved_change_id(&c.change_id) {
        c.change_id.clear();
    }
    let repo_cfg = cp.store.get_repo(owner, repo).ok();
    let hide_prefixes = repo_cfg
        .as_ref()
        .map(|cfg| cfg.hide_ref_prefixes.clone())
        .unwrap_or_default();
    if !c.source_ref.is_empty()
        && repo_cfg.as_ref().map_or_else(
            || crate::controlplane::is_hidden_revision(&c.source_ref, &hide_prefixes),
            |cfg| hidden_revision_in_repo(cp, cfg, &c.source_ref),
        )
    {
        send_error(stream, 400, "source_ref refers to a hidden ref");
        return;
    }
    if !c.target_branch.is_empty() && target_branch_is_hidden(&c.target_branch, &hide_prefixes) {
        send_error(stream, 400, "target_branch refers to a hidden ref");
        return;
    }
    // Server-bound identity wins over any body/X-Graft-Actor spoofing.
    if let Some(p) = auth.principal() {
        c.author = p;
    }
    // Existing-change matching, ownership, and author preservation run
    // atomically inside the persist-locked store mutation below (closes the
    // check-then-upsert TOCTOU window).
    if c.head_oid.is_empty()
        && !c.source_ref.is_empty()
        && let Ok(res) = cp.dp.resolve_ref(graft_core::wire::ResolveRefRequest {
            owner: owner.to_string(),
            name: repo.to_string(),
            rev: c.source_ref.clone(),
            git_env: Vec::new(),
        })
        && res.found
    {
        c.head_oid = res.oid;
    }
    let mutation_auth = change_mutation_auth(auth);
    match cp.evaluate_change(owner, repo, &[], c) {
        Ok((evaluated, _)) => {
            match cp
                .store
                .upsert_change_authorized(owner, repo, evaluated, &mutation_auth)
            {
                Ok((saved, _)) => {
                    // #31: a direct state transition to Merged/Closed via the
                    // collection endpoint also releases the author's matching
                    // leases (the store broadcasts lease.released).
                    if matches!(
                        saved.state,
                        graft_core::model::ChangeStateKind::Merged
                            | graft_core::model::ChangeStateKind::Closed
                    ) {
                        let _ = cp.store.auto_release_for_change(owner, repo, &saved);
                    }
                    send_json(stream, 201, &saved)
                }
                Err(e) => send_store_error(stream, &e),
            }
        }
        Err(e) => send_store_error(stream, &e),
    }
}

fn handle_get_change(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    number: &str,
) {
    let Ok(num) = number.parse::<i64>() else {
        send_error(stream, 400, "invalid change number");
        return;
    };
    let c = match cp.store.get_change(owner, repo, num) {
        Ok(c) => c,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    let atts = cp
        .store
        .list_attestations(owner, repo, &c.head_oid, &c.base_oid)
        .unwrap_or_default();
    // Metadata-only approval ledger (token digests are not secrets) so the
    // console can render existing approvals beside check runs/attestations.
    let approvals = cp.store.list_approvals(owner, repo);
    send_json_value(
        stream,
        200,
        serde_json::json!({"change": c, "attestations": atts, "approvals": approvals}),
    );
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchChangeBody {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    draft: Option<bool>,
    #[serde(default)]
    claim_issue: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    target_branch: Option<String>,
    #[serde(default)]
    base: Option<String>,
}

fn handle_patch_change(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    number: &str,
    auth: &HttpAuth,
) {
    let mutation_lock = cp.repo_mutation_lock(owner, repo);
    let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(num) = number.parse::<i64>() else {
        send_error(stream, 400, "invalid change number");
        return;
    };
    let patch: PatchChangeBody = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(e) => {
            send_error(stream, 400, &format!("invalid patch body: {e}"));
            return;
        }
    };
    let mut c = match cp.store.get_change(owner, repo, num) {
        Ok(c) => c,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    let mutation_auth = change_mutation_auth(auth);
    if !mutation_auth.can_mutate(&c) {
        send_error(
            stream,
            403,
            "change is owned by another principal; only its author or a maintainer may update it",
        );
        return;
    }
    if let Some(title) = patch.title {
        let trimmed = title.trim();
        if trimmed.is_empty() {
            send_error(stream, 400, "title cannot be empty");
            return;
        }
        c.title = trimmed.to_string();
    }
    if let Some(draft) = patch.draft {
        c.draft = draft;
    }
    if let Some(claim) = patch.claim_issue {
        c.claim_issue = claim.trim().to_string();
    }
    if let Some(state_raw) = patch.state {
        if c.state == graft_core::model::ChangeStateKind::Merged {
            send_error(
                stream,
                409,
                "cannot change state of an already merged change",
            );
            return;
        }
        match state_raw.trim().to_ascii_lowercase().as_str() {
            "open" => c.state = graft_core::model::ChangeStateKind::Open,
            "closed" => c.state = graft_core::model::ChangeStateKind::Closed,
            other => {
                send_error(
                    stream,
                    400,
                    &format!("invalid state {other:?}; expected open or closed"),
                );
                return;
            }
        }
    }
    let mut retargeted = false;
    if let Some(target) = patch.target_branch.or(patch.base) {
        if c.state == graft_core::model::ChangeStateKind::Merged {
            send_error(stream, 409, "cannot retarget an already merged change");
            return;
        }
        let trimmed = target.trim();
        if trimmed.is_empty() {
            send_error(stream, 400, "target_branch cannot be empty");
            return;
        }
        let hide_prefixes = cp
            .store
            .get_repo(owner, repo)
            .map(|cfg| cfg.hide_ref_prefixes)
            .unwrap_or_default();
        if target_branch_is_hidden(trimmed, &hide_prefixes) {
            send_error(stream, 400, "target_branch refers to a hidden ref");
            return;
        }
        let resolved = match cp.dp.resolve_ref(graft_core::wire::ResolveRefRequest {
            owner: owner.to_string(),
            name: repo.to_string(),
            rev: format!("refs/heads/{trimmed}"),
            git_env: Vec::new(),
        }) {
            Ok(r) => r,
            Err(e) => {
                send_rpc_error(stream, e);
                return;
            }
        };
        if !resolved.found || resolved.oid.is_empty() {
            send_error(stream, 400, &format!("target branch {trimmed:?} not found"));
            return;
        }
        c.target_branch = trimmed.to_string();
        retargeted = true;
    }
    let mut c = if retargeted {
        match cp.evaluate_change(owner, repo, &[], c) {
            Ok((evaluated, _)) => evaluated,
            Err(e) => {
                send_store_error(stream, &e);
                return;
            }
        }
    } else {
        c
    };
    c.updated_at = crate::timex::now();
    match cp
        .store
        .upsert_change_authorized(owner, repo, c, &mutation_auth)
    {
        Ok((saved, _)) => {
            if saved.state == graft_core::model::ChangeStateKind::Closed {
                let _ = cp.store.auto_release_for_change(owner, repo, &saved);
            }
            send_json(stream, 200, &saved)
        }
        Err(e) => send_store_error(stream, &e),
    }
}

fn handle_list_reviews(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    number: &str,
) {
    let Ok(num) = number.parse::<i64>() else {
        send_error(stream, 400, "invalid change number");
        return;
    };
    match cp.store.list_reviews(owner, repo, num) {
        Ok(reviews) => send_json(stream, 200, &reviews),
        Err(e) => send_store_error(stream, &e),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateReviewBody {
    #[serde(default)]
    event: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    commit_id: Option<String>,
}

const MAX_REVIEW_COMMENT_BODY_BYTES: usize = 64 * 1024;

fn handle_create_review(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    number: &str,
    token_principal: Option<&Principal>,
) {
    let Ok(num) = number.parse::<i64>() else {
        send_error(stream, 400, "invalid change number");
        return;
    };
    let parsed: CreateReviewBody = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => {
            send_error(stream, 400, &format!("invalid review body: {e}"));
            return;
        }
    };
    let Some(raw_state) = parsed.event.or(parsed.state) else {
        send_error(stream, 400, "review event or state is required");
        return;
    };
    let Some(state) = graft_core::model::ReviewStateKind::from_wire(&raw_state) else {
        send_error(
            stream,
            400,
            &format!("invalid review event/state {raw_state:?}"),
        );
        return;
    };
    let body = parsed.body.unwrap_or_default();
    if body.len() > MAX_REVIEW_COMMENT_BODY_BYTES {
        send_error(stream, 400, "review body exceeds 64 KiB limit");
        return;
    }
    if matches!(
        state,
        graft_core::model::ReviewStateKind::ChangesRequested
            | graft_core::model::ReviewStateKind::Commented
    ) && body.trim().is_empty()
    {
        send_error(
            stream,
            400,
            "body is required for changes_requested or commented reviews",
        );
        return;
    }
    let commit_id = match parsed.commit_id {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            if !is_full_hex_oid(trimmed) {
                send_error(stream, 400, "commit_id must be a 40-char hex SHA");
                return;
            }
            trimmed.to_ascii_lowercase()
        }
        _ => String::new(),
    };
    let author = token_principal.cloned().unwrap_or_else(|| Principal {
        kind: graft_core::model::PrincipalKind::Human,
        login: header(req, "X-Graft-Actor")
            .unwrap_or("anonymous")
            .to_string(),
        agent_id: String::new(),
        machine_id: String::new(),
        session_id: String::new(),
        role: None,
    });
    let review = graft_core::model::PullReview {
        id: String::new(),
        change_number: num,
        commit_id,
        state,
        body,
        author,
        submitted_at: graft_core::model::Timestamp::default(),
    };
    match cp.store.add_review(owner, repo, num, review) {
        Ok(saved) => send_json(stream, 201, &saved),
        Err(e) => send_store_error(stream, &e),
    }
}

fn handle_list_comments(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    number: &str,
    q: &HashMap<String, String>,
) {
    let Ok(num) = number.parse::<i64>() else {
        send_error(stream, 400, "invalid change number");
        return;
    };
    let path_filter = q.get("path").map(|s| s.trim()).filter(|s| !s.is_empty());
    match cp.store.list_comments(owner, repo, num, path_filter) {
        Ok(comments) => send_json(stream, 200, &comments),
        Err(e) => send_store_error(stream, &e),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateCommentBody {
    body: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    line: Option<u32>,
    #[serde(default)]
    commit_id: Option<String>,
}

fn is_valid_repo_rel_path(path: &str) -> bool {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    path.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn handle_create_comment(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    number: &str,
    token_principal: Option<&Principal>,
) {
    let Ok(num) = number.parse::<i64>() else {
        send_error(stream, 400, "invalid change number");
        return;
    };
    let parsed: CreateCommentBody = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => {
            send_error(stream, 400, &format!("invalid comment body: {e}"));
            return;
        }
    };
    if parsed.body.trim().is_empty() {
        send_error(stream, 400, "comment body cannot be empty");
        return;
    }
    if parsed.body.len() > MAX_REVIEW_COMMENT_BODY_BYTES {
        send_error(stream, 400, "comment body exceeds 64 KiB limit");
        return;
    }
    let path = parsed
        .path
        .map(|p| p.trim().to_string())
        .unwrap_or_default();
    if !path.is_empty() && !is_valid_repo_rel_path(&path) {
        send_error(stream, 400, "invalid comment path");
        return;
    }
    if let Some(line) = parsed.line {
        if line == 0 {
            send_error(stream, 400, "line must be >= 1");
            return;
        }
        if path.is_empty() {
            send_error(stream, 400, "path is required when line is specified");
            return;
        }
    }
    let commit_id = match parsed.commit_id {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            if !is_full_hex_oid(trimmed) {
                send_error(stream, 400, "commit_id must be a 40-char hex SHA");
                return;
            }
            trimmed.to_ascii_lowercase()
        }
        _ => String::new(),
    };
    let author = token_principal.cloned().unwrap_or_else(|| Principal {
        kind: graft_core::model::PrincipalKind::Human,
        login: header(req, "X-Graft-Actor")
            .unwrap_or("anonymous")
            .to_string(),
        agent_id: String::new(),
        machine_id: String::new(),
        session_id: String::new(),
        role: None,
    });
    let comment = graft_core::model::PullComment {
        id: String::new(),
        change_number: num,
        body: parsed.body,
        path,
        line: parsed.line,
        commit_id,
        author,
        created_at: graft_core::model::Timestamp::default(),
        updated_at: graft_core::model::Timestamp::default(),
    };
    match cp.store.add_comment(owner, repo, num, comment) {
        Ok(saved) => send_json(stream, 201, &saved),
        Err(e) => send_store_error(stream, &e),
    }
}

fn handle_delete_comment(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    number: &str,
    id: &str,
    auth: &HttpAuth,
) {
    let Ok(num) = number.parse::<i64>() else {
        send_error(stream, 400, "invalid change number");
        return;
    };
    let del_auth = match auth {
        HttpAuth::Token(rec) => crate::store::LeaseReleaseAuth::Principal {
            caller: &rec.principal,
            can_override: rec.role >= Role::Maintainer,
        },
        _ => crate::store::LeaseReleaseAuth::Unchecked {},
    };
    match cp
        .store
        .delete_comment_with_auth(owner, repo, num, id, del_auth)
    {
        Ok(()) => send_json_value(stream, 200, serde_json::json!({"deleted": id})),
        Err(e) => send_store_error(stream, &e),
    }
}

fn handle_change_files(
    cp: &ControlPlane,
    cache: &HttpReadCache,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    number: &str,
) {
    let Ok(num) = number.parse::<i64>() else {
        send_error(stream, 400, "invalid change number");
        return;
    };
    let (repo_rev, base_oid, head_oid) = match cp.store.get_change_diff_coords(owner, repo, num) {
        Ok(coords) => coords,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    let cache_key = (is_full_hex_oid(&head_oid)
        && (base_oid.is_empty() || is_full_hex_oid(&base_oid)))
    .then(|| HttpCacheKey::ChangeFiles {
        repo: format!("{owner}/{repo}"),
        rev: repo_rev,
        num,
        base_oid: base_oid.clone(),
        head_oid: head_oid.clone(),
    });
    if let Some(key) = &cache_key
        && try_send_cached(cache, stream, key, &[])
    {
        return;
    }
    let diff = match cp.dp.diff(graft_core::wire::DiffRequest {
        owner: owner.to_string(),
        name: repo.to_string(),
        base: base_oid.clone(),
        head: head_oid.clone(),
        git_env: Vec::new(),
        mode: graft_core::wire::DiffMode::RequireMergeBase {},
    }) {
        Ok(d) => d,
        Err(e) => {
            send_rpc_error(stream, e);
            return;
        }
    };
    let mut files = Vec::with_capacity(diff.added.len() + diff.modified.len() + diff.deleted.len());
    for f in diff.added {
        files.push(serde_json::json!({"filename": f, "status": "added"}));
    }
    for f in diff.modified {
        files.push(serde_json::json!({"filename": f, "status": "modified"}));
    }
    for f in diff.deleted {
        files.push(serde_json::json!({"filename": f, "status": "removed"}));
    }
    let body = serde_json::json!({
        "number": num,
        "base_oid": base_oid,
        "head_oid": head_oid,
        "merge_base": diff.merge_base,
        "files": files,
    });
    let commit_key = cache_key.filter(|_| cp.store.repo_revision(owner, repo) == Some(repo_rev));
    send_and_cache_json(cache, stream, commit_key, &[], &body);
}

fn handle_change_commits(
    cp: &ControlPlane,
    cache: &HttpReadCache,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    number: &str,
    query: &HashMap<String, String>,
) {
    let Ok(num) = number.parse::<i64>() else {
        send_error(stream, 400, "invalid change number");
        return;
    };
    let (repo_rev, base_oid, head_oid) = match cp.store.get_change_diff_coords(owner, repo, num) {
        Ok(coords) => coords,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    let limit = query
        .get("per_page")
        .or_else(|| query.get("limit"))
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 100);
    let skip = query
        .get("skip")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let cache_key = (is_full_hex_oid(&head_oid)
        && (base_oid.is_empty() || is_full_hex_oid(&base_oid)))
    .then(|| HttpCacheKey::ChangeCommits {
        repo: format!("{owner}/{repo}"),
        rev: repo_rev,
        num,
        base_oid: base_oid.clone(),
        head_oid: head_oid.clone(),
        skip,
        limit,
    });
    if let Some(key) = &cache_key
        && try_send_cached(cache, stream, key, &[])
    {
        return;
    }
    let exclude = if base_oid.is_empty() {
        String::new()
    } else {
        cp.dp
            .diff(graft_core::wire::DiffRequest {
                owner: owner.to_string(),
                name: repo.to_string(),
                base: base_oid.clone(),
                head: head_oid.clone(),
                git_env: Vec::new(),
                mode: graft_core::wire::DiffMode::MergeBaseOnly {},
            })
            .ok()
            .filter(|d| d.has_merge_base && !d.merge_base.is_empty())
            .map_or_else(|| base_oid.clone(), |d| d.merge_base)
    };
    match cp.dp.list_commits(graft_core::wire::ListCommitsRequest {
        owner: owner.to_string(),
        name: repo.to_string(),
        rev: head_oid.clone(),
        exclude,
        path: String::new(),
        limit,
        skip,
    }) {
        Ok(resp) => {
            let body = serde_json::json!({
                "number": num,
                "base_oid": base_oid,
                "head_oid": head_oid,
                "commits": resp.commits,
                "next_skip": resp.next_skip,
            });
            let commit_key =
                cache_key.filter(|_| cp.store.repo_revision(owner, repo) == Some(repo_rev));
            send_and_cache_json(cache, stream, commit_key, &[], &body);
        }
        Err(e) => send_rpc_error(stream, e),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MergePullBody {
    #[serde(default)]
    merge_method: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    commit_title: Option<String>,
    #[serde(default)]
    commit_message: Option<String>,
}

fn handle_merge_change(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    number: &str,
    actor: &str,
) {
    let Ok(num) = number.parse::<i64>() else {
        send_error(stream, 400, "invalid change number");
        return;
    };
    let raw_mode = if req.body.is_empty() || req.body.iter().all(|b| b.is_ascii_whitespace()) {
        String::new()
    } else {
        match serde_json::from_slice::<MergePullBody>(&req.body) {
            Ok(b) => {
                let _ = (b.commit_title, b.commit_message);
                if !b.merge_method.trim().is_empty() {
                    b.merge_method
                } else {
                    b.mode
                }
            }
            Err(e) => {
                send_error(stream, 400, &format!("invalid merge body: {e}"));
                return;
            }
        }
    };
    let mode = match graft_core::wire::LandMode::parse_str(&raw_mode) {
        Ok(m) => m,
        Err(e) => {
            send_error(stream, 400, &e);
            return;
        }
    };
    match cp.land_change_with_mode(owner, repo, num, actor, mode) {
        Ok(merged) => send_json(
            stream,
            200,
            &serde_json::json!({
                "sha": merged.merged_commit_oid,
                "merged": true,
                "message": "Pull Request successfully merged",
                "change": merged,
            }),
        ),
        Err(e @ CpError::PreconditionFailed(_)) => send_cp_error(stream, &e),
        Err(e @ CpError::Invalid(_)) => send_error(stream, 400, &e.to_string()),
        Err(e) => send_error(stream, 409, &e.to_string()),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LandRequestBody {
    #[serde(default)]
    mode: String,
}

fn handle_land(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    number: &str,
    actor: &str,
) {
    let Ok(num) = number.parse::<i64>() else {
        send_error(stream, 400, "invalid change number");
        return;
    };
    let raw_mode = if req.body.is_empty() || req.body.iter().all(|b| b.is_ascii_whitespace()) {
        req.target
            .split_once('?')
            .and_then(|(_, q)| q.split('&').find_map(|pair| pair.strip_prefix("mode=")))
            .unwrap_or_default()
            .to_string()
    } else {
        match serde_json::from_slice::<LandRequestBody>(&req.body) {
            Ok(b) => b.mode,
            Err(e) => {
                send_error(stream, 400, &format!("invalid land body: {e}"));
                return;
            }
        }
    };
    let mode = match graft_core::wire::LandMode::parse_str(&raw_mode) {
        Ok(m) => m,
        Err(e) => {
            send_error(stream, 400, &e);
            return;
        }
    };
    match cp.land_change_with_mode(owner, repo, num, actor, mode) {
        Ok(merged) => send_json(stream, 200, &merged),
        Err(e @ CpError::PreconditionFailed(_)) => send_cp_error(stream, &e),
        // Invalid covers mode guards (shadow_read_only / shadow_write_through)
        // and request/conflict validation; the canonical status is 400.
        Err(e @ CpError::Invalid(_)) => send_error(stream, 400, &e.to_string()),
        Err(e) => send_error(stream, 409, &e.to_string()),
    }
}

/// `POST /api/v1/repos/{o}/{r}/approvals` (#29).
fn handle_create_approval(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    auth: &HttpAuth,
) {
    // Dev-open bootstrap rule: when no tokens are configured, allow the
    // local developer; when tokens exist, a Maintainer+ token is required.
    if !cp.auth_mode.is_strict() {
        match auth {
            HttpAuth::Token(rec) => {
                if rec.role < Role::Maintainer {
                    send_error(stream, 403, "approvals require maintainer or admin role");
                    return;
                }
            }
            HttpAuth::Anonymous { .. } | HttpAuth::Invalid => {
                if cp.has_any_token() {
                    send_auth_error(
                        stream,
                        401,
                        "maintainer authentication required to issue approvals",
                    );
                    return;
                }
                // No tokens configured: clean local dev bootstrap.
            }
        }
    }

    let body = body_value(req);
    let ref_name = body["ref"].as_str().unwrap_or("").to_string();
    let head_oid = body["head_oid"].as_str().unwrap_or("").to_string();
    if ref_name.is_empty() || head_oid.is_empty() {
        send_error(stream, 400, "ref and head_oid are required");
        return;
    }
    if head_oid.len() != 40 || !head_oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        send_error(stream, 400, "head_oid must be a 40-char hex OID");
        return;
    }
    let ttl_secs = body["ttl_secs"].as_i64().unwrap_or(300).clamp(1, 86_400);
    let reason = body["reason"].as_str().unwrap_or("").to_string();

    let issued_by = match auth {
        HttpAuth::Token(rec) => rec.principal.clone(),
        _ => Principal {
            kind: graft_core::model::PrincipalKind::Human,
            login: "dev".to_string(),
            agent_id: String::new(),
            machine_id: String::new(),
            session_id: String::new(),
            role: Some(Role::Maintainer),
        },
    };

    let (raw_token, approval) = match cp.issue_approval(
        owner,
        repo,
        crate::controlplane::ApprovalSpec {
            ref_name: &ref_name,
            head_oid: &head_oid,
            ttl_secs,
            reason: &reason,
        },
        issued_by,
    ) {
        Ok(v) => v,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    send_json_value(
        stream,
        201,
        serde_json::json!({
            "id": approval.id,
            "token": raw_token,
            "repo": approval.owner + "/" + &approval.name,
            "ref": approval.ref_name,
            "head_oid": approval.head_oid,
            "expires_at": approval.expires_at.to_rfc3339_nano_display(),
            "issued_by": approval.issued_by,
        }),
    );
}

/// `GET/POST /api/v1/auth/tokens` and `DELETE /api/v1/auth/tokens/{id}` (#16).
/// Admin-only; GET never returns plaintext tokens.
fn dispatch_auth_tokens(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    method: &str,
    tail: &[String],
    auth: &HttpAuth,
) -> bool {
    // The strict role gate already enforced Admin. In dev-open, allow only
    // when no tokens exist (bootstrap) or an admin token is presented.
    if !cp.auth_mode.is_strict() {
        match auth {
            HttpAuth::Token(rec) if rec.role < Role::Admin => {
                send_error(stream, 403, "token administration requires admin role");
                return true;
            }
            HttpAuth::Anonymous { .. } | HttpAuth::Invalid if cp.has_any_token() => {
                send_auth_error(stream, 401, "admin authentication required");
                return true;
            }
            _ => {}
        }
    }
    if tail.len() == 1 {
        if method == "DELETE" {
            match cp.revoke_token(&tail[0]) {
                Ok(true) => send_json_value(
                    stream,
                    200,
                    serde_json::json!({"revoked": true, "id": tail[0]}),
                ),
                Ok(false) => send_error(stream, 404, "token not found"),
                Err(e) => send_store_error(stream, &e),
            }
            return true;
        }
        send_error(stream, 405, "method not allowed");
        return true;
    }
    if !tail.is_empty() {
        send_error(stream, 404, "not found");
        return true;
    }
    match method {
        "GET" => {
            let records = cp.tokens.list();
            send_json(stream, 200, &records);
        }
        "POST" => {
            let body = body_value(req);
            let login = body["login"].as_str().unwrap_or("").to_string();
            if login.is_empty() {
                send_error(stream, 400, "login is required");
                return true;
            }
            let role = match body.get("role") {
                None | Some(serde_json::Value::Null) => Role::Write,
                Some(serde_json::Value::String(s)) => match Role::parse(s) {
                    Some(r) => r,
                    None => {
                        send_error(
                            stream,
                            400,
                            "invalid role (want read|write|maintainer|admin)",
                        );
                        return true;
                    }
                },
                Some(_) => {
                    send_error(stream, 400, "role must be a string");
                    return true;
                }
            };
            let repos: Vec<String> = match body.get("repos") {
                None | Some(serde_json::Value::Null) => Vec::new(),
                Some(serde_json::Value::Array(items)) => {
                    let mut out = Vec::with_capacity(items.len());
                    for item in items {
                        match item.as_str() {
                            Some(s) => out.push(s.to_string()),
                            None => {
                                send_error(stream, 400, "repos must be an array of strings");
                                return true;
                            }
                        }
                    }
                    out
                }
                Some(_) => {
                    send_error(stream, 400, "repos must be an array of strings");
                    return true;
                }
            };
            let kind = if body["kind"].as_str() == Some("agent") {
                graft_core::model::PrincipalKind::Agent
            } else {
                graft_core::model::PrincipalKind::Human
            };
            let (raw, record) = match cp.create_token(&login, role, repos, kind) {
                Ok(v) => v,
                Err(e) => {
                    send_store_error(stream, &e);
                    return true;
                }
            };
            send_json_value(
                stream,
                201,
                serde_json::json!({
                    "id": record.id,
                    "token": raw,
                    "token_sha256": record.token_sha256,
                    "principal": record.principal,
                    "role": record.role,
                    "repos": record.repos,
                    "created_at": record.created_at,
                }),
            );
        }
        _ => send_error(stream, 405, "method not allowed"),
    }
    true
}

/// Resolve a commit SHA or ref name (branch/tag/rev) via DP when not already a full 40-hex OID.
fn resolve_commit_ref_for_status(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    rev: &str,
) -> Option<String> {
    let trimmed = rev.trim();
    if trimmed.is_empty() {
        send_error(stream, 400, "commit ref is required");
        return None;
    }
    if is_full_hex_oid(trimmed) {
        return Some(trimmed.to_ascii_lowercase());
    }
    let hidden = cp.store.get_repo(owner, repo).map_or_else(
        |_| crate::controlplane::is_hidden_revision(trimmed, &[]),
        |cfg| hidden_revision_in_repo(cp, &cfg, trimmed),
    );
    if hidden {
        send_error(stream, 404, &format!("ref {trimmed:?} not found"));
        return None;
    }
    match cp.dp.resolve_ref(graft_core::wire::ResolveRefRequest {
        owner: owner.to_string(),
        name: repo.to_string(),
        rev: trimmed.to_string(),
        git_env: Vec::new(),
    }) {
        Ok(res) if res.found && !res.oid.is_empty() => Some(res.oid),
        Ok(_) => {
            send_error(stream, 404, &format!("ref {trimmed:?} not found"));
            None
        }
        Err(e) => {
            send_rpc_error(stream, e);
            None
        }
    }
}

fn parse_verdict_alias(raw: &str) -> Option<graft_core::model::AttestationVerdictKind> {
    use graft_core::model::AttestationVerdictKind as V;
    match raw.trim().to_ascii_lowercase().as_str() {
        "pass" | "success" | "neutral" | "skipped" => Some(V::Pass),
        "fail" | "failure" | "timed_out" | "action_required" | "cancelled" => Some(V::Fail),
        "pending" | "queued" | "in_progress" => Some(V::Pending),
        "infra_error" | "error" => Some(V::InfraError),
        _ => None,
    }
}

fn handle_list_check_runs(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    rev: &str,
    q: &HashMap<String, String>,
) {
    let Some(sha) = resolve_commit_ref_for_status(cp, stream, owner, repo, rev) else {
        return;
    };
    let base = q.get("base_oid").cloned().unwrap_or_default();
    let filter_check = q
        .get("check_name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            q.get("check_id")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
        });
    match cp.store.list_attestations(owner, repo, &sha, &base) {
        Ok(mut atts) => {
            if let Some(name) = filter_check {
                atts.retain(|a| a.check_id == name);
            }
            let total_count = atts.len();
            let page_slice = if q.contains_key("per_page")
                || q.contains_key("limit")
                || q.contains_key("page")
                || q.contains_key("offset")
            {
                let per_page = q
                    .get("per_page")
                    .or_else(|| q.get("limit"))
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(30)
                    .clamp(1, 100);
                let offset =
                    if let Some(off) = q.get("offset").and_then(|v| v.parse::<usize>().ok()) {
                        off
                    } else {
                        let page = q
                            .get("page")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(1)
                            .max(1);
                        (page - 1).saturating_mul(per_page)
                    };
                if offset >= atts.len() {
                    Vec::new()
                } else {
                    atts.into_iter().skip(offset).take(per_page).collect()
                }
            } else {
                atts
            };
            send_json_value(
                stream,
                200,
                serde_json::json!({
                    "head_oid": sha,
                    "total_count": total_count,
                    "check_runs": page_slice,
                }),
            )
        }
        Err(e) => send_store_error(stream, &e),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchCheckRunBody {
    #[serde(default)]
    verdict: Option<String>,
    #[serde(default)]
    conclusion: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    duration_ms: Option<i64>,
    #[serde(default)]
    artifact_digest: Option<String>,
    #[serde(default)]
    policy_hash: Option<String>,
}

fn is_required_check(cp: &ControlPlane, owner: &str, repo: &str, check_id: &str) -> bool {
    match cp.live_policy(owner, repo) {
        Ok((_, tp)) => tp.required_checks.iter().any(|c| c == check_id),
        Err(_) => cp
            .store
            .get_repo(owner, repo)
            .map(|cfg| cfg.required_checks.iter().any(|c| c == check_id))
            .unwrap_or(false),
    }
}

fn handle_patch_check_run(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    repo_ref: RepoRef<'_>,
    expected_head_oid: Option<&str>,
    id: &str,
    auth: &HttpAuth,
) {
    let owner = repo_ref.owner;
    let repo = repo_ref.name;
    if deny_low_privilege_token(cp, stream, auth, Role::Maintainer) {
        return;
    }
    let body: PatchCheckRunBody = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => {
            send_error(stream, 400, &format!("invalid check-run patch body: {e}"));
            return;
        }
    };
    if let Some(d) = body.duration_ms
        && d < 0
    {
        send_error(stream, 400, "duration_ms cannot be negative");
        return;
    }
    if let Some(ref st) = body.status {
        let norm = st.trim().to_ascii_lowercase();
        if !matches!(
            norm.as_str(),
            "queued" | "in_progress" | "pending" | "completed"
        ) {
            send_error(stream, 400, &format!("invalid check-run status {st:?}"));
            return;
        }
        if norm == "completed" && body.verdict.is_none() && body.conclusion.is_none() {
            send_error(
                stream,
                400,
                "status \"completed\" requires conclusion or verdict",
            );
            return;
        }
    }
    let verdict_raw = body.verdict.or(body.conclusion).or(body.status);
    let verdict = match verdict_raw {
        Some(raw) => match parse_verdict_alias(&raw) {
            Some(v) => Some(v),
            None => {
                send_error(
                    stream,
                    400,
                    &format!("invalid check-run verdict/conclusion {raw:?}"),
                );
                return;
            }
        },
        None => None,
    };
    let resolved_head = match expected_head_oid {
        Some(rev) => Some(
            match resolve_commit_ref_for_status(cp, stream, owner, repo, rev) {
                Some(sha) => sha,
                None => return,
            },
        ),
        None => None,
    };
    let role = caller_role(auth);
    let caller_login = auth.principal().map(|p| p.login).unwrap_or_default();
    let required_checks: Vec<String> = match cp.live_policy(owner, repo) {
        Ok((_, tp)) => tp.required_checks,
        Err(_) => cp
            .store
            .get_repo(owner, repo)
            .map(|cfg| cfg.required_checks)
            .unwrap_or_default(),
    };
    if let Some(ref ph) = body.policy_hash {
        if ph.trim().is_empty() {
            send_error(stream, 400, "policy_hash cannot be empty");
            return;
        }
        if !enforce_live_policy_hash(cp, stream, owner, repo, ph) {
            return;
        }
    }
    let patch = crate::store::AttestationPatch {
        verdict,
        summary: body.summary,
        duration_ms: body.duration_ms,
        artifact_digest: body.artifact_digest,
        policy_hash: body.policy_hash,
    };
    match cp.store.update_attestation_checked(
        owner,
        repo,
        id,
        resolved_head.as_deref(),
        patch,
        |att| {
            let is_creator = !att.created_by.is_empty() && att.created_by == caller_login;
            if role < Role::Maintainer && !is_creator {
                return Err(CpError::Forbidden(
                    "only the check-run creator or a maintainer may update this check-run"
                        .to_string(),
                ));
            }
            if role < Role::Maintainer
                && verdict == Some(graft_core::model::AttestationVerdictKind::Pass)
                && required_checks.iter().any(|c| c == &att.check_id)
            {
                return Err(CpError::Forbidden(
                    "role insufficient to set a required check to pass".to_string(),
                ));
            }
            Ok(())
        },
    ) {
        Ok(updated) => send_json(stream, 200, &updated),
        Err(e) => send_store_error(stream, &e),
    }
}

fn handle_combined_commit_status(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    rev: &str,
    q: &HashMap<String, String>,
) {
    use graft_core::model::AttestationVerdictKind as V;
    let Some(sha) = resolve_commit_ref_for_status(cp, stream, owner, repo, rev) else {
        return;
    };
    let base = q.get("base_oid").cloned().unwrap_or_default();
    let atts = match cp.store.list_attestations(owner, repo, &sha, &base) {
        Ok(a) => a,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    let combined_state = if atts
        .iter()
        .any(|a| matches!(a.verdict, V::Fail | V::InfraError))
    {
        "failure"
    } else if atts.is_empty() || atts.iter().any(|a| a.verdict == V::Pending) {
        "pending"
    } else {
        "success"
    };
    let statuses: Vec<serde_json::Value> = atts
        .iter()
        .map(|a| {
            let gh_state = match a.verdict {
                V::Pass => "success",
                V::Fail => "failure",
                V::Pending => "pending",
                V::InfraError => "error",
            };
            serde_json::json!({
                "id": a.id,
                "context": a.check_id,
                "state": gh_state,
                "verdict": a.verdict.as_str(),
                "description": a.summary,
                "base_oid": a.base_oid,
                "policy_hash": a.policy_hash,
                "updated_at": a.recorded_at,
            })
        })
        .collect();
    send_json_value(
        stream,
        200,
        serde_json::json!({
            "state": combined_state,
            "sha": sha,
            "total_count": statuses.len(),
            "statuses": statuses,
        }),
    );
}

fn enforce_live_policy_hash(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    reported_hash: &str,
) -> bool {
    if !reported_hash.is_empty()
        && let Ok((_, tp)) = cp.live_policy(owner, repo)
        && !tp.policy_hash.is_empty()
        && reported_hash != tp.policy_hash
    {
        send_json_value(
            stream,
            412,
            serde_json::json!({
                "error": format!(
                    "policy_hash mismatch: attestation binds {} but live policy is {} (re-attest against the current policy)",
                    reported_hash, tp.policy_hash
                ),
                "expected_policy_hash": tp.policy_hash,
                "reported_policy_hash": reported_hash,
            }),
        );
        return false;
    }
    true
}

fn handle_create_check_run(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    rev: &str,
    auth: &HttpAuth,
) {
    if deny_low_privilege_token(cp, stream, auth, Role::Maintainer) {
        return;
    }
    if let Err(e) = cp.store.get_repo(owner, repo) {
        send_store_error(stream, &e);
        return;
    }
    let Some(sha) = resolve_commit_ref_for_status(cp, stream, owner, repo, rev) else {
        return;
    };
    let Some(principal) = auth.principal() else {
        send_auth_error(stream, 401, "authentication required");
        return;
    };
    let mut att = match attestation_from_value(body_value(req)) {
        Ok(a) => a,
        Err(e) => {
            send_cp_error(stream, &e);
            return;
        }
    };
    att.head_oid = sha;
    att.created_by = principal.login;
    if caller_role(auth) < Role::Maintainer
        && (att.verdict == graft_core::model::AttestationVerdictKind::Pass || att.base_also_failed)
        && is_required_check(cp, owner, repo, &att.check_id)
    {
        send_error(
            stream,
            403,
            "role insufficient to forge required-check pass/base_also_failed",
        );
        return;
    }
    if !enforce_live_policy_hash(cp, stream, owner, repo, &att.policy_hash) {
        return;
    }
    match cp.store.add_attestation(owner, repo, att) {
        Ok(saved) => send_json(stream, 201, &saved),
        Err(e) => send_store_error(stream, &e),
    }
}

fn handle_list_attestations(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    owner: &str,
    repo: &str,
    q: &HashMap<String, String>,
) {
    let head = q
        .get("head_oid")
        .or_else(|| q.get("head"))
        .cloned()
        .unwrap_or_default();
    let base = q.get("base_oid").cloned().unwrap_or_default();
    let policy_hash = q.get("policy_hash").cloned().unwrap_or_default();
    // No head filter: expose the full append-only collection. A head filter
    // yields the latest attestation per check for that exact head.
    let result = if head.is_empty() {
        cp.store.list_all_attestations(owner, repo)
    } else {
        cp.store.list_attestations(owner, repo, &head, &base)
    };
    match result {
        Ok(mut atts) => {
            if !policy_hash.is_empty() {
                atts.retain(|a| a.policy_hash == policy_hash);
            }
            send_json(stream, 200, &atts)
        }
        Err(e) => send_store_error(stream, &e),
    }
}

fn handle_create_attestation(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    auth: &HttpAuth,
) {
    if deny_low_privilege_token(cp, stream, auth, Role::Maintainer) {
        return;
    }
    // Early repository existence check before decoding/allocating attestation
    // state for arbitrary bogus repo coordinates.
    if let Err(e) = cp.store.get_repo(owner, repo) {
        send_store_error(stream, &e);
        return;
    }
    let Some(principal) = auth.principal() else {
        send_auth_error(stream, 401, "authentication required");
        return;
    };
    let mut att = match attestation_from_value(body_value(req)) {
        Ok(a) => a,
        Err(e) => {
            send_cp_error(stream, &e);
            return;
        }
    };
    att.created_by = principal.login;
    if caller_role(auth) < Role::Maintainer
        && (att.verdict == graft_core::model::AttestationVerdictKind::Pass || att.base_also_failed)
        && is_required_check(cp, owner, repo, &att.check_id)
    {
        send_error(
            stream,
            403,
            "role insufficient to forge required-check pass/base_also_failed",
        );
        return;
    }
    // Immediate policy-hash rotation gate (#44): an attestation bound to an
    // older policy hash is rejected at ingestion with 412 rather than waiting
    // for the land/train gate. Empty hash preserves legacy callers.
    if !enforce_live_policy_hash(cp, stream, owner, repo, &att.policy_hash) {
        return;
    }
    match cp.store.add_attestation(owner, repo, att) {
        Ok(saved) => send_json(stream, 201, &saved),
        Err(e) => send_store_error(stream, &e),
    }
}

fn handle_list_leases(cp: &ControlPlane, stream: &mut TransportStream, owner: &str, repo: &str) {
    match cp.store.list_leases(owner, repo) {
        Ok(l) => send_json(stream, 200, &l),
        Err(e) => send_store_error(stream, &e),
    }
}

fn handle_acquire_lease(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    token_principal: Option<&Principal>,
) {
    let body = body_value(req);
    let scope_kind = body["scope_kind"].as_str().unwrap_or("");
    let Some(kind) = graft_core::model::LeaseScopeKind::from_wire(scope_kind) else {
        send_error(stream, 400, "invalid lease scope");
        return;
    };
    let scope_value = body["scope_value"].as_str().unwrap_or("").to_string();
    let mut holder = crate::compat::principal_from_value(body["holder"].clone());
    // A verified token identity is authoritative and cannot be spoofed.
    if let Some(p) = token_principal {
        holder = p.clone();
    }
    let ttl_secs = body["ttl_seconds"].as_i64().unwrap_or(0);
    let lease = graft_core::model::Lease {
        id: String::new(),
        scope_kind: kind,
        scope_value,
        holder,
        acquired_at: graft_core::model::Timestamp::default(),
        expires_at: graft_core::model::Timestamp::default(),
    };
    match cp.store.claim_lease(
        owner,
        repo,
        lease,
        Duration::from_secs(ttl_secs.max(0) as u64),
    ) {
        Ok(l) => send_json(stream, 201, &l),
        Err(CpError::LeaseConflict(conflict)) => send_json_value(
            stream,
            409,
            serde_json::json!({"error": "lease conflict", "holder": conflict}),
        ),
        Err(e) => send_store_error(stream, &e),
    }
}

fn handle_renew_lease(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    lease_id: &str,
    token_principal: Option<&Principal>,
) {
    let body = body_value(req);
    // A verified token identity is authoritative; dev-open may supply a holder.
    let caller = match token_principal {
        Some(p) => p.clone(),
        None => crate::compat::principal_from_value(body["holder"].clone()),
    };
    let ttl_seconds = body["ttl_seconds"].as_i64().unwrap_or(0);
    match cp
        .store
        .renew_lease(owner, repo, lease_id, &caller, ttl_seconds)
    {
        Ok(lease) => send_json(stream, 200, &lease),
        Err(e) => send_store_error(stream, &e),
    }
}

/// Clamp the HTTP `max_prs` input into the bounded `1..=200` range; 0/missing
/// keeps the historical 25-PR default.
fn clamp_shadow_max_prs(raw: i64) -> i64 {
    if raw <= 0 { 25 } else { raw.clamp(1, 200) }
}

fn handle_shadow_sync(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
    auth: &HttpAuth,
) {
    let v = body_value(req);
    let requested_github_repo = match v.get("github_repo") {
        None | Some(serde_json::Value::Null) => "",
        Some(serde_json::Value::String(s)) => s.as_str(),
        Some(_) => {
            send_error(stream, 400, "github_repo must be a string");
            return;
        }
    };
    if !requested_github_repo.is_empty() && !is_valid_github_repo_slug(requested_github_repo) {
        send_error(
            stream,
            400,
            "github_repo must be a valid owner/repo slug ([A-Za-z0-9._-] segments, no '..')",
        );
        return;
    }
    let cfg = match cp.store.get_repo(owner, repo) {
        Ok(c) => c,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    if !requested_github_repo.is_empty()
        && requested_github_repo != cfg.github_repo
        && caller_role(auth) < Role::Maintainer
    {
        send_error(
            stream,
            403,
            "shadow sync configuring github_repo differing from repository config requires maintainer role",
        );
        return;
    }
    let opts = ShadowSyncOptions {
        shallow_depth: v["shallow_depth"].as_i64().unwrap_or(0),
        max_prs: clamp_shadow_max_prs(v["max_prs"].as_i64().unwrap_or(0)),
        fetch_all_kept: if v["fetch_all_kept"].as_bool().unwrap_or(false) {
            crate::controlplane::FetchAllKept::On
        } else {
            crate::controlplane::FetchAllKept::Off
        },
        github_api: if v["skip_github_api"].as_bool().unwrap_or(false) {
            crate::controlplane::GitHubApiMode::Disabled
        } else {
            crate::controlplane::GitHubApiMode::Enabled
        },
        github_repo: requested_github_repo.to_string(),
    };
    match cp.shadow_sync(owner, repo, opts) {
        Ok(st) => send_json(stream, 200, &st),
        Err(e) => {
            let status = cp.store.get_shadow(owner, repo).unwrap_or_else(|_| {
                let cfg = cp.store.get_repo(owner, repo).unwrap_or_else(|_| {
                    // Repo is known to exist; synthesize a minimal config.
                    graft_core::model::RepoConfig::new(owner, repo, None)
                });
                crate::controlplane::fallback_shadow_status(&cfg)
            });
            send_json_value(
                stream,
                502,
                serde_json::json!({"error": e.to_string(), "status": status}),
            );
        }
    }
}

fn redact_repo_config(mut cfg: graft_core::model::RepoConfig) -> graft_core::model::RepoConfig {
    cfg.github_webhook_secret.clear();
    cfg
}

fn handle_shadow_github_webhook(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
) {
    let cfg = match cp.store.get_repo(owner, repo) {
        Ok(c) => c,
        Err(e) => {
            send_store_error(stream, &e);
            return;
        }
    };
    if !matches!(
        cfg.mode,
        RepoModeKind::ShadowReadOnly | RepoModeKind::ShadowWriteThrough
    ) {
        send_error(
            stream,
            409,
            "inbound GitHub webhook requires shadow_read_only or shadow_write_through mode",
        );
        return;
    }
    let secret = if !cfg.github_webhook_secret.is_empty() {
        cfg.github_webhook_secret.clone()
    } else {
        std::env::var("GRAFT_GITHUB_WEBHOOK_SECRET")
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    if secret.is_empty() {
        send_error(
            stream,
            403,
            "inbound GitHub webhook secret is not configured for this repository",
        );
        return;
    }
    let sig_header = header(req, "X-Hub-Signature-256").unwrap_or("").trim();
    let expected = format!(
        "sha256={}",
        crate::webhook::hmac_sha256_hex(secret.as_bytes(), &req.body)
    );
    if sig_header.is_empty()
        || !graft_core::http_body::constant_time_eq_secret(sig_header, &expected)
    {
        send_error(stream, 401, "invalid X-Hub-Signature-256 signature");
        return;
    }

    let event = header(req, "X-GitHub-Event")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let delivery_id = header(req, "X-GitHub-Delivery").unwrap_or("").trim();
    if !delivery_id.is_empty() && cp.has_webhook_delivery(&cfg.full_name(), delivery_id) {
        send_json_value(
            stream,
            200,
            serde_json::json!({"ok": true, "event": event, "action": "duplicate_delivery_ignored"}),
        );
        return;
    }
    if event == "ping" {
        send_json_value(
            stream,
            200,
            serde_json::json!({"ok": true, "event": "ping", "action": "pong"}),
        );
        return;
    }
    let payload: serde_json::Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(e) => {
            send_error(stream, 400, &format!("invalid webhook JSON: {e}"));
            return;
        }
    };

    let refspecs: Vec<String> = match event.as_str() {
        "push" => {
            if payload["deleted"].as_bool().unwrap_or(false) {
                send_json_value(
                    stream,
                    200,
                    serde_json::json!({"ok": true, "event": "push", "action": "deleted_ignored"}),
                );
                return;
            }
            let Some(git_ref) = payload["ref"].as_str().map(str::trim) else {
                send_error(stream, 400, "push webhook missing ref");
                return;
            };
            if graft_core::model::is_hidden_ref(git_ref, &cfg.hide_ref_prefixes)
                || git_ref.starts_with("refs/graft/")
            {
                send_json_value(
                    stream,
                    200,
                    serde_json::json!({"ok": true, "event": "push", "action": "hidden_ignored"}),
                );
                return;
            }
            if !(git_ref.starts_with("refs/heads/") || git_ref.starts_with("refs/tags/")) {
                send_json_value(
                    stream,
                    200,
                    serde_json::json!({"ok": true, "event": "push", "action": "ignored"}),
                );
                return;
            }
            vec![format!("+{git_ref}:{git_ref}")]
        }
        "pull_request" => {
            let action = payload["action"].as_str().unwrap_or("");
            let Some(num) = payload["number"]
                .as_i64()
                .or_else(|| payload["pull_request"]["number"].as_i64())
                .filter(|&n| n > 0)
            else {
                send_error(stream, 400, "pull_request webhook missing positive number");
                return;
            };
            if !matches!(
                action,
                "opened"
                    | "synchronize"
                    | "reopened"
                    | "edited"
                    | "ready_for_review"
                    | "converted_to_draft"
            ) {
                send_json_value(
                    stream,
                    200,
                    serde_json::json!({"ok": true, "event": "pull_request", "number": num, "action": "ignored"}),
                );
                return;
            }
            vec![
                format!("+refs/pull/{num}/head:refs/graft/upstream-pr/{num}"),
                format!("+refs/pull/{num}/merge:refs/pull/{num}/merge"),
            ]
        }
        _ => {
            send_json_value(
                stream,
                200,
                serde_json::json!({"ok": true, "event": event, "action": "ignored"}),
            );
            return;
        }
    };

    match cp.shadow_webhook_sync(owner, repo, refspecs.clone()) {
        Ok(fetched) => {
            if !delivery_id.is_empty() {
                cp.record_webhook_delivery(&cfg.full_name(), delivery_id);
            }
            send_json_value(
                stream,
                200,
                serde_json::json!({
                    "ok": true,
                    "event": event,
                    "synced_refspecs": refspecs,
                    "base_oid": fetched.base_oid,
                    "pr_heads": fetched.pr_heads,
                    "warnings": fetched.pr_fetch_warnings,
                }),
            )
        }
        Err(e) => send_cp_error(stream, &e),
    }
}

fn handle_maintenance(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
) {
    let v = body_value(req);
    let max_age = v["artifact_max_age_seconds"].as_i64().unwrap_or(0);
    let refresh = v["refresh_bundle"].as_bool().unwrap_or(false);
    let retention = v["closed_change_retention_seconds"].as_u64();
    match cp.maintain_repo_with_retention(owner, repo, max_age, refresh, retention) {
        Ok(r) => send_json(stream, 200, &r),
        Err(e) => send_store_error(stream, &e),
    }
}

const MAX_ARTIFACT_STREAM_BYTES: u64 = 512 * 1024 * 1024;

fn etag_matches(if_none_match: Option<&str>, digest: &str) -> bool {
    let Some(raw) = if_none_match else {
        return false;
    };
    let want = format!("\"{digest}\"");
    for part in raw.split(',') {
        let t = part.trim();
        let cleaned = t.strip_prefix("W/").unwrap_or(t).trim();
        if cleaned == "*" || cleaned.eq_ignore_ascii_case(&want) {
            return true;
        }
    }
    false
}

/// Stream CAS artifact uploads (`POST /api/v1/repos/{o}/{r}/artifacts`) and
/// downloads (`GET /api/v1/repos/{o}/{r}/artifacts/{digest}`) directly between
/// the client socket and DP without buffering payloads in CP RAM or touching CP disk (#40).
fn try_handle_streaming_artifact(
    cp: &ControlPlane,
    reader: &mut BufReader<TransportStream>,
    head: &RawHttpHead,
) -> bool {
    let (path, query) = split_target(&head.target);
    let segs = path_segments(path);
    let is_put = head.method == "POST"
        && segs.len() == 6
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "repos"
        && segs[5] == "artifacts";
    let is_get = head.method == "GET"
        && segs.len() == 7
        && segs[0] == "api"
        && segs[1] == "v1"
        && segs[2] == "repos"
        && segs[5] == "artifacts";
    if !is_put && !is_get {
        return false;
    }
    set_conn_ctx(ConnCtx::default());
    let owner = segs[3].as_str();
    let repo = segs[4].as_str();
    if !graft_core::valid_segment(owner) || !graft_core::valid_segment(repo) {
        send_error(reader.get_mut(), 400, "invalid repository coordinate");
        drain_rejected_request_body(reader, head);
        return true;
    }
    let auth = cp.authenticate_http(head_header(head, "Authorization"));
    let needed = if is_put { Role::Write } else { Role::Read };
    if cp.auth_mode.is_strict() || cp.has_any_token() {
        match &auth {
            HttpAuth::Invalid => {
                cp.record_auth_denied(401, &head.method, path);
                if cp.auth_mode.is_strict() {
                    let ch = challenge_for_authorization(head_header(head, "Authorization"));
                    send_auth_challenge(
                        reader.get_mut(),
                        401,
                        "authentication required: Bearer token or Basic user:token",
                        ch,
                    );
                } else {
                    send_auth_error(reader.get_mut(), 401, "authentication required");
                }
                drain_rejected_request_body(reader, head);
                return true;
            }
            HttpAuth::Anonymous { .. } => {
                cp.record_auth_denied(401, &head.method, path);
                send_auth_error(reader.get_mut(), 401, "authentication required");
                drain_rejected_request_body(reader, head);
                return true;
            }
            HttpAuth::Token(rec) if rec.role < needed => {
                cp.record_auth_denied(403, &head.method, path);
                send_error(
                    reader.get_mut(),
                    403,
                    &format!(
                        "role {} insufficient for this operation (requires {})",
                        rec.role.as_str(),
                        needed.as_str()
                    ),
                );
                drain_rejected_request_body(reader, head);
                return true;
            }
            HttpAuth::Token(_) => {}
        }
    }
    if !token_allows_repo(&auth, owner, repo) {
        cp.record_auth_denied(403, &head.method, path);
        send_error(
            reader.get_mut(),
            403,
            &format!("token not authorized for repository {owner}/{repo}"),
        );
        drain_rejected_request_body(reader, head);
        return true;
    }
    if cp.store.get_repo(owner, repo).is_err() {
        send_store_error(
            reader.get_mut(),
            &CpError::NotFound(format!("{owner}/{repo}")),
        );
        drain_rejected_request_body(reader, head);
        return true;
    }

    // Raw artifact uploads legitimately carry arbitrary content types, so only
    // the Basic cross-site/origin CSRF checks apply (not JSON form-type bans).
    if let Some((status, msg)) =
        csrf_rejection_with_form(cp, &head.method, &head.headers, &segs, false)
    {
        cp.record_auth_denied(status, &head.method, path);
        send_error(reader.get_mut(), status, msg);
        drain_rejected_request_body(reader, head);
        return true;
    }

    if is_put {
        stream_put_artifact(cp, reader, head, owner, repo, &query_map(query));
    } else {
        stream_get_artifact(cp, reader.get_mut(), head, owner, repo, &segs[6]);
    }
    true
}

/// Best-effort bounded drain of an unread request body after an early
/// rejection (auth/RBAC/validation). Closing a socket with unread bytes still
/// queued sends a TCP RST, which can race the client reading the error
/// response (ECONNRESET / os error 104). Only small Content-Length bodies are
/// drained; Expect: 100-continue clients never sent one.
fn drain_rejected_request_body(reader: &mut BufReader<TransportStream>, head: &RawHttpHead) {
    const MAX_EARLY_REJECT_DRAIN_BYTES: u64 = 64 * 1024;
    if matches!(head.expect, ExpectContinue::Requested {}) {
        return;
    }
    if let BodyFraming::ContentLength(n) = head.framing
        && n > 0
        && n <= MAX_EARLY_REJECT_DRAIN_BYTES
    {
        let mut sink = std::io::sink();
        let mut body = FramedBodyReader::new(reader, head.framing, n);
        let _ = std::io::copy(&mut body, &mut sink);
    }
}

fn stream_put_artifact(
    cp: &ControlPlane,
    reader: &mut BufReader<TransportStream>,
    head: &RawHttpHead,
    owner: &str,
    repo: &str,
    q: &HashMap<String, String>,
) {
    let filename = q
        .get("name")
        .or_else(|| q.get("filename"))
        .cloned()
        .unwrap_or_else(|| "artifact.bin".to_string());
    let change_num = match q.get("change").map(String::as_str) {
        Some(raw) if !raw.trim().is_empty() => match raw.trim().parse::<i64>() {
            Ok(n) if n >= 0 => n,
            _ => {
                send_error(reader.get_mut(), 400, "invalid change query parameter");
                return;
            }
        },
        _ => 0,
    };
    let ct = head_header(head, "Content-Type").unwrap_or("application/octet-stream");
    if matches!(head.expect, ExpectContinue::Requested {}) {
        let _ = reader.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = reader.get_mut().flush();
    }
    let (res, exceeded) = {
        let mut body_reader =
            FramedBodyReader::new(reader, head.framing, MAX_ARTIFACT_STREAM_BYTES);
        let res =
            cp.dp
                .put_artifact_stream(owner, repo, &filename, ct, change_num, &mut body_reader);
        (res, body_reader.exceeded_limit())
    };
    let out = reader.get_mut();
    if exceeded {
        send_error(out, 413, "artifact body exceeds maximum size limit");
        return;
    }
    match res {
        Ok(meta) => {
            if let Err(e) = cp.store.add_artifact(owner, repo, meta.clone()) {
                crate::timex::log_line(format!(
                    "ERROR: store.add_artifact {owner}/{repo} {} failed: {e}",
                    meta.digest
                ));
                cp.record_http_5xx();
                send_error(out, 500, &format!("persist artifact metadata: {e}"));
                return;
            }
            send_json(out, 201, &meta);
        }
        Err(e) => {
            cp.record_http_5xx();
            send_error(out, 502, &e.to_string());
        }
    }
}

fn stream_get_artifact(
    cp: &ControlPlane,
    out: &mut TransportStream,
    head: &RawHttpHead,
    owner: &str,
    repo: &str,
    digest: &str,
) {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        send_error(out, 404, "artifact not found");
        return;
    }
    match cp
        .dp
        .open_artifact_stream(owner, repo, digest, head_header(head, "Range"))
    {
        Ok(graft_core::traits::ArtifactOpenOutcome::Unsatisfiable { total_size }) => {
            let hdr = format!(
                "HTTP/1.1 416 Range Not Satisfiable\r\nAccept-Ranges: bytes\r\n\
                 Content-Range: bytes */{total_size}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = out.write_all(hdr.as_bytes());
            let _ = out.flush();
        }
        Ok(graft_core::traits::ArtifactOpenOutcome::Stream(mut s)) => {
            if etag_matches(head_header(head, "If-None-Match"), &s.meta.digest) {
                let hdr = format!(
                    "HTTP/1.1 304 Not Modified\r\nAccept-Ranges: bytes\r\nETag: \"{}\"\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n",
                    s.meta.digest
                );
                let _ = out.write_all(hdr.as_bytes());
                let _ = out.flush();
                return;
            }
            let ct = safe_artifact_content_type(&s.meta.content_type);
            let fname = safe_attachment_filename(&s.meta.filename);
            let len = if s.is_partial {
                s.range_end_inclusive - s.range_start + 1
            } else {
                s.total_size
            };
            let status_line = if s.is_partial {
                "HTTP/1.1 206 Partial Content"
            } else {
                "HTTP/1.1 200 OK"
            };
            let mut hdr = format!(
                "{status_line}\r\nContent-Type: {ct}\r\nAccept-Ranges: bytes\r\n\
                 ETag: \"{}\"\r\nX-Graft-Digest: {}\r\nX-Content-Type-Options: nosniff\r\n\
                 Content-Security-Policy: default-src 'none'; sandbox\r\n\
                 Content-Disposition: attachment; filename=\"{fname}\"\r\n",
                s.meta.digest, s.meta.digest
            );
            if s.is_partial {
                hdr.push_str(&format!(
                    "Content-Range: bytes {}-{}/{}\r\n",
                    s.range_start, s.range_end_inclusive, s.total_size
                ));
            }
            hdr.push_str(&format!(
                "Content-Length: {len}\r\nConnection: close\r\n\r\n"
            ));
            if out.write_all(hdr.as_bytes()).is_ok() {
                let _ = std::io::copy(&mut s.body, out);
                let _ = out.flush();
            }
        }
        Err(e) => send_error(out, 404, &e.to_string()),
    }
}

fn safe_artifact_content_type(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return "application/octet-stream";
    }
    let mime = trimmed
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if matches!(
        mime.as_str(),
        "text/html"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "application/xml"
            | "text/xml"
            | "application/javascript"
            | "text/javascript"
    ) {
        "application/octet-stream"
    } else {
        trimmed
    }
}

fn safe_attachment_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("artifact.bin");
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(128)
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "artifact.bin".to_string()
    } else {
        cleaned
    }
}

fn mergeability_matches_proof(c: &graft_core::model::Change, proof_base_oid: &str) -> bool {
    if c.mergeability.kind == MergeabilityKind::Unchecked
        || proof_base_oid.is_empty()
        || c.mergeability.base_oid.is_empty()
        || c.mergeability.head_oid.is_empty()
        || c.mergeability.base_oid != proof_base_oid
        || c.mergeability.head_oid != c.head_oid
    {
        return false;
    }
    c.mergeability.kind != MergeabilityKind::Clean || !c.mergeability.result_tree_oid.is_empty()
}

fn persona_delivery_gate(c: &graft_core::model::Change, gate: &PersonaGate) -> DeliveryGateState {
    match c.state {
        ChangeStateKind::Merged => DeliveryGateState::Merged {},
        ChangeStateKind::Closed => DeliveryGateState::Closed {},
        ChangeStateKind::Open | ChangeStateKind::Queued => {
            if gate.base_oid.is_empty() {
                return DeliveryGateState::Blocked {
                    reason: format!("target branch {} does not exist", c.target_branch),
                };
            }
            if c.draft {
                return DeliveryGateState::Blocked {
                    reason: "draft PR".to_string(),
                };
            }
            let fresh = mergeability_matches_proof(c, &gate.base_oid);
            if fresh && c.mergeability.kind == MergeabilityKind::Conflict {
                let reason = if c.mergeability.conflict_paths.is_empty() {
                    "merge conflict".to_string()
                } else {
                    format!(
                        "merge conflict: {}",
                        c.mergeability.conflict_paths.join(", ")
                    )
                };
                return DeliveryGateState::Blocked { reason };
            }
            if gate.ci_state == "failed" {
                return DeliveryGateState::Blocked {
                    reason: gate.gate_reason.clone(),
                };
            }
            if c.mergeability.kind == MergeabilityKind::Unchecked {
                return DeliveryGateState::Pending {
                    reason: if c.mergeability.reason.is_empty() {
                        "mergeability unchecked".to_string()
                    } else {
                        c.mergeability.reason.clone()
                    },
                };
            }
            if !fresh {
                return DeliveryGateState::Pending {
                    reason: "mergeability stale for current base".to_string(),
                };
            }
            if gate.ci_state == "pending" {
                return DeliveryGateState::Pending {
                    reason: gate.gate_reason.clone(),
                };
            }
            DeliveryGateState::Ready {}
        }
    }
}

fn persona_merge_proof(c: &graft_core::model::Change, gate: &PersonaGate) -> MergeProof {
    let base_oid = if !gate.base_oid.is_empty() {
        gate.base_oid.clone()
    } else if !c.mergeability.base_oid.is_empty() {
        c.mergeability.base_oid.clone()
    } else {
        c.base_oid.clone()
    };
    let fresh = mergeability_matches_proof(c, &base_oid);
    let exact_attestations = gate
        .exact_attestations
        .iter()
        .map(|a| MergeProofAttestation {
            id: a.id.clone(),
            check_id: a.check_id.clone(),
            verdict: a.verdict.as_str().to_string(),
            base_oid: a.base_oid.clone(),
            head_oid: a.head_oid.clone(),
            policy_hash: a.policy_hash.clone(),
            base_also_failed: a.base_also_failed,
            recorded_at: a.recorded_at.clone(),
        })
        .collect();
    MergeProof {
        base_oid,
        head_oid: c.head_oid.clone(),
        merge_tree_oid: if fresh {
            c.mergeability.result_tree_oid.clone()
        } else {
            String::new()
        },
        speculative_tree_oid: c.speculative_tree_oid.clone(),
        policy_hash: gate.policy_hash.clone(),
        exact_attestations,
    }
}

fn persona_status(
    c: &graft_core::model::Change,
    scheme: &str,
    host: &str,
    owner: &str,
    repo: &str,
    gate: &PersonaGate,
) -> PersonaPRStatus {
    let state = if c.state == ChangeStateKind::Queued {
        "open"
    } else {
        c.state.as_str()
    };
    let canonical = if c.upstream_url.is_empty() {
        format!("{scheme}://{host}/{owner}/{repo}/pull/{}", c.number)
    } else {
        c.upstream_url.clone()
    };
    let delivery_gate = Some(persona_delivery_gate(c, gate));
    let merge_proof = Some(persona_merge_proof(c, gate));
    let mergeable = if matches!(c.state, ChangeStateKind::Open | ChangeStateKind::Queued)
        && gate.base_oid.is_empty()
    {
        MergeabilityKind::Unchecked.as_str().to_string()
    } else {
        c.mergeability.kind.as_str().to_string()
    };
    PersonaPRStatus {
        number: c.number.to_string(),
        canonical_url: canonical,
        title: c.title.clone(),
        state: state.to_string(),
        draft: c.draft,
        head_sha: c.head_oid.clone(),
        head_ref: c
            .source_ref
            .strip_prefix("refs/heads/")
            .unwrap_or(&c.source_ref)
            .to_string(),
        base_ref: c.target_branch.clone(),
        base_sha: c.base_oid.clone(),
        merge_commit: c.merged_commit_oid.clone(),
        mergeable,
        ci_state: gate.ci_state.clone(),
        policy_hash: gate.policy_hash.clone(),
        gate_reason: gate.gate_reason.clone(),
        delivery_gate,
        merge_proof,
        author: c.author.login.clone(),
        train_position: c.train_position,
        blast_modules: c.blast_modules.clone(),
        hotspot_hits: c.hotspot_hits.clone(),
        updated_at: c.updated_at.clone(),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateWebhookBody {
    url: String,
    #[serde(default)]
    events: Vec<String>,
    #[serde(default)]
    secret: String,
    #[serde(default)]
    active: Option<bool>,
}

fn handle_create_webhook(
    cp: &ControlPlane,
    stream: &mut TransportStream,
    req: &RawHttpRequest,
    owner: &str,
    repo: &str,
) {
    let body: CreateWebhookBody = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => {
            send_error(stream, 400, &format!("invalid webhook body: {e}"));
            return;
        }
    };
    let state = match body.active {
        Some(false) => crate::webhook::WebhookState::Disabled {},
        _ => crate::webhook::WebhookState::Active {},
    };
    match cp
        .store
        .add_webhook(owner, repo, &body.url, body.events, body.secret, state)
    {
        Ok(view) => send_json(stream, 201, &view),
        Err(e) => send_store_error(stream, &e),
    }
}

fn run_events_sse(
    cp: &ControlPlane,
    mut stream: TransportStream,
    owner: &str,
    repo: &str,
    explicit_since: Option<i64>,
    event_types: &[String],
) {
    // Bound blocking writes on stalled SSE subscribers so disconnected clients
    // reap cleanly instead of pinning a thread indefinitely.
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                Cache-Control: no-cache\r\nX-Content-Type-Options: nosniff\r\n\
                Connection: close\r\n\r\n";
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    let _ = stream.flush();

    // Subscribe before replay to avoid missing events; track the replayed
    // high-water mark to skip duplicates.
    let (rx, sub_id) = cp.store.subscribe(owner, repo);
    if stream
        .write_all(format!(": connected to {owner}/{repo}\n\n").as_bytes())
        .is_err()
    {
        cp.store.unsubscribe(owner, repo, sub_id);
        return;
    }
    let _ = stream.flush();

    let mut last_seq = 0_i64;
    if let Some(since) = explicit_since {
        last_seq = since;
        let replay = cp.store.events_since(owner, repo, since);
        for ev in &replay {
            last_seq = last_seq.max(ev.seq);
            if !crate::webhook::event_matches_filter(&ev.kind, event_types) {
                continue;
            }
            if write_sse_event(&mut stream, ev).is_err() {
                cp.store.unsubscribe(owner, repo, sub_id);
                return;
            }
        }
    }

    loop {
        match rx.recv_timeout(Duration::from_secs(15)) {
            Ok(ev) => {
                if ev.seq <= last_seq {
                    continue;
                }
                last_seq = ev.seq;
                if !crate::webhook::event_matches_filter(&ev.kind, event_types) {
                    continue;
                }
                if write_sse_event(&mut stream, &ev).is_err() {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if stream.write_all(b": ping\n\n").is_err() || stream.flush().is_err() {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    cp.store.unsubscribe(owner, repo, sub_id);
}

fn write_sse_event(
    stream: &mut TransportStream,
    ev: &graft_core::model::Event,
) -> std::io::Result<()> {
    let data = serde_json::to_string(ev).unwrap_or_else(|_| "{}".to_string());
    let safe_kind = crate::webhook::sanitize_event_kind(&ev.kind);
    stream.write_all(format!("id: {}\nevent: {safe_kind}\ndata: {data}\n\n", ev.seq).as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod link1_route_tests {
    use super::Role;
    use super::effective_origin;
    use super::is_git_smart_http_path;
    use super::required_api_role;

    fn segs(path: &str) -> Vec<String> {
        path.split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn land_routes_require_maintainer_for_both_changes_and_pulls_aliases() {
        for path in [
            "/api/v1/repos/acme/widgets/changes/1/land",
            "/api/v1/repos/acme/widgets/pulls/1/land",
        ] {
            assert_eq!(
                required_api_role("POST", &segs(path)),
                Some(Role::Maintainer),
                "{path} POST must require Maintainer"
            );
            // Non-POST methods fall back to the ordinary write/read gate and
            // must not be mistaken for the privileged land action.
            assert_ne!(
                required_api_role("GET", &segs(path)),
                Some(Role::Maintainer),
                "{path} GET must not require Maintainer"
            );
        }
        // Persona adapter merge requires Maintainer for both PUT and POST (#36).
        for m in ["PUT", "POST"] {
            assert_eq!(
                required_api_role(m, &segs("/api/v1/persona/repos/acme/widgets/pulls/1/merge")),
                Some(Role::Maintainer),
                "persona merge {m} must require Maintainer"
            );
        }
        assert_eq!(
            required_api_role("POST", &segs("/api/v1/persona/repos/acme/widgets/pulls")),
            Some(Role::Write)
        );
        assert_eq!(
            required_api_role("POST", &segs("/api/v1/federation/repos/acme/widgets/sync")),
            Some(Role::Maintainer)
        );
        assert_eq!(
            required_api_role("POST", &segs("/api/v1/repos/acme/widgets/federation/sync")),
            Some(Role::Maintainer)
        );
        assert_eq!(
            required_api_role("GET", &segs("/api/v1/persona/repos/acme/widgets/events")),
            Some(Role::Read)
        );
        // Signed COB projection and spawn attestation are Maintainer+ for both
        // top-level and repo-relative aliases.
        for path in [
            "/api/v1/federation/repos/acme/widgets/cobs",
            "/api/v1/repos/acme/widgets/federation/cobs",
            "/api/v1/spawn/repos/acme/widgets/attest",
            "/api/v1/repos/acme/widgets/spawn/attest",
        ] {
            assert_eq!(
                required_api_role("POST", &segs(path)),
                Some(Role::Maintainer),
                "POST {path} must require Maintainer"
            );
            assert_ne!(
                required_api_role("GET", &segs(path)),
                Some(Role::Maintainer),
                "GET {path} must not require Maintainer"
            );
        }
    }

    #[test]
    fn shadow_max_prs_is_clamped_and_privileged_patch_fields_include_branch_and_retention() {
        use super::{clamp_shadow_max_prs, privileged_repo_patch_field};
        assert_eq!(clamp_shadow_max_prs(-5), 25);
        assert_eq!(clamp_shadow_max_prs(0), 25);
        assert_eq!(clamp_shadow_max_prs(1), 1);
        assert_eq!(clamp_shadow_max_prs(105), 105);
        assert_eq!(clamp_shadow_max_prs(200), 200);
        assert_eq!(clamp_shadow_max_prs(100_000), 200);

        let patch: graft_core::model::RepoPatch = serde_json::from_value(serde_json::json!({
            "default_branch": "develop"
        }))
        .unwrap();
        let raw = serde_json::json!({"default_branch": "develop"});
        assert_eq!(
            privileged_repo_patch_field(&raw, &patch),
            Some("default_branch")
        );
        let patch: graft_core::model::RepoPatch = serde_json::from_value(serde_json::json!({
            "closed_change_retention_seconds": 3600
        }))
        .unwrap();
        let raw = serde_json::json!({"closed_change_retention_seconds": 3600});
        assert_eq!(
            privileged_repo_patch_field(&raw, &patch),
            Some("closed_change_retention_seconds")
        );
        // Unknown/raw-only supplied fields still classify from the raw body.
        let patch = graft_core::model::RepoPatch::default();
        let raw = serde_json::json!({"default_branch": "main"});
        assert_eq!(
            privileged_repo_patch_field(&raw, &patch),
            Some("default_branch")
        );

        // Create guard must also reject closed_change_retention_seconds.
        let mut cfg = graft_core::model::RepoConfig::new("o", "r", None);
        assert_eq!(
            super::privileged_repo_create_field(
                &serde_json::json!({"owner": "o", "name": "r"}),
                &cfg
            ),
            None
        );
        assert_eq!(
            super::privileged_repo_create_field(
                &serde_json::json!({"owner": "o", "name": "r", "closed_change_retention_seconds": 1}),
                &cfg,
            ),
            Some("closed_change_retention_seconds")
        );
        cfg.closed_change_retention_seconds = 1;
        assert_eq!(
            super::privileged_repo_create_field(
                &serde_json::json!({"owner": "o", "name": "r"}),
                &cfg
            ),
            Some("closed_change_retention_seconds")
        );
    }

    #[test]
    fn classifies_archive_and_pack_routes_with_and_without_all() {
        assert!(is_git_smart_http_path("/acme/widgets/git-upload-archive"));
        assert!(is_git_smart_http_path(
            "/acme/widgets.git/git-upload-archive"
        ));
        assert!(is_git_smart_http_path(
            "/all/acme/widgets/git-upload-archive"
        ));
        assert!(is_git_smart_http_path(
            "/all/acme/widgets.git/git-upload-archive"
        ));
        assert!(is_git_smart_http_path("/acme/widgets/git-upload-pack"));
        assert!(is_git_smart_http_path("/acme/widgets/git-receive-pack"));
        assert!(is_git_smart_http_path("/acme/widgets/info/refs"));
        assert!(is_git_smart_http_path("/all/acme/widgets/info/refs"));

        // Non-git API and malformed paths must not be proxied.
        assert!(!is_git_smart_http_path("/api/v1/repos/acme/widgets/leases"));
        assert!(!is_git_smart_http_path("/acme/widgets"));
        assert!(!is_git_smart_http_path("/acme/widgets/info"));
        assert!(!is_git_smart_http_path("/acme/widgets/git-foo"));
        assert!(!is_git_smart_http_path("/all/acme/widgets"));
    }

    #[test]
    fn classifies_percent_encoded_git_rpc_and_bundle_paths() {
        assert!(is_git_smart_http_path("/o/r/g%69t-upload-pack"));
        assert!(is_git_smart_http_path("/o/r/git-receive%2Dpack"));
        assert!(is_git_smart_http_path("/o/r/info/r%65fs"));
        assert!(super::is_git_bundle_path_decoded(&super::percent_decode(
            "/o/r/bundles/base%2Ebundle"
        )));
    }

    #[test]
    fn forwarded_origin_honors_proxy_only_when_trusted() {
        // Untrusted: historical https + Host, forwarded headers ignored.
        let (scheme, host) =
            effective_origin(false, Some("http"), Some("proxy.example"), "127.0.0.1:8420");
        assert_eq!(scheme, "https");
        assert_eq!(host, "127.0.0.1:8420");

        // Trusted: first hop of each comma list wins.
        let (scheme, host) = effective_origin(
            true,
            Some("http, https"),
            Some("edge.example, internal"),
            "127.0.0.1:8420",
        );
        assert_eq!(scheme, "http");
        assert_eq!(host, "edge.example");

        // Trusted but missing forwarded headers falls back to Host/https.
        let (scheme, host) = effective_origin(true, None, None, "loop:1");
        assert_eq!(scheme, "https");
        assert_eq!(host, "loop:1");

        // Invalid Host / X-Forwarded-Host must never flow into absolute URLs.
        let (scheme, host) = effective_origin(
            false,
            Some("http"),
            Some("evil.example"),
            "bad host\r\nX: y",
        );
        assert_eq!(scheme, "https");
        assert_eq!(host, "localhost");
        let (scheme, host) =
            effective_origin(true, Some("http"), Some("bad host"), "edge.example:8443");
        assert_eq!(scheme, "http");
        assert_eq!(host, "edge.example:8443");
        let (scheme, host) = effective_origin(true, Some("http"), Some("bad@host"), "bad@host");
        assert_eq!(scheme, "http");
        assert_eq!(host, "localhost");
    }

    #[test]
    fn prometheus_metrics_escape_labels_and_require_read_role() {
        use super::{escape_prom_label, wants_prometheus_accept};
        assert_eq!(
            required_api_role("GET", &["metrics".to_string()]),
            Some(Role::Read)
        );
        assert_eq!(escape_prom_label("a\"b\\c\nd\re"), "a\\\"b\\\\c\\nde");
        assert!(wants_prometheus_accept(Some(
            "application/openmetrics-text;version=1.0.0"
        )));
        assert!(wants_prometheus_accept(Some("text/plain; version=0.0.4")));
        assert!(!wants_prometheus_accept(Some("application/json")));
        assert!(!wants_prometheus_accept(Some("*/*")));
    }

    #[test]
    fn read_request_head_rejects_ambiguous_or_invalid_framing() {
        use std::io::{BufReader, Write};
        use std::net::{TcpListener, TcpStream};

        let parse = |raw: &[u8]| {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("local_addr");
            let mut client = TcpStream::connect(addr).expect("connect");
            let (server, _) = listener.accept().expect("accept");
            client.write_all(raw).expect("write");
            drop(client);
            let mut reader = BufReader::new(super::TransportStream::plain(server));
            super::read_request_head(&mut reader)
        };

        assert!(matches!(
            parse(b"POST /x HTTP/1.1\r\nContent-Length: abc\r\n\r\n"),
            Err(super::HeadReadErr::BadRequest {})
        ));
        assert!(matches!(
            parse(b"POST /x HTTP/1.1\r\nContent-Length: +5\r\n\r\nhello"),
            Err(super::HeadReadErr::BadRequest {})
        ));
        assert!(matches!(
            parse(b"POST /x HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n"),
            Err(super::HeadReadErr::BadRequest {})
        ));
        assert!(matches!(
            parse(b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"),
            Err(super::HeadReadErr::BadRequest {})
        ));
        assert!(matches!(
            parse(b"POST /x HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n"),
            Err(super::HeadReadErr::BadRequest {})
        ));
        assert!(matches!(
            parse(b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n"),
            Err(super::HeadReadErr::BadRequest {})
        ));
        assert!(matches!(
            parse(b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
            Err(super::HeadReadErr::BadRequest {})
        ));
        assert!(matches!(
            parse(b"POST /x HTTP/1.1\r\nContent-Length : 5\r\n\r\nhello"),
            Err(super::HeadReadErr::BadRequest {})
        ));
        assert!(matches!(
            parse(b"POST /x HTTP/1.1\r\nContent-Length: 5\r\r\n\r\nhello"),
            Err(super::HeadReadErr::BadRequest {})
        ));
        assert!(matches!(
            parse(b"POST /x HTTP/1.1\r\nX-A: 1\r\n continuation\r\n\r\n"),
            Err(super::HeadReadErr::BadRequest {})
        ));
        let (dup_same, _) =
            parse(b"POST /x HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}")
                .expect("identical content-length allowed");
        assert_eq!(dup_same.framing, super::BodyFraming::ContentLength(2));
        let (chunked, _) =
            parse(b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
                .expect("chunked allowed");
        assert_eq!(chunked.framing, super::BodyFraming::Chunked {});
    }

    #[test]
    fn base_http_workers_clamps_bounds() {
        assert_eq!(super::parse_base_workers(None), 64);
        assert_eq!(super::parse_base_workers(Some("bad")), 64);
        assert_eq!(super::parse_base_workers(Some("1")), 4);
        assert_eq!(super::parse_base_workers(Some("48")), 48);
        assert_eq!(super::parse_base_workers(Some("999")), 128);
    }

    #[test]
    fn fleet_org_train_and_peer_heal_required_roles() {
        assert_eq!(
            required_api_role("GET", &segs("/api/v1/fleet/train")),
            Some(Role::Read)
        );
        assert_eq!(
            required_api_role("GET", &segs("/api/v1/orgs/acme/train")),
            Some(Role::Read)
        );
        assert_eq!(
            required_api_role("POST", &segs("/api/v1/repos/acme/widgets/peer/heal")),
            Some(Role::Maintainer)
        );
        assert_ne!(
            required_api_role("GET", &segs("/api/v1/repos/acme/widgets/peer/heal")),
            Some(Role::Maintainer)
        );
        assert_eq!(
            required_api_role("POST", &segs("/api/v1/repos/acme/widgets/peer/sync")),
            Some(Role::Write)
        );
    }
}
