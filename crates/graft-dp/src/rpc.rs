//! Internal JSON-RPC clients and the Data Plane HTTP front door.
//!
//! [`RemoteDataPlaneClient`] / [`RemoteControlPlaneClient`] implement the
//! `graft_core` boundary traits over HTTP/1.1 JSON. The server side serves
//! health, internal DP RPC, artifact CAS, static bundle-uri files and Git
//! Smart HTTP v2 (reusing the proven [`crate::httpdcompat::smart`] engine).

use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde::de::DeserializeOwned;

use graft_core::http_body::{
    BODY_BUDGET_EXHAUSTED_MSG, BodyFraming, BoundedLineErr, BufferedBodyReservation,
    ExpectContinue, FramedBodyReader, HttpHeaderValidator, MAX_HTTP_HEAD_BYTES, MAX_HTTP_HEADERS,
    MAX_HTTP_LINE_BYTES, constant_time_eq_secret, query_value, read_bounded_line,
    try_acquire_buffered_body,
};
use graft_core::model::{ArtifactMeta, valid_segment};
use graft_core::traits::{ControlPlaneClient, DataPlaneClient, RpcError};
use graft_core::wire::{
    AuthorizeGitRequest, AuthorizeGitResponse, BatchMergeTreeRequest, BatchMergeTreeResponse,
    BatchReadBlobsRequest, BatchReadBlobsResponse, COBListRequest, COBListResponse,
    COBWriteRequest, COBWriteResponse, ChainMergeTreeRequest, ChainMergeTreeResponse,
    CommitInfoRequest, CommitMeta, CommitTreeRequest, CommitTreeResponse, DiffRequest,
    DiffResponse, EnsureRepoRequest, FailoverRequest, FailoverResponse, HookRequest, HookResponse,
    INTERNAL_TOKEN_HEADER, LandRequest, LandResponse, ListCommitsRequest, ListCommitsResponse,
    ListTreeRequest, ListTreeResponse, MaintainRequest, MaintainResponse, PatchDiffRequest,
    PatchDiffResponse, PeerProbeRequest, PeerProbeResponse, PeerSyncRequest, PeerSyncResponse,
    ReadBlobPreviewRequest, ReadBlobPreviewResponse, ReadBlobRequest, ReadBlobResponse, Ref,
    RepoKey, ResolveRefRequest, ResolveRefResponse, ScanRequest, ScanResponse, ShadowFetchRequest,
    ShadowFetchResponse, SpawnBundleIngestDPRequest, SpawnBundleIngestDPResponse, UpdateRefRequest,
    UpstreamPushRequest, UpstreamPushResponse,
};

use crate::dataplane::DataPlane;
use crate::httpc;
use crate::httpdcompat::smart::{self, SmartFlags, SmartGitOptions};
use crate::httpmod::{Request, percent_decode, split_target, write_response};
use crate::reply::{Kind, Reply, h};

const MAX_DP_BUFFERED_BODY: u64 = 16 << 20;
const DEFAULT_MAX_DP_CONNS: usize = 256;

fn max_dp_conns() -> usize {
    std::env::var("GRAFT_MAX_HTTP_CONNS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_DP_CONNS)
}

struct ConnPermit {
    active: Arc<AtomicUsize>,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn(active: &Arc<AtomicUsize>, limit: usize) -> Option<ConnPermit> {
    let mut cur = active.load(Ordering::Acquire);
    loop {
        if cur >= limit {
            return None;
        }
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                return Some(ConnPermit {
                    active: Arc::clone(active),
                });
            }
            Err(next) => cur = next,
        }
    }
}

/// Alias matching the task's `HttpRequest` naming.
pub type HttpRequest = Request;

// ---------------------------------------------------------------------------
// Error / status mapping
// ---------------------------------------------------------------------------

#[must_use]
pub fn rpc_status(e: &RpcError) -> u16 {
    match e {
        RpcError::NotFound(_) => 404,
        RpcError::StaleEpoch(_) => 409,
        RpcError::Forbidden(_) => 403,
        RpcError::Conflict(_) => 409,
        RpcError::BadRequest(_) => 400,
        RpcError::BadGateway(_) => 502,
        RpcError::Internal(_) => 500,
    }
}

fn map_http_error(status: u16, body: &[u8], path: &str) -> RpcError {
    let raw = String::from_utf8_lossy(body);
    let trimmed = raw.trim();
    // The split-deployment HTTP boundary returns `{"error": "..."}`; unwrap
    // that field so semantic messages (e.g. StaleEpoch persisted terms) are
    // not polluted by JSON quotes/braces.
    let msg = serde_json::from_str::<serde_json::Value>(trimmed)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(serde_json::Value::as_str)
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| trimmed.to_string());
    let detail = if msg.is_empty() {
        format!("{path}: HTTP {status}")
    } else {
        format!("{path}: HTTP {status}: {msg}")
    };
    match status {
        400 => RpcError::BadRequest(detail),
        401 | 403 => RpcError::Forbidden(detail),
        404 => RpcError::NotFound(detail),
        409 => {
            if detail.to_ascii_lowercase().contains("stale fencing epoch") {
                RpcError::StaleEpoch(detail)
            } else {
                RpcError::Conflict(detail)
            }
        }
        502..=504 => RpcError::BadGateway(detail),
        _ => RpcError::Internal(detail),
    }
}

// ---------------------------------------------------------------------------
// Remote DataPlane client
// ---------------------------------------------------------------------------

/// HTTP/JSON client implementing [`DataPlaneClient`].
#[derive(Debug, Clone)]
pub struct RemoteDataPlaneClient {
    base_url: String,
    token: String,
}

/// Maximum attempts for one logical RPC call (initial + 3 retries).
const RPC_MAX_ATTEMPTS: u32 = 4;
/// Short bounded backoff between attempts: 100ms / 200ms / 400ms.
const RPC_BACKOFF_MS: [u64; 3] = [100, 200, 400];

/// True for the only HTTP statuses this client retries: gateway/upstream
/// transient failures. Semantic `4xx` (including 409 StaleEpoch / 403 / 400)
/// and plain 500 are never retried.
#[must_use]
pub fn is_retryable_http_status(status: u16) -> bool {
    matches!(status, 502..=504)
}

impl RemoteDataPlaneClient {
    #[must_use]
    pub fn new(base_url: impl Into<String>, internal_token: impl Into<String>) -> Self {
        RemoteDataPlaneClient {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token: internal_token.into(),
        }
    }

    fn auth_headers(&self) -> Vec<(String, String)> {
        let mut headers = Vec::new();
        if !self.token.is_empty() {
            headers.push((INTERNAL_TOKEN_HEADER.to_string(), self.token.clone()));
        }
        headers
    }

    /// Perform one HTTP request with bounded transient backoff retry.
    /// Retries only transport/connection errors and HTTP 502/503/504. Every
    /// other response (including all 4xx) is returned untouched for mapping.
    fn request_with_retry(
        &self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<&[u8]>,
    ) -> Result<crate::httpc::HttpResponse, RpcError> {
        let mut last_err = RpcError::Internal(format!("{method} {url}: no attempts made"));
        for attempt in 0..RPC_MAX_ATTEMPTS {
            match httpc::request(method, url, &headers, body, 300) {
                Ok(resp) if is_retryable_http_status(resp.status) => {
                    last_err = map_http_error(resp.status, &resp.body, url);
                }
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    // connect refused/reset, broken pipe, truncated read, etc.
                    last_err = RpcError::Internal(format!("transport {url}: {e}"));
                }
            }
            if attempt + 1 < RPC_MAX_ATTEMPTS {
                std::thread::sleep(Duration::from_millis(RPC_BACKOFF_MS[attempt as usize]));
            }
        }
        Err(last_err)
    }

    fn post<T: Serialize, O: DeserializeOwned>(&self, path: &str, req: &T) -> Result<O, RpcError> {
        let url = format!("{}{path}", self.base_url);
        let payload = serde_json::to_vec(req).map_err(|e| RpcError::Internal(e.to_string()))?;
        let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        headers.extend(self.auth_headers());
        let resp = self.request_with_retry("POST", &url, headers, Some(&payload))?;
        if resp.status >= 400 {
            return Err(map_http_error(resp.status, &resp.body, path));
        }
        serde_json::from_slice(&resp.body)
            .map_err(|e| RpcError::Internal(format!("decode {path}: {e}")))
    }

    fn post_unit<T: Serialize>(&self, path: &str, req: &T) -> Result<(), RpcError> {
        self.post::<T, serde_json::Value>(path, req).map(|_| ())
    }
}

impl DataPlaneClient for RemoteDataPlaneClient {
    fn ensure_repo(&self, req: EnsureRepoRequest) -> Result<(), RpcError> {
        self.post_unit("/internal/dp/repos/ensure", &req)
    }
    fn list_refs(&self, key: RepoKey) -> Result<Vec<Ref>, RpcError> {
        self.post("/internal/dp/git/refs", &key)
    }
    fn resolve_ref(&self, req: ResolveRefRequest) -> Result<ResolveRefResponse, RpcError> {
        self.post("/internal/dp/git/resolve", &req)
    }
    fn commit_info(&self, req: CommitInfoRequest) -> Result<CommitMeta, RpcError> {
        self.post("/internal/dp/git/commit", &req)
    }
    fn diff(&self, req: DiffRequest) -> Result<DiffResponse, RpcError> {
        self.post("/internal/dp/git/diff", &req)
    }
    fn read_blob(&self, req: ReadBlobRequest) -> Result<ReadBlobResponse, RpcError> {
        self.post("/internal/dp/git/blob", &req)
    }
    fn batch_read_blobs(
        &self,
        req: BatchReadBlobsRequest,
    ) -> Result<BatchReadBlobsResponse, RpcError> {
        self.post("/internal/dp/git/blobs", &req)
    }
    fn list_tree(&self, req: ListTreeRequest) -> Result<ListTreeResponse, RpcError> {
        self.post("/internal/dp/git/tree", &req)
    }
    fn read_blob_preview(
        &self,
        req: ReadBlobPreviewRequest,
    ) -> Result<ReadBlobPreviewResponse, RpcError> {
        self.post("/internal/dp/git/blob-preview", &req)
    }
    fn read_git_blob(
        &self,
        req: graft_core::wire::ReadGitBlobRequest,
    ) -> Result<graft_core::wire::ReadGitBlobResponse, RpcError> {
        self.post("/internal/dp/git/blob-raw", &req)
    }
    fn list_commits(&self, req: ListCommitsRequest) -> Result<ListCommitsResponse, RpcError> {
        self.post("/internal/dp/git/commits", &req)
    }
    fn patch_diff(&self, req: PatchDiffRequest) -> Result<PatchDiffResponse, RpcError> {
        self.post("/internal/dp/git/patch-diff", &req)
    }
    fn batch_merge_tree(
        &self,
        req: BatchMergeTreeRequest,
    ) -> Result<BatchMergeTreeResponse, RpcError> {
        self.post("/internal/dp/git/merge-tree", &req)
    }
    fn chain_merge_tree(
        &self,
        req: ChainMergeTreeRequest,
    ) -> Result<ChainMergeTreeResponse, RpcError> {
        self.post("/internal/dp/git/chain-merge-tree", &req)
    }
    fn scan_quarantine(&self, req: ScanRequest) -> Result<ScanResponse, RpcError> {
        self.post("/internal/dp/git/scan", &req)
    }
    fn scan_tree(
        &self,
        req: graft_core::wire::ScanTreeRequest,
    ) -> Result<graft_core::wire::TreeScanReport, RpcError> {
        self.post("/internal/dp/git/scan-tree", &req)
    }
    fn update_ref(&self, req: UpdateRefRequest) -> Result<(), RpcError> {
        self.post_unit("/internal/dp/git/update-ref", &req)
    }
    fn commit_tree(&self, req: CommitTreeRequest) -> Result<CommitTreeResponse, RpcError> {
        self.post("/internal/dp/commit-tree", &req)
    }
    fn push_upstream(&self, req: UpstreamPushRequest) -> Result<UpstreamPushResponse, RpcError> {
        self.post("/internal/dp/push-upstream", &req)
    }
    fn land(&self, req: LandRequest) -> Result<LandResponse, RpcError> {
        self.post("/internal/dp/git/land", &req)
    }
    fn probe_peer_ref(&self, req: PeerProbeRequest) -> Result<PeerProbeResponse, RpcError> {
        self.post("/internal/dp/peer/probe", &req)
    }
    fn shadow_fetch(&self, req: ShadowFetchRequest) -> Result<ShadowFetchResponse, RpcError> {
        self.post("/internal/dp/shadow/fetch", &req)
    }
    fn maintain(&self, req: MaintainRequest) -> Result<MaintainResponse, RpcError> {
        self.post("/internal/dp/maintenance", &req)
    }
    fn write_cob(&self, req: COBWriteRequest) -> Result<COBWriteResponse, RpcError> {
        self.post("/internal/dp/cob/write", &req)
    }
    fn list_cobs(&self, req: COBListRequest) -> Result<COBListResponse, RpcError> {
        self.post("/internal/dp/cob/list", &req)
    }
    fn sync_peer(&self, req: PeerSyncRequest) -> Result<PeerSyncResponse, RpcError> {
        self.post("/internal/dp/federation/sync", &req)
    }
    fn apply_failover(&self, req: FailoverRequest) -> Result<FailoverResponse, RpcError> {
        self.post("/internal/dp/federation/failover", &req)
    }
    fn ingest_bundle(
        &self,
        req: SpawnBundleIngestDPRequest,
    ) -> Result<SpawnBundleIngestDPResponse, RpcError> {
        self.post("/internal/dp/spawn/ingest-bundle", &req)
    }

    fn put_artifact(
        &self,
        owner: &str,
        name: &str,
        filename: &str,
        content_type: &str,
        change_num: i64,
        data: &[u8],
    ) -> Result<ArtifactMeta, RpcError> {
        let url = format!(
            "{}/internal/dp/artifacts/{}/{name}?filename={}&change={change_num}",
            self.base_url,
            urlencode(owner),
            urlencode(filename)
        );
        let mut headers = vec![("Content-Type".to_string(), content_type.to_string())];
        headers.extend(self.auth_headers());
        let resp = self.request_with_retry("PUT", &url, headers, Some(data))?;
        if resp.status >= 400 {
            return Err(map_http_error(resp.status, &resp.body, "artifact put"));
        }
        serde_json::from_slice(&resp.body).map_err(|e| RpcError::Internal(e.to_string()))
    }

    fn get_artifact(
        &self,
        owner: &str,
        name: &str,
        digest: &str,
    ) -> Result<(Vec<u8>, ArtifactMeta), RpcError> {
        match self.open_artifact_stream(owner, name, digest, None)? {
            graft_core::traits::ArtifactOpenOutcome::Stream(mut s) => {
                let mut data = Vec::new();
                std::io::Read::read_to_end(&mut s.body, &mut data)
                    .map_err(|e| RpcError::Internal(format!("read remote artifact: {e}")))?;
                Ok((data, s.meta))
            }
            graft_core::traits::ArtifactOpenOutcome::Unsatisfiable { .. } => {
                Err(RpcError::NotFound("artifact not found".into()))
            }
        }
    }

    fn put_artifact_stream(
        &self,
        owner: &str,
        name: &str,
        filename: &str,
        content_type: &str,
        change_num: i64,
        reader: &mut dyn Read,
    ) -> Result<ArtifactMeta, RpcError> {
        let (addr, host_hdr) = parse_plain_http_addr(&self.base_url)?;
        let target = format!(
            "/internal/dp/artifacts/{}/{}?filename={}&change={change_num}",
            urlencode(owner),
            urlencode(name),
            urlencode(filename)
        );
        let mut stream = TcpStream::connect(&addr)
            .map_err(|e| RpcError::BadGateway(format!("connect dp {addr}: {e}")))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(300)));
        let safe_ct = sanitize_header_val(content_type, "application/octet-stream");
        let mut head = format!(
            "PUT {target} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: {safe_ct}\r\n\
             Transfer-Encoding: chunked\r\nConnection: close\r\n"
        );
        if !self.token.is_empty() {
            head.push_str(&format!("{INTERNAL_TOKEN_HEADER}: {}\r\n", self.token));
        }
        head.push_str("\r\n");
        stream
            .write_all(head.as_bytes())
            .map_err(|e| RpcError::BadGateway(format!("write artifact head: {e}")))?;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| RpcError::BadRequest(format!("read artifact stream: {e}")))?;
            if n == 0 {
                break;
            }
            graft_core::http_body::write_chunk(&mut stream, &buf[..n])
                .map_err(|e| RpcError::BadGateway(format!("write artifact chunk: {e}")))?;
        }
        graft_core::http_body::finish_chunked(&mut stream)
            .map_err(|e| RpcError::BadGateway(format!("finish artifact stream: {e}")))?;

        let mut resp_reader = BufReader::new(stream);
        let (status, _hdrs) = read_http_response_head(&mut resp_reader)?;
        let mut body = Vec::new();
        let _ = resp_reader.take(1024 * 1024).read_to_end(&mut body);
        if status >= 400 {
            return Err(map_http_error(status, &body, "artifact put"));
        }
        serde_json::from_slice(&body).map_err(|e| RpcError::Internal(e.to_string()))
    }

    fn open_artifact_stream(
        &self,
        owner: &str,
        name: &str,
        digest: &str,
        range: Option<&str>,
    ) -> Result<graft_core::traits::ArtifactOpenOutcome, RpcError> {
        let (addr, host_hdr) = parse_plain_http_addr(&self.base_url)?;
        let target = format!(
            "/internal/dp/artifacts/{}/{}/{}",
            urlencode(owner),
            urlencode(name),
            urlencode(digest)
        );
        let mut stream = TcpStream::connect(&addr)
            .map_err(|e| RpcError::BadGateway(format!("connect dp {addr}: {e}")))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
        let mut head =
            format!("GET {target} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n");
        if !self.token.is_empty() {
            head.push_str(&format!("{INTERNAL_TOKEN_HEADER}: {}\r\n", self.token));
        }
        if let Some(r) = range
            && !r.trim().is_empty()
            && !r.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            head.push_str(&format!("Range: {}\r\n", r.trim()));
        }
        head.push_str("\r\n");
        stream
            .write_all(head.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| RpcError::BadGateway(format!("write artifact get: {e}")))?;

        let mut resp_reader = BufReader::new(stream);
        let (status, hdrs) = read_http_response_head(&mut resp_reader)?;
        let hdr = |k: &str| -> Option<&str> {
            hdrs.iter()
                .find(|(hk, _)| hk.eq_ignore_ascii_case(k))
                .map(|(_, v)| v.as_str())
        };
        if status == 416 {
            let total_size = hdr("Content-Range")
                .and_then(|v| v.rsplit_once('/'))
                .and_then(|(_, tot)| tot.trim().parse::<u64>().ok())
                .unwrap_or(0);
            return Ok(graft_core::traits::ArtifactOpenOutcome::Unsatisfiable { total_size });
        }
        if status == 404 {
            return Err(RpcError::NotFound("artifact not found".into()));
        }
        if status >= 400 {
            let mut body = Vec::new();
            let _ = resp_reader.take(64 * 1024).read_to_end(&mut body);
            return Err(map_http_error(status, &body, "artifact get"));
        }
        let content_len = hdr("Content-Length")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let (is_partial, range_start, range_end_inclusive, total_size) = if status == 206
            && let Some(cr) = hdr("Content-Range")
            && let Some(parsed) = parse_content_range_header(cr)
        {
            (true, parsed.0, parsed.1, parsed.2)
        } else {
            (false, 0, content_len.saturating_sub(1), content_len)
        };
        let safe_digest = hdr("X-Graft-Digest")
            .filter(|raw| {
                let hex = raw.strip_prefix("sha256:").unwrap_or(raw);
                hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
            })
            .unwrap_or(digest);
        let meta = ArtifactMeta {
            digest: sanitize_header_val(safe_digest, digest),
            filename: hdr("X-Graft-Filename").unwrap_or("").to_string(),
            content_type: hdr("Content-Type")
                .unwrap_or("application/octet-stream")
                .to_string(),
            size_bytes: total_size as i64,
            change_number: 0,
            created_at: graft_core::model::Timestamp::now_utc(),
        };
        let body: Box<dyn Read + Send> = Box::new(resp_reader.take(content_len));
        Ok(graft_core::traits::ArtifactOpenOutcome::Stream(
            graft_core::traits::ArtifactStream {
                meta,
                total_size,
                range_start,
                range_end_inclusive,
                is_partial,
                body,
            },
        ))
    }
}

fn sanitize_header_val(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|&c| !c.is_ascii_control() && c != '\u{7f}')
        .take(256)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn parse_plain_http_addr(base_url: &str) -> Result<(String, String), RpcError> {
    let rest = base_url
        .strip_prefix("http://")
        .ok_or_else(|| RpcError::BadGateway(format!("unsupported dp scheme: {base_url}")))?;
    let host_port = rest.split('/').next().unwrap_or("");
    if host_port.is_empty() {
        return Err(RpcError::BadGateway(format!("invalid dp url: {base_url}")));
    }
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };
    Ok((addr, host_port.to_string()))
}

fn read_http_response_head<R: Read>(
    reader: &mut BufReader<R>,
) -> Result<(u16, Vec<(String, String)>), RpcError> {
    let line = read_bounded_line(reader, MAX_HTTP_LINE_BYTES)
        .map_err(|_| RpcError::BadGateway("malformed dp response line".into()))?
        .ok_or_else(|| RpcError::BadGateway("empty dp response".into()))?;
    let status = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| RpcError::BadGateway(format!("invalid dp status line: {line:?}")))?;
    let mut headers = Vec::new();
    loop {
        let hline = read_bounded_line(reader, MAX_HTTP_LINE_BYTES)
            .map_err(|_| RpcError::BadGateway("oversized dp header".into()))?
            .unwrap_or_default();
        if hline.is_empty() || hline == "\r\n" || hline == "\n" {
            break;
        }
        if let Some((k, v)) = hline.trim_end_matches(['\r', '\n']).split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok((status, headers))
}

fn parse_content_range_header(raw: &str) -> Option<(u64, u64, u64)> {
    let rest = raw.trim().strip_prefix("bytes ")?.trim();
    let (span, tot) = rest.split_once('/')?;
    let (s, e) = span.split_once('-')?;
    Some((
        s.trim().parse().ok()?,
        e.trim().parse().ok()?,
        tot.trim().parse().ok()?,
    ))
}

/// Minimal percent-encoding for path/query components.
pub fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Remote ControlPlane client
// ---------------------------------------------------------------------------

/// HTTP/JSON client implementing [`ControlPlaneClient`].
#[derive(Debug, Clone)]
pub struct RemoteControlPlaneClient {
    base_url: String,
    token: String,
}

impl RemoteControlPlaneClient {
    #[must_use]
    pub fn new(base_url: impl Into<String>, internal_token: impl Into<String>) -> Self {
        RemoteControlPlaneClient {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token: internal_token.into(),
        }
    }

    fn post<T: Serialize, O: DeserializeOwned>(&self, path: &str, req: &T) -> Result<O, RpcError> {
        let url = format!("{}{path}", self.base_url);
        let payload = serde_json::to_vec(req).map_err(|e| RpcError::Internal(e.to_string()))?;
        let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        if !self.token.is_empty() {
            headers.push((INTERNAL_TOKEN_HEADER.to_string(), self.token.clone()));
        }
        let resp = httpc::request("POST", &url, &headers, Some(&payload), 300)
            .map_err(RpcError::Internal)?;
        if resp.status >= 400 {
            return Err(map_http_error(resp.status, &resp.body, path));
        }
        serde_json::from_slice(&resp.body)
            .map_err(|e| RpcError::Internal(format!("decode {path}: {e}")))
    }
}

impl ControlPlaneClient for RemoteControlPlaneClient {
    fn authorize_git(&self, req: AuthorizeGitRequest) -> Result<AuthorizeGitResponse, RpcError> {
        self.post("/internal/cp/authorize", &req)
    }
    fn handle_hook(&self, req: HookRequest) -> Result<HookResponse, RpcError> {
        self.post("/internal/cp/hook", &req)
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// Serve on an already-bound listener (useful for tests with an ephemeral port).
pub fn serve_listener(listener: TcpListener, dp: Arc<DataPlane>) -> Result<(), String> {
    serve_listener_with_tls(listener, dp, None)
}

/// Serve the Data Plane front door, optionally over native Rustls TLS.
pub fn serve_listener_with_tls(
    listener: TcpListener,
    dp: Arc<DataPlane>,
    tls: Option<Arc<graft_core::rustls::ServerConfig>>,
) -> Result<(), String> {
    serve_listener_with_timeouts(listener, dp, tls, graft_core::tls::HttpTimeouts::default())
}

/// Serve the Data Plane front door with custom aggregate HTTP/TLS deadlines.
pub fn serve_listener_with_timeouts(
    listener: TcpListener,
    dp: Arc<DataPlane>,
    tls: Option<Arc<graft_core::rustls::ServerConfig>>,
    timeouts: graft_core::tls::HttpTimeouts,
) -> Result<(), String> {
    let active = Arc::new(AtomicUsize::new(0));
    let limit = max_dp_conns();
    for incoming in listener.incoming() {
        match incoming {
            Ok(mut stream) => {
                let Some(permit) = try_acquire_conn(&active, limit) else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\n\
                          Retry-After: 1\r\n\
                          Content-Type: application/json\r\n\
                          Content-Length: 31\r\n\
                          Connection: close\r\n\r\n\
                          {\"error\":\"server busy, retry\"}\n",
                    );
                    continue;
                };
                let dp = Arc::clone(&dp);
                let tls = tls.clone();
                if std::thread::Builder::new()
                    .stack_size(2 * 1024 * 1024)
                    .spawn(move || {
                        let _permit = permit;
                        let _ = handle_connection(stream, dp, tls, timeouts);
                    })
                    .is_err()
                {
                    let _ = active;
                }
            }
            Err(_) => continue,
        }
    }
    Ok(())
}

#[derive(Debug)]
enum DpHeadErr {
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

fn read_dp_head<S: Read + Write>(
    reader: &mut BufReader<S>,
    peer: &str,
) -> Result<Option<(HttpRequest, BodyFraming, ExpectContinue)>, DpHeadErr> {
    let line = match read_bounded_line(reader, MAX_HTTP_LINE_BYTES) {
        Ok(Some(l)) => l,
        Ok(None) => return Ok(None),
        Err(BoundedLineErr::TooLong {}) => return Err(DpHeadErr::HeadersTooLarge {}),
        Err(BoundedLineErr::Io(e)) => {
            return Err(if is_timeout_io(&e) {
                DpHeadErr::TimedOut {}
            } else {
                DpHeadErr::Io {}
            });
        }
    };
    let mut head_bytes = line.len();
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 3 {
        return Err(DpHeadErr::BadRequest {});
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();
    let proto = parts[2].to_string();

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut validator = HttpHeaderValidator::new();
    loop {
        let hline = match read_bounded_line(reader, MAX_HTTP_LINE_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(BoundedLineErr::TooLong {}) => return Err(DpHeadErr::HeadersTooLarge {}),
            Err(BoundedLineErr::Io(e)) => {
                return Err(if is_timeout_io(&e) {
                    DpHeadErr::TimedOut {}
                } else {
                    DpHeadErr::Io {}
                });
            }
        };
        head_bytes = head_bytes.saturating_add(hline.len());
        if head_bytes > MAX_HTTP_HEAD_BYTES {
            return Err(DpHeadErr::HeadersTooLarge {});
        }
        if hline == "\r\n" || hline == "\n" {
            break;
        }
        if headers.len() >= MAX_HTTP_HEADERS {
            return Err(DpHeadErr::HeadersTooLarge {});
        }
        let trimmed = hline
            .strip_suffix("\r\n")
            .or_else(|| hline.strip_suffix('\n'))
            .unwrap_or(&hline);
        let (key, val) = validator
            .parse_header_line(trimmed)
            .map_err(|_| DpHeadErr::BadRequest {})?;
        headers.push((key, val));
    }
    let (framing, expect) = validator.finish().map_err(|_| DpHeadErr::BadRequest {})?;
    let (raw_path, raw_query) = split_target(&target);
    let path = percent_decode(&raw_path);
    Ok(Some((
        HttpRequest {
            method,
            target,
            raw_path,
            path,
            raw_query,
            proto,
            headers,
            body: Vec::new(),
            remote: peer.to_string(),
            body_budget: None,
        },
        framing,
        expect,
    )))
}

fn handle_connection(
    stream: TcpStream,
    dp: Arc<DataPlane>,
    tls: Option<Arc<graft_core::rustls::ServerConfig>>,
    timeouts: graft_core::tls::HttpTimeouts,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_nodelay(true);
    let tls_deadline = Instant::now() + timeouts.tls_handshake;
    let transport = match tls {
        Some(cfg) => match graft_core::tls::accept_tls_with_deadline(stream, cfg, tls_deadline) {
            Ok(t) => t,
            Err(_) => return Ok(()),
        },
        None => graft_core::tls::TransportStream::plain(stream),
    };
    let peer = transport
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "127.0.0.1:0".to_string());
    let mut reader = BufReader::new(transport);
    let head_deadline = Instant::now() + timeouts.head;
    reader.get_mut().set_read_deadline(Some(head_deadline));
    let (mut req, framing, expect) = match read_dp_head(&mut reader, &peer) {
        Ok(Some(v)) => v,
        Ok(None) | Err(DpHeadErr::Io {}) => return Ok(()),
        Err(DpHeadErr::TimedOut {}) => {
            reader
                .get_mut()
                .clear_read_deadline(Some(Duration::from_secs(120)));
            write_reply(reader.get_mut(), error_reply(408, "request timeout"));
            return Ok(());
        }
        Err(DpHeadErr::BadRequest {}) => {
            reader
                .get_mut()
                .clear_read_deadline(Some(Duration::from_secs(120)));
            write_reply(reader.get_mut(), error_reply(400, "bad request"));
            return Ok(());
        }
        Err(DpHeadErr::HeadersTooLarge {}) => {
            reader
                .get_mut()
                .clear_read_deadline(Some(Duration::from_secs(120)));
            write_reply(
                reader.get_mut(),
                error_reply(431, "request header fields too large"),
            );
            return Ok(());
        }
    };
    // Clear head deadline before streaming Git / LFS / bundle / artifact paths
    // so long-lived transfers remain unaffected once headers are parsed.
    reader
        .get_mut()
        .clear_read_deadline(Some(Duration::from_secs(120)));
    if dp.handle_streaming_git(&mut reader, &req, framing, expect) {
        return Ok(());
    }
    if let BodyFraming::ContentLength(n) = framing
        && n > MAX_DP_BUFFERED_BODY
    {
        write_reply(reader.get_mut(), error_reply(413, "request body too large"));
        return Ok(());
    }
    let mut body_budget: Option<BufferedBodyReservation<'static>> = None;
    match framing {
        BodyFraming::ContentLength(n) => match try_acquire_buffered_body(n) {
            Some(g) => body_budget = Some(g),
            None => {
                write_reply(
                    reader.get_mut(),
                    error_reply(503, BODY_BUDGET_EXHAUSTED_MSG),
                );
                return Ok(());
            }
        },
        BodyFraming::Chunked {} => match try_acquire_buffered_body(0) {
            Some(g) => body_budget = Some(g),
            None => {
                write_reply(
                    reader.get_mut(),
                    error_reply(503, BODY_BUDGET_EXHAUSTED_MSG),
                );
                return Ok(());
            }
        },
        BodyFraming::Empty {} => {}
    }
    if expect == (ExpectContinue::Requested {}) && framing != (BodyFraming::Empty {}) {
        let _ = reader.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = reader.get_mut().flush();
    }
    let body_deadline = Instant::now() + timeouts.body;
    reader.get_mut().set_read_deadline(Some(body_deadline));
    let body_res: Result<Vec<u8>, Option<Reply>> = (|| {
        let mut body = Vec::new();
        let mut body_reader = FramedBodyReader::new(&mut reader, framing, MAX_DP_BUFFERED_BODY);
        let mut chunk = [0u8; 32 * 1024];
        loop {
            let n = match body_reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    if body_reader.exceeded_limit() {
                        return Err(Some(error_reply(413, "request body too large")));
                    }
                    if is_timeout_io(&e) {
                        return Err(Some(error_reply(408, "request timeout")));
                    }
                    return Err(None);
                }
            };
            if framing == (BodyFraming::Chunked {})
                && let Some(g) = body_budget.as_mut()
                && !g.try_reserve(n as u64)
            {
                return Err(Some(error_reply(503, BODY_BUDGET_EXHAUSTED_MSG)));
            }
            body.extend_from_slice(&chunk[..n]);
        }
        Ok(body)
    })();
    reader
        .get_mut()
        .clear_read_deadline(Some(Duration::from_secs(120)));
    let body = match body_res {
        Ok(b) => b,
        Err(maybe_reply) => {
            if let Some(reply) = maybe_reply {
                write_reply(reader.get_mut(), reply);
            }
            return Ok(());
        }
    };
    req.body = body;
    let _ = dp.handle_raw_request(reader.get_mut(), &req);
    drop(body_budget);
    Ok(())
}

pub(crate) fn write_reply<W: Write>(stream: &mut W, reply: Reply) {
    match reply.kind {
        Kind::Raw(bytes) => {
            let _ = stream.write_all(&bytes);
            let _ = stream.flush();
        }
        Kind::Buf(b) => {
            let _ = write_response(stream, b.status, b.reason.as_deref(), &b.headers, &b.body);
        }
    }
}

fn json_reply(status: u16, value: &impl Serialize) -> Reply {
    let body = serde_json::to_vec(value).unwrap_or_default();
    Reply::buf(status, vec![h("Content-Type", "application/json")], body)
}

fn error_reply(status: u16, msg: &str) -> Reply {
    json_reply(status, &serde_json::json!({"error": msg}))
}

pub(crate) fn rpc_error_reply(e: RpcError) -> Reply {
    let status = rpc_status(&e);
    error_reply(status, &e.to_string())
}

fn decode_json<T: DeserializeOwned>(req: &HttpRequest) -> Result<T, Reply> {
    serde_json::from_slice(&req.body).map_err(|e| error_reply(400, &format!("bad JSON: {e}")))
}

/// Extract an `owner/repo` prefix from a smart-HTTP path prefix.
fn parse_owner_repo(prefix: &str) -> Option<(String, String)> {
    let trimmed = prefix.trim_start_matches('/');
    let mut segs: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() != 2 {
        return None;
    }
    let owner = segs.remove(0);
    let mut repo = segs.remove(0);
    if let Some(stripped) = repo.strip_suffix(".git") {
        repo = stripped;
    }
    if !valid_segment(owner) || !valid_segment(repo) {
        return None;
    }
    Some((owner.to_string(), repo.to_string()))
}

/// Virtual ref view selected by the `/all/` prefix (or `view=all`). This is
/// the single shared [`crate::ssh::GitView`] used by both Smart HTTP and SSH.
type ViewMode = crate::ssh::GitView;

/// Result of classifying a Git Smart HTTP / bundle path.
#[derive(Debug)]
enum GitPath {
    InfoRefs {
        owner: String,
        repo: String,
        view: ViewMode,
    },
    Rpc {
        owner: String,
        repo: String,
        service: String,
        view: ViewMode,
    },
    Bundle {
        owner: String,
        repo: String,
        file: String,
    },
}

fn classify_git_path(path: &str) -> Option<GitPath> {
    let mut p = path;
    let mut view = ViewMode::Default {};
    if let Some(rest) = p.strip_prefix("/all/") {
        view = ViewMode::All {};
        p = rest;
    }
    // p now starts with '/'.
    if let Some(rest) = p.strip_suffix("/info/refs") {
        let (o, r) = parse_owner_repo(rest)?;
        return Some(GitPath::InfoRefs {
            owner: o,
            repo: r,
            view,
        });
    }
    for service in ["git-upload-pack", "git-receive-pack", "git-upload-archive"] {
        if let Some(rest) = p.strip_suffix(&format!("/{service}")) {
            let (o, r) = parse_owner_repo(rest)?;
            return Some(GitPath::Rpc {
                owner: o,
                repo: r,
                service: service.to_string(),
                view,
            });
        }
    }
    if let Some((rest, file)) = p.rsplit_once("/bundles/")
        && graft_core::wire::is_valid_bundle_filename(file)
    {
        let (o, r) = parse_owner_repo(rest)?;
        return Some(GitPath::Bundle {
            owner: o,
            repo: r,
            file: file.to_string(),
        });
    }
    None
}

impl DataPlane {
    /// Handle one parsed HTTP request, writing the full response to `stream`.
    /// Returns `true` when a response was produced.
    pub fn handle_raw_request<W: Write>(&self, stream: &mut W, req: &HttpRequest) -> bool {
        let reply = self.dispatch_request(req);
        write_reply(stream, reply);
        true
    }

    /// Stream Git Smart HTTP RPCs (`git-receive-pack` / `git-upload-pack` /
    /// `git-upload-archive`) and static bundles directly between the client
    /// transport and `git`/disk without buffering packfiles in RAM.
    ///
    /// Returns `true` when the request path was handled (including auth errors),
    /// or `false` when the caller should proceed with standard buffered handling.
    pub fn handle_streaming_git<S: Read + Write>(
        &self,
        reader: &mut BufReader<S>,
        req: &HttpRequest,
        framing: BodyFraming,
        expect: ExpectContinue,
    ) -> bool {
        if crate::lfs::handle_streaming_lfs(self, reader, req, framing, expect) {
            return true;
        }
        if req.path.starts_with("/internal/dp/artifacts/") {
            self.stream_internal_artifact(reader, req, framing, expect);
            return true;
        }
        match classify_git_path(&req.path) {
            Some(GitPath::Rpc {
                owner,
                repo,
                service,
                view,
            }) => {
                let actor = actor_from_request(req);
                let authorization = req.header("Authorization").unwrap_or("");
                let all = matches!(view, ViewMode::All {})
                    || query_value(&req.raw_query, "view") == Some("all")
                    || req.header("X-Graft-View") == Some("all");
                let view_str = if all { "all" } else { "default" };
                let auth = match self.git_authorization(
                    &owner,
                    &repo,
                    &service,
                    &actor,
                    view_str,
                    authorization,
                ) {
                    Ok(a) => a,
                    Err(e) => {
                        write_reply(reader.get_mut(), rpc_error_reply(e));
                        return true;
                    }
                };
                if !auth.allowed {
                    write_reply(reader.get_mut(), Self::auth_failure_reply(&auth));
                    return true;
                }
                let opts = self.smart_options(&owner, &repo, all, &auth);
                let git_dir = self.git_dir(&owner, &repo);
                smart::serve_rpc_stream_read_through(
                    reader,
                    req,
                    framing,
                    expect,
                    smart::RpcStreamTarget {
                        git_dir: &git_dir,
                        service: &service,
                        opts: &opts,
                        read_through_upstream: &auth.read_through_upstream,
                    },
                );
                true
            }
            Some(GitPath::Bundle { owner, repo, file }) => {
                self.stream_bundle(reader.get_mut(), req, &owner, &repo, &file);
                true
            }
            _ => false,
        }
    }

    fn stream_internal_artifact<S: Read + Write>(
        &self,
        reader: &mut BufReader<S>,
        req: &HttpRequest,
        framing: BodyFraming,
        expect: ExpectContinue,
    ) {
        const MAX_INTERNAL_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
        if !self.authorized_internal(req) {
            write_reply(reader.get_mut(), error_reply(403, "invalid internal token"));
            return;
        }
        let rest = match req.path.strip_prefix("/internal/dp/artifacts/") {
            Some(r) => r,
            None => {
                write_reply(reader.get_mut(), error_reply(404, "bad artifact path"));
                return;
            }
        };
        let parts: Vec<&str> = rest.split('/').collect();
        let method = req.method.to_ascii_uppercase();
        if parts.len() == 2 && method == "PUT" {
            if matches!(expect, ExpectContinue::Requested {}) {
                let _ = reader.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
                let _ = reader.get_mut().flush();
            }
            let filename = query_value(&req.raw_query, "filename")
                .map(percent_decode)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "artifact.bin".to_string());
            let change_num: i64 = query_value(&req.raw_query, "change")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let ct = req
                .header("Content-Type")
                .unwrap_or("application/octet-stream");
            let (res, exceeded) = {
                let mut body_reader =
                    FramedBodyReader::new(reader, framing, MAX_INTERNAL_ARTIFACT_BYTES);
                let res = self.put_artifact_stream(
                    parts[0],
                    parts[1],
                    &filename,
                    ct,
                    change_num,
                    &mut body_reader,
                );
                (res, body_reader.exceeded_limit())
            };
            let out = reader.get_mut();
            if exceeded {
                write_reply(out, error_reply(413, "artifact exceeds maximum size limit"));
                return;
            }
            match res {
                Ok(meta) => write_reply(out, json_reply(201, &meta)),
                Err(e) => write_reply(out, rpc_error_reply(e)),
            }
            return;
        }
        if parts.len() == 3 && method == "GET" {
            let out = reader.get_mut();
            match self.open_artifact_stream(parts[0], parts[1], parts[2], req.header("Range")) {
                Ok(graft_core::traits::ArtifactOpenOutcome::Unsatisfiable { total_size }) => {
                    let head = format!(
                        "HTTP/1.1 416 Range Not Satisfiable\r\nAccept-Ranges: bytes\r\n\
                         Content-Range: bytes */{total_size}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = out.write_all(head.as_bytes());
                    let _ = out.flush();
                }
                Ok(graft_core::traits::ArtifactOpenOutcome::Stream(mut s)) => {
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
                    let safe_ct =
                        sanitize_header_val(&s.meta.content_type, "application/octet-stream");
                    let safe_fname = sanitize_header_val(&s.meta.filename, "artifact.bin");
                    let safe_digest = sanitize_header_val(&s.meta.digest, "");
                    let mut head = format!(
                        "{status_line}\r\nContent-Type: {safe_ct}\r\nAccept-Ranges: bytes\r\n\
                         ETag: \"{safe_digest}\"\r\nX-Graft-Digest: {safe_digest}\r\n\
                         X-Graft-Filename: {safe_fname}\r\n\
                         X-Content-Type-Options: nosniff\r\n"
                    );
                    if s.is_partial {
                        head.push_str(&format!(
                            "Content-Range: bytes {}-{}/{}\r\n",
                            s.range_start, s.range_end_inclusive, s.total_size
                        ));
                    }
                    head.push_str(&format!(
                        "Content-Length: {len}\r\nConnection: close\r\n\r\n"
                    ));
                    if out.write_all(head.as_bytes()).is_ok() {
                        let _ = std::io::copy(&mut s.body, out);
                        let _ = out.flush();
                    }
                }
                Err(e) => write_reply(out, rpc_error_reply(e)),
            }
            return;
        }
        write_reply(reader.get_mut(), error_reply(405, "method not allowed"));
    }

    fn stream_bundle<W: Write>(
        &self,
        out: &mut W,
        req: &HttpRequest,
        owner: &str,
        repo: &str,
        file: &str,
    ) {
        let actor = actor_from_request(req);
        let authorization = req.header("Authorization").unwrap_or("");
        let auth = match self.git_authorization(
            owner,
            repo,
            "git-bundle-read",
            &actor,
            "default",
            authorization,
        ) {
            Ok(a) => a,
            Err(e) => {
                write_reply(out, rpc_error_reply(e));
                return;
            }
        };
        if !auth.allowed {
            write_reply(out, Self::auth_failure_reply(&auth));
            return;
        }
        if auth.reason == "public_bundle_read" && self.git_dir(owner, repo).join("shallow").exists()
        {
            write_reply(
                out,
                error_reply(
                    409,
                    "public bundle-uri requires a full-history mirror (repository is shallow)",
                ),
            );
            return;
        }
        let Some(path) = self.static_bundle_path(owner, repo, file) else {
            write_reply(out, error_reply(404, "bundle not found"));
            return;
        };
        let Ok(mut f) = std::fs::File::open(&path) else {
            write_reply(out, error_reply(404, "bundle not found"));
            return;
        };
        let Ok(meta) = f.metadata() else {
            write_reply(out, error_reply(404, "bundle not found"));
            return;
        };
        let ct = if file == "list" {
            "text/plain; charset=utf-8"
        } else {
            "application/x-git-bundle"
        };
        let total = meta.len();
        match graft_core::http_body::parse_http_range(req.header("Range"), total) {
            graft_core::http_body::RangeParseResult::Unsatisfiable {} => {
                let head = format!(
                    "HTTP/1.1 416 Range Not Satisfiable\r\nAccept-Ranges: bytes\r\nContent-Range: bytes */{total}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = out.write_all(head.as_bytes());
                let _ = out.flush();
            }
            graft_core::http_body::RangeParseResult::Satisfiable { start, end } => {
                use std::io::{Seek, SeekFrom};
                if f.seek(SeekFrom::Start(start)).is_err() {
                    write_reply(out, error_reply(500, "seek failed"));
                    return;
                }
                let len = end - start + 1;
                let head = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Type: {ct}\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                );
                if out.write_all(head.as_bytes()).is_ok() {
                    let mut limited = f.take(len);
                    let _ = std::io::copy(&mut limited, out);
                    let _ = out.flush();
                }
            }
            graft_core::http_body::RangeParseResult::None {} => {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nAccept-Ranges: bytes\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                );
                if out.write_all(head.as_bytes()).is_ok() {
                    let _ = std::io::copy(&mut f, out);
                    let _ = out.flush();
                }
            }
        }
    }

    fn dispatch_request(&self, req: &HttpRequest) -> Reply {
        let path = &req.path;
        let method = req.method.to_uppercase();

        if path == "/healthz" && method == "GET" {
            return json_reply(200, &serde_json::json!({"ok": true, "role": "data-plane"}));
        }

        if path == "/internal/dp/hook-bridge" && method == "POST" {
            return self.handle_hook_bridge_http(req);
        }

        if path.starts_with("/internal/dp/") {
            return self.handle_internal_rpc(req);
        }

        if let Some(gp) = classify_git_path(path) {
            return self.handle_git_or_bundle(req, gp);
        }

        error_reply(404, "404 page not found")
    }

    fn authorized_internal(&self, req: &HttpRequest) -> bool {
        if self.internal_token().is_empty() {
            // Never accept an empty internal token once strict auth or tokens
            // are active; standalone dev/test data planes stay open.
            return !self.require_internal_auth();
        }
        req.header(INTERNAL_TOKEN_HEADER)
            .is_some_and(|v| constant_time_eq_secret(v, self.internal_token()))
    }

    fn handle_internal_rpc(&self, req: &HttpRequest) -> Reply {
        if !self.authorized_internal(req) {
            return error_reply(403, "invalid internal token");
        }
        let path = req.path.as_str();
        let method = req.method.to_uppercase();

        // Artifact routes (raw bytes).
        if path.starts_with("/internal/dp/artifacts/") {
            return self.handle_artifact_route(req, path, &method);
        }

        // JSON RPC endpoints.
        match (method.as_str(), path) {
            ("POST", "/internal/dp/repos/ensure") => {
                let r: EnsureRepoRequest = match decode_json(req) {
                    Ok(r) => r,
                    Err(e) => return e,
                };
                match self.ensure_repo(r) {
                    Ok(()) => json_reply(200, &serde_json::json!({"ok": true})),
                    Err(e) => rpc_error_reply(e),
                }
            }
            ("POST", "/internal/dp/git/refs") => {
                let r: RepoKey = match decode_json(req) {
                    Ok(r) => r,
                    Err(e) => return e,
                };
                match self.list_refs(r) {
                    Ok(v) => json_reply(200, &v),
                    Err(e) => rpc_error_reply(e),
                }
            }
            ("POST", "/internal/dp/git/resolve") => {
                self.rpc_json(req, DataPlaneClient::resolve_ref)
            }
            ("POST", "/internal/dp/git/commit") => self.rpc_json(req, DataPlaneClient::commit_info),
            ("POST", "/internal/dp/git/diff") => self.rpc_json(req, DataPlaneClient::diff),
            ("POST", "/internal/dp/git/blob") => self.rpc_json(req, DataPlaneClient::read_blob),
            ("POST", "/internal/dp/git/blobs") => {
                self.rpc_json(req, DataPlaneClient::batch_read_blobs)
            }
            ("POST", "/internal/dp/git/tree") => self.rpc_json(req, DataPlaneClient::list_tree),
            ("POST", "/internal/dp/git/blob-preview") => {
                self.rpc_json(req, DataPlaneClient::read_blob_preview)
            }
            ("POST", "/internal/dp/git/blob-raw") => {
                self.rpc_json(req, DataPlaneClient::read_git_blob)
            }
            ("POST", "/internal/dp/git/commits") => {
                self.rpc_json(req, DataPlaneClient::list_commits)
            }
            ("POST", "/internal/dp/git/patch-diff") => {
                self.rpc_json(req, DataPlaneClient::patch_diff)
            }
            ("POST", "/internal/dp/git/merge-tree") => {
                self.rpc_json(req, DataPlaneClient::batch_merge_tree)
            }
            ("POST", "/internal/dp/git/chain-merge-tree") => {
                self.rpc_json(req, DataPlaneClient::chain_merge_tree)
            }
            ("POST", "/internal/dp/git/scan") => {
                self.rpc_json(req, DataPlaneClient::scan_quarantine)
            }
            ("POST", "/internal/dp/git/scan-tree") => {
                self.rpc_json(req, DataPlaneClient::scan_tree)
            }
            ("POST", "/internal/dp/git/update-ref") => {
                let r: UpdateRefRequest = match decode_json(req) {
                    Ok(r) => r,
                    Err(e) => return e,
                };
                match self.update_ref(r) {
                    Ok(()) => json_reply(200, &serde_json::json!({"ok": true})),
                    Err(e) => rpc_error_reply(e),
                }
            }
            ("POST", "/internal/dp/git/land") => self.rpc_json(req, DataPlaneClient::land),
            ("POST", "/internal/dp/peer/probe") => {
                self.rpc_json(req, DataPlaneClient::probe_peer_ref)
            }
            ("POST", "/internal/dp/commit-tree") => {
                self.rpc_json(req, DataPlaneClient::commit_tree)
            }
            ("POST", "/internal/dp/push-upstream") => {
                self.rpc_json(req, DataPlaneClient::push_upstream)
            }
            ("POST", "/internal/dp/shadow/fetch") => {
                self.rpc_json(req, DataPlaneClient::shadow_fetch)
            }
            ("POST", "/internal/dp/maintenance") => self.rpc_json(req, DataPlaneClient::maintain),
            ("POST", "/internal/dp/cob/write") => self.rpc_json(req, DataPlaneClient::write_cob),
            ("POST", "/internal/dp/cob/list") => self.rpc_json(req, DataPlaneClient::list_cobs),
            ("POST", "/internal/dp/federation/sync") => {
                self.rpc_json(req, DataPlaneClient::sync_peer)
            }
            ("POST", "/internal/dp/federation/failover") => {
                self.rpc_json(req, DataPlaneClient::apply_failover)
            }
            ("POST", "/internal/dp/spawn/ingest-bundle") => {
                self.rpc_json(req, DataPlaneClient::ingest_bundle)
            }
            _ => error_reply(404, "unknown dp rpc endpoint"),
        }
    }

    /// Generic JSON request → trait method that returns a serializable response.
    fn rpc_json<Req, Resp>(
        &self,
        req: &HttpRequest,
        f: impl Fn(&DataPlane, Req) -> Result<Resp, RpcError>,
    ) -> Reply
    where
        Req: DeserializeOwned,
        Resp: Serialize,
    {
        let parsed: Req = match decode_json(req) {
            Ok(r) => r,
            Err(e) => return e,
        };
        match f(self, parsed) {
            Ok(v) => json_reply(200, &v),
            Err(e) => rpc_error_reply(e),
        }
    }

    fn handle_artifact_route(&self, req: &HttpRequest, path: &str, method: &str) -> Reply {
        let prefix = "/internal/dp/artifacts/";
        let rest = match path.strip_prefix(prefix) {
            Some(r) => r,
            None => return error_reply(404, "bad artifact path"),
        };
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() == 2 && method == "PUT" {
            let owner = parts[0];
            let repo = parts[1];
            let query = req.raw_query.clone();
            let filename = query_value(&query, "filename").unwrap_or("artifact.bin");
            let change_num: i64 = query_value(&query, "change")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let ct = req
                .header("Content-Type")
                .unwrap_or("application/octet-stream");
            match self.put_artifact(owner, repo, filename, ct, change_num, &req.body) {
                Ok(meta) => json_reply(201, &meta),
                Err(e) => rpc_error_reply(e),
            }
        } else if parts.len() == 3 && method == "GET" {
            let (owner, repo, digest) = (parts[0], parts[1], parts[2]);
            match self.get_artifact(owner, repo, digest) {
                Ok((data, meta)) => {
                    let safe_ct =
                        sanitize_header_val(&meta.content_type, "application/octet-stream");
                    let safe_fname = sanitize_header_val(&meta.filename, "artifact.bin");
                    let safe_digest = sanitize_header_val(&meta.digest, "");
                    Reply::buf(
                        200,
                        vec![
                            h("Content-Type", safe_ct),
                            h("X-Graft-Digest", safe_digest),
                            h("X-Graft-Filename", safe_fname),
                            h("X-Content-Type-Options", "nosniff".to_string()),
                        ],
                        data,
                    )
                }
                Err(e) => rpc_error_reply(e),
            }
        } else {
            error_reply(404, "artifact route not found")
        }
    }

    fn handle_hook_bridge_http(&self, req: &HttpRequest) -> Reply {
        if !req
            .header("X-Graft-Hook-Token")
            .is_some_and(|v| constant_time_eq_secret(v, self.hook_token()))
        {
            return error_reply(403, "unauthorized hook bridge");
        }
        let hook_req: HookRequest = match decode_json(req) {
            Ok(r) => r,
            Err(e) => return e,
        };
        match self.handle_hook_bridge(hook_req) {
            Ok(resp) => json_reply(200, &resp),
            Err(e) => rpc_error_reply(e),
        }
    }

    fn handle_git_or_bundle(&self, req: &HttpRequest, gp: GitPath) -> Reply {
        match gp {
            GitPath::Bundle { owner, repo, file } => self.handle_bundle(req, &owner, &repo, &file),
            GitPath::InfoRefs { owner, repo, view } => {
                self.handle_git_info_refs(req, &owner, &repo, view.is_all())
            }
            GitPath::Rpc {
                owner,
                repo,
                service,
                view,
            } => self.handle_git_rpc(req, &owner, &repo, &service, view.is_all()),
        }
    }

    pub(crate) fn git_authorization(
        &self,
        owner: &str,
        repo: &str,
        service: &str,
        actor: &str,
        view: &str,
        authorization: &str,
    ) -> Result<AuthorizeGitResponse, RpcError> {
        // With no control plane installed the data plane runs standalone and
        // serves a permissive local view. When a CP is configured, its verdict
        // (or an upstream error) is authoritative and we fail closed.
        if !self.has_control_plane() {
            return Ok(AuthorizeGitResponse {
                allowed: true,
                reason: String::new(),
                default_branch: "main".to_string(),
                mode: graft_core::model::RepoModeKind::Primary,
                hide_ref_prefixes: Vec::new(),
                bundle_uri: String::new(),
                read_through_upstream: String::new(),
                principal: Some(graft_core::model::Principal {
                    kind: graft_core::model::PrincipalKind::Human,
                    login: actor.to_string(),
                    agent_id: String::new(),
                    machine_id: String::new(),
                    session_id: String::new(),
                    role: Some(graft_core::model::Role::Write),
                }),
                auth_status: 200,
            });
        }
        self.authorize_git(owner, repo, service, actor, view, authorization)
    }

    fn smart_options(
        &self,
        owner: &str,
        repo: &str,
        all: bool,
        auth: &AuthorizeGitResponse,
    ) -> SmartGitOptions {
        let mut flags = SmartFlags::default();
        if all {
            flags = flags.with(SmartFlags::SHOW_ALL);
        }
        // Production DP uses standard header ordering (not the compat raw mode).
        let hide = crate::dataplane::effective_hide_ref_prefixes(&auth.hide_ref_prefixes);
        let bundle_uri = if !auth.bundle_uri.is_empty() {
            auth.bundle_uri.clone()
        } else {
            self.default_bundle_uri(owner, repo)
        };
        // Bind hook identity strictly from the CP-verified principal.
        let principal = auth
            .principal
            .clone()
            .unwrap_or_else(|| graft_core::model::Principal {
                kind: graft_core::model::PrincipalKind::Human,
                login: "anonymous".to_string(),
                agent_id: String::new(),
                machine_id: String::new(),
                session_id: String::new(),
                role: Some(graft_core::model::Role::Write),
            });
        let extra_env = self
            .dphook_env(owner, repo, &principal)
            .into_iter()
            .filter_map(|kv| {
                kv.split_once('=')
                    .map(|(k, v)| (k.to_string(), v.to_string()))
            })
            .collect();
        SmartGitOptions {
            flags,
            namespace: String::new(),
            extra_env,
            cookies: Vec::new(),
            hide_ref_prefixes: hide,
            bundle_uri,
        }
    }

    /// Render an auth failure reply from the CP verdict, emitting
    /// `WWW-Authenticate: Basic` for 401.
    pub(crate) fn auth_failure_reply(auth: &AuthorizeGitResponse) -> Reply {
        let status = match auth.auth_status {
            401 => 401,
            403 => 403,
            404 => 404,
            other if (400..600).contains(&other) => other,
            _ => 404,
        };
        let msg = if auth.reason.is_empty() {
            "unauthorized".to_string()
        } else {
            auth.reason.clone()
        };
        let body = serde_json::to_vec(&serde_json::json!({"error": msg}))
            .unwrap_or_else(|_| b"{\"error\":\"unauthorized\"}".to_vec());
        let mut headers = vec![h("Content-Type", "application/json")];
        if status == 401 {
            headers.push(h("WWW-Authenticate", "Basic realm=\"graft\""));
        }
        Reply::buf(status, headers, body)
    }

    fn handle_git_info_refs(&self, req: &HttpRequest, owner: &str, repo: &str, all: bool) -> Reply {
        let service = query_value(&req.raw_query, "service").unwrap_or("");
        if !matches!(
            service,
            "git-upload-pack" | "git-receive-pack" | "git-upload-archive"
        ) {
            return error_reply(400, "unsupported git service");
        }
        let actor = actor_from_request(req);
        let authorization = req.header("Authorization").unwrap_or("");
        let view = if all
            || query_value(&req.raw_query, "view") == Some("all")
            || req.header("X-Graft-View") == Some("all")
        {
            "all"
        } else {
            "default"
        };
        let auth = match self.git_authorization(owner, repo, service, &actor, view, authorization) {
            Ok(a) => a,
            Err(e) => return rpc_error_reply(e),
        };
        if !auth.allowed {
            return Self::auth_failure_reply(&auth);
        }
        let opts = self.smart_options(owner, repo, view == "all", &auth);
        let git_dir = self.git_dir(owner, repo);
        smart::serve_info_refs(req, &git_dir, &opts)
    }

    fn handle_git_rpc(
        &self,
        req: &HttpRequest,
        owner: &str,
        repo: &str,
        service: &str,
        all: bool,
    ) -> Reply {
        let actor = actor_from_request(req);
        let authorization = req.header("Authorization").unwrap_or("");
        let view = if all
            || query_value(&req.raw_query, "view") == Some("all")
            || req.header("X-Graft-View") == Some("all")
        {
            "all"
        } else {
            "default"
        };
        let auth = match self.git_authorization(owner, repo, service, &actor, view, authorization) {
            Ok(a) => a,
            Err(e) => return rpc_error_reply(e),
        };
        if !auth.allowed {
            return Self::auth_failure_reply(&auth);
        }
        let opts = self.smart_options(owner, repo, view == "all", &auth);
        let git_dir = self.git_dir(owner, repo);
        smart::serve_rpc_read_through(req, &git_dir, service, &opts, &auth.read_through_upstream)
    }

    fn handle_bundle(&self, req: &HttpRequest, owner: &str, repo: &str, file: &str) -> Reply {
        let actor = actor_from_request(req);
        let authorization = req.header("Authorization").unwrap_or("");
        let auth = match self.git_authorization(
            owner,
            repo,
            "git-bundle-read",
            &actor,
            "default",
            authorization,
        ) {
            Ok(a) => a,
            Err(e) => return rpc_error_reply(e),
        };
        if !auth.allowed {
            return Self::auth_failure_reply(&auth);
        }
        if auth.reason == "public_bundle_read" && self.git_dir(owner, repo).join("shallow").exists()
        {
            return error_reply(
                409,
                "public bundle-uri requires a full-history mirror (repository is shallow)",
            );
        }
        let Some(path) = self.static_bundle_path(owner, repo, file) else {
            return error_reply(404, "bundle not found");
        };
        let data = match std::fs::read(&path) {
            Ok(d) => d,
            Err(_) => return error_reply(404, "bundle not found"),
        };
        let ct = if file == "list" {
            "text/plain; charset=utf-8"
        } else {
            "application/x-git-bundle"
        };
        Reply::buf(200, vec![h("Content-Type", ct)], data)
    }
}

/// Extract a non-authoritative actor label.
///
/// The `X-Graft-Actor` header is deliberately **not** trusted (anti-spoof
/// #16); only the Basic-auth username is used as a fallback label. The
/// authoritative identity always comes from the CP-verified principal.
pub(crate) fn actor_from_request(req: &HttpRequest) -> String {
    if let Some((u, p)) = req.basic_auth()
        && !u.is_empty()
    {
        // When password is empty, git clients often put the raw token in the
        // username slot; never echo a potential secret as an actor label.
        if !p.is_empty() {
            return u;
        }
        return "token-auth".to_string();
    }
    "anonymous".to_string()
}

#[cfg(test)]
mod route_tests {
    use super::*;

    #[test]
    fn sanitize_header_val_strips_all_control_bytes() {
        assert_eq!(
            sanitize_header_val("a\u{1}b\tc\u{7f}d\r\ne\0f", "fallback"),
            "abcdef"
        );
        assert_eq!(
            sanitize_header_val("\u{1}\r\n\u{7f}", "fallback"),
            "fallback"
        );
    }

    #[test]
    fn authorized_internal_rejects_empty_token_when_auth_required() {
        let dir = std::env::temp_dir().join(format!(
            "graft-dp-internal-auth-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let make_req = |headers: Vec<(String, String)>| HttpRequest {
            method: "POST".to_string(),
            target: "/internal/dp/repos/ensure".to_string(),
            raw_path: "/internal/dp/repos/ensure".to_string(),
            path: "/internal/dp/repos/ensure".to_string(),
            raw_query: String::new(),
            proto: "HTTP/1.1".to_string(),
            headers,
            body: Vec::new(),
            remote: "127.0.0.1:1".to_string(),
            body_budget: None,
        };
        let open = DataPlane::new(&dir, String::new(), String::new(), None, None).unwrap();
        assert!(open.authorized_internal(&make_req(Vec::new())));
        open.set_require_internal_auth(true);
        assert!(
            !open.authorized_internal(&make_req(Vec::new())),
            "empty internal token must fail closed once auth is required"
        );

        let with_token = DataPlane::new(
            &dir,
            String::new(),
            "internal-secret".to_string(),
            None,
            None,
        )
        .unwrap();
        assert!(!with_token.authorized_internal(&make_req(Vec::new())));
        assert!(!with_token.authorized_internal(&make_req(vec![(
            INTERNAL_TOKEN_HEADER.to_string(),
            "wrong".to_string()
        )])));
        assert!(with_token.authorized_internal(&make_req(vec![(
            INTERNAL_TOKEN_HEADER.to_string(),
            "internal-secret".to_string()
        )])));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classifies_smart_paths_and_views() {
        match classify_git_path(
            "/acme/widgets/info/refs?service=x"
                .split('?')
                .next()
                .unwrap(),
        ) {
            Some(GitPath::InfoRefs { owner, repo, view }) => {
                assert_eq!(owner, "acme");
                assert_eq!(repo, "widgets");
                assert_eq!(view, ViewMode::Default {});
            }
            other => panic!("expected info refs, got {other:?}"),
        }
        let p = classify_git_path("/all/acme/widgets.git/git-receive-pack").unwrap();
        match p {
            GitPath::Rpc {
                owner,
                repo,
                service,
                view,
            } => {
                assert_eq!(owner, "acme");
                assert_eq!(repo, "widgets");
                assert_eq!(service, "git-receive-pack");
                assert_eq!(view, ViewMode::All {});
            }
            other => panic!("expected rpc, got {other:?}"),
        }
        let b = classify_git_path("/acme/widgets/bundles/base.bundle").unwrap();
        assert!(matches!(b, GitPath::Bundle { file, .. } if file == "base.bundle"));
        assert!(classify_git_path("/healthz").is_none());
        assert!(parse_owner_repo("/o/r.git").is_some());
        assert!(parse_owner_repo("/o").is_none());
        for bad in [
            "/./r",
            "/../r",
            "/o/..",
            "/o/.",
            "/o/.hidden",
            "/o/.git",
            "/o/repo.git.git",
            "/o/a b",
        ] {
            assert!(
                parse_owner_repo(bad).is_none(),
                "invalid segment must be rejected: {bad}"
            );
        }
    }

    #[test]
    fn read_dp_head_rejects_ambiguous_framing_and_control_headers() {
        let parse = |raw: &[u8]| {
            let mut reader = std::io::BufReader::new(std::io::Cursor::new(raw.to_vec()));
            read_dp_head(&mut reader, "127.0.0.1:1")
        };
        for raw in [
            b"POST /x HTTP/1.1\r\nContent-Length: abc\r\n\r\n".as_slice(),
            b"POST /x HTTP/1.1\r\nContent-Length: +5\r\n\r\nhello",
            b"POST /x HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n",
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"POST /x HTTP/1.1\r\nContent-Length : 5\r\n\r\nhello",
            b"POST /x HTTP/1.1\r\nX-A: a\x01b\r\n\r\n",
            b"POST /x HTTP/1.1\r\nX-A: a\rb\r\n\r\n",
            b"POST /x HTTP/1.1\r\nBad Header: v\r\n\r\n",
        ] {
            assert!(
                matches!(parse(raw), Err(DpHeadErr::BadRequest {})),
                "malformed/ambiguous head must be 400 BadRequest: {}",
                String::from_utf8_lossy(raw)
            );
        }
        let (_, framing, _) =
            parse(b"POST /x HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}")
                .expect("identical duplicate content-length allowed")
                .unwrap();
        assert_eq!(framing, BodyFraming::ContentLength(2));
        let (_, framing, _) =
            parse(b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
                .expect("chunked allowed")
                .unwrap();
        assert_eq!(framing, BodyFraming::Chunked {});
    }

    #[test]
    fn http_409_json_stale_epoch_unwraps_error_field() {
        let err = map_http_error(
            409,
            br#"{"error":"stale fencing epoch: failover term 3 <= current persisted 9"}"#,
            "/internal/dp/federation/failover",
        );
        match err {
            RpcError::StaleEpoch(msg) => {
                assert!(msg.contains("stale fencing epoch"), "{msg}");
                assert!(msg.contains("current persisted 9"), "{msg}");
                assert!(!msg.contains("\"error\""), "JSON must be unwrapped: {msg}");
                assert!(!msg.contains("9\"}"), "persisted term must be clean: {msg}");
            }
            other => panic!("expected StaleEpoch, got {other:?}"),
        }
    }

    #[test]
    fn remote_client_http_409_json_maps_to_stale_epoch_end_to_end() {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut buf = [0u8; 8192];
            let mut read_total = 0usize;
            loop {
                let n = stream.read(&mut buf[read_total..]).unwrap_or(0);
                if n == 0 {
                    break;
                }
                read_total += n;
                let text = String::from_utf8_lossy(&buf[..read_total]);
                if let Some(head_end) = text.find("\r\n\r\n")
                    && let Some(cl_line) = text
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                    && read_total >= head_end + 4 + cl_line.trim().parse::<usize>().unwrap_or(0)
                {
                    break;
                }
            }
            let body =
                br#"{"error":"stale fencing epoch: failover term 3 <= current persisted 9"}"#;
            let head = format!(
                "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body);
            let _ = stream.flush();
        });
        let client = RemoteDataPlaneClient::new(format!("http://{addr}"), "tok");
        let req = FailoverRequest {
            owner: "o".to_string(),
            name: "r".to_string(),
            cert: graft_core::federation::QuorumCert {
                repo: "o/r".to_string(),
                term: 3,
                node_id: "node-1".to_string(),
                boot_id: "boot-1".to_string(),
                leader_pub_key: "pk".to_string(),
                issued_at: graft_core::model::Timestamp::now_utc(),
                signatures: std::collections::BTreeMap::new(),
            },
        };
        let err = client
            .apply_failover(req)
            .expect_err("HTTP 409 must fail as StaleEpoch");
        server.join().unwrap();
        match err {
            RpcError::StaleEpoch(msg) => {
                assert!(msg.contains("stale fencing epoch"), "{msg}");
                assert!(msg.contains("current persisted 9"), "{msg}");
                assert!(!msg.contains("\"error\""), "JSON must be unwrapped: {msg}");
            }
            other => panic!("expected StaleEpoch, got {other:?}"),
        }
    }

    #[test]
    fn slowloris_dp_head_and_body_tricklers_timeout_within_aggregate_deadline() {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "graft-dp-slowloris-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let dp = Arc::new(DataPlane::new(&dir, String::new(), String::new(), None, None).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let timeouts = graft_core::tls::HttpTimeouts {
            tls_handshake: Duration::from_millis(350),
            head: Duration::from_millis(350),
            body: Duration::from_millis(350),
        };
        let dp_srv = Arc::clone(&dp);
        std::thread::spawn(move || {
            let _ = serve_listener_with_timeouts(listener, dp_srv, None, timeouts);
        });

        // 1) DP Slowloris head trickler.
        let started = Instant::now();
        let mut head_client = TcpStream::connect(addr).expect("connect DP head trickler");
        head_client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut head_writer = head_client.try_clone().unwrap();
        let trickle_head = std::thread::spawn(move || {
            let payload = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Slow: ";
            for &b in payload {
                if head_writer.write_all(&[b]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            for _ in 0..80 {
                if head_writer.write_all(b"a").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        });
        let mut resp = Vec::new();
        let _ = head_client.read_to_end(&mut resp);
        let elapsed = started.elapsed();
        drop(head_client);
        let _ = trickle_head.join();
        let resp_text = String::from_utf8_lossy(&resp);
        assert!(
            resp_text.starts_with("HTTP/1.1 408 "),
            "DP slowloris head must return 408, got: {resp_text:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "DP slowloris head must cut off near aggregate deadline, took {elapsed:?}"
        );

        // 2) DP Slowloris buffered-body trickler.
        let started = Instant::now();
        let mut body_client = TcpStream::connect(addr).expect("connect DP body trickler");
        body_client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        body_client
            .write_all(
                b"POST /internal/dp/git/refs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 512\r\n\r\n",
            )
            .unwrap();
        let mut body_writer = body_client.try_clone().unwrap();
        let trickle_body = std::thread::spawn(move || {
            for _ in 0..80 {
                if body_writer.write_all(b"{").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        });
        let mut body_resp = Vec::new();
        let _ = body_client.read_to_end(&mut body_resp);
        let body_elapsed = started.elapsed();
        drop(body_client);
        let _ = trickle_body.join();
        let body_text = String::from_utf8_lossy(&body_resp);
        assert!(
            body_text.starts_with("HTTP/1.1 408 "),
            "DP slowloris body must return 408, got: {body_text:?}"
        );
        assert!(
            body_elapsed < Duration::from_secs(2),
            "DP slowloris body must cut off near aggregate deadline, took {body_elapsed:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
