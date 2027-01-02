//! Event-type filtering, RFC 2104 HMAC-SHA256 signing, and bounded async
//! webhook delivery for Graft Control Plane (#22).

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub use graft_core::model::is_forbidden_ip as is_forbidden_webhook_ip;
pub use graft_core::model::is_loopback_ip;
use graft_core::model::{Event, Timestamp, host_is_loopback_literal};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::{CpError, CpResult};

/// Maximum webhooks registered per repository.
pub const MAX_WEBHOOKS_PER_REPO: usize = 16;
const MAX_WEBHOOK_URL_LEN: usize = 512;
const WEBHOOK_QUEUE_CAPACITY: usize = 256;
const WEBHOOK_WORKERS: usize = 4;
const WEBHOOK_IO_TIMEOUT: Duration = Duration::from_secs(5);
const WEBHOOK_DNS_TIMEOUT: Duration = Duration::from_secs(3);
const WEBHOOK_MAX_HEAD_BYTES: usize = 1024;
const WEBHOOK_CURL_MAX_FILESIZE: &str = "65536";

/// Closed lifecycle state for a repository webhook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WebhookState {
    Active {},
    Disabled {},
}

impl Default for WebhookState {
    fn default() -> Self {
        Self::Active {}
    }
}

impl WebhookState {
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active {})
    }
}

/// Persisted repository webhook configuration (secret stays server-side).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookConfig {
    pub id: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret: String,
    #[serde(default)]
    pub state: WebhookState,
    pub created_at: Timestamp,
}

/// Public API projection of a [`WebhookConfig`] that never leaks `secret`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookView {
    pub id: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<String>,
    pub has_secret: bool,
    pub state: WebhookState,
    pub created_at: Timestamp,
}

impl From<&WebhookConfig> for WebhookView {
    fn from(cfg: &WebhookConfig) -> Self {
        Self {
            id: cfg.id.clone(),
            url: cfg.url.clone(),
            events: cfg.events.clone(),
            has_secret: !cfg.secret.is_empty(),
            state: cfg.state,
            created_at: cfg.created_at.clone(),
        }
    }
}

/// Parsed and validated HTTP(S) webhook destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWebhookUrl {
    pub scheme: WebhookScheme,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub path: String,
    pub raw: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookScheme {
    Http {},
    Https {},
}

/// True when the loopback-webhook test harness opt-in is explicitly enabled.
/// Defaults to false so production deployments always reject SSRF targets.
fn loopback_webhooks_allowed() -> bool {
    [
        "GRAFT_ALLOW_LOOPBACK_WEBHOOKS",
        "GRAFT_WEBHOOK_ALLOW_LOOPBACK",
    ]
    .iter()
    .filter_map(|name| std::env::var(name).ok())
    .any(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Validate a webhook URL fail-closed: only `http://` or `https://`, printable
/// ASCII, no userinfo (`@`), no control/whitespace chars, non-empty host, and
/// no SSRF-denied literal IP/loopback destination unless the test-only opt-in
/// env flag is set.
pub fn validate_webhook_url(raw: &str) -> CpResult<ParsedWebhookUrl> {
    validate_webhook_url_with_opt_in(raw, loopback_webhooks_allowed())
}

fn validate_webhook_url_with_opt_in(raw: &str, allow_loopback: bool) -> CpResult<ParsedWebhookUrl> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_WEBHOOK_URL_LEN {
        return Err(CpError::invalid("webhook url must be 1..=512 bytes"));
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || b == b'\\' || b == b'"' || b == b'#')
    {
        return Err(CpError::invalid(
            "webhook url contains forbidden whitespace, fragment, or non-ASCII characters",
        ));
    }
    let (scheme, default_port, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        (WebhookScheme::Http {}, 80_u16, r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (WebhookScheme::Https {}, 443_u16, r)
    } else {
        return Err(CpError::invalid(
            "webhook url must start with http:// or https://",
        ));
    };
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(CpError::invalid(
            "webhook url authority must be host[:port] without userinfo",
        ));
    }
    let (host, port) = parse_authority(authority, default_port)?;
    if host.is_empty() || port == 0 {
        return Err(CpError::invalid("webhook url has empty host or zero port"));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_forbidden_webhook_ip(ip) && !(allow_loopback && is_loopback_ip(ip)) {
            return Err(CpError::invalid(
                "webhook destination address is blocked by SSRF policy",
            ));
        }
    } else if host_is_loopback_literal(&host) && !allow_loopback {
        return Err(CpError::invalid(
            "loopback webhook destination is blocked by SSRF policy",
        ));
    }
    let request_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let host_fmt = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if port == default_port {
        host_fmt
    } else {
        format!("{host_fmt}:{port}")
    };
    Ok(ParsedWebhookUrl {
        scheme,
        host,
        port,
        host_header,
        path: request_path,
        raw: trimmed.to_string(),
    })
}

/// Resolve a webhook destination and enforce the SSRF policy against every
/// resolved socket address. Returns the validated addresses for pinned connect.
fn resolve_with_timeout(host: &str, port: u16, timeout: Duration) -> Result<Vec<SocketAddr>, ()> {
    let host = host.to_string();
    let (tx, rx) = channel();
    std::thread::Builder::new()
        .name("graft-webhook-dns".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            let res = (host.as_str(), port)
                .to_socket_addrs()
                .map(|it| it.collect::<Vec<_>>());
            let _ = tx.send(res);
        })
        .map_err(|_| ())?;
    match rx.recv_timeout(timeout) {
        Ok(Ok(addrs)) => Ok(addrs),
        _ => Err(()),
    }
}

fn resolve_webhook_addrs(parsed: &ParsedWebhookUrl) -> Result<Vec<SocketAddr>, ()> {
    let allow_loopback = loopback_webhooks_allowed();
    let addrs: Vec<SocketAddr> = if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, parsed.port)]
    } else {
        if host_is_loopback_literal(&parsed.host) && !allow_loopback {
            return Err(());
        }
        resolve_with_timeout(&parsed.host, parsed.port, WEBHOOK_DNS_TIMEOUT)?
    };
    if addrs.is_empty() {
        return Err(());
    }
    for addr in &addrs {
        let ip = addr.ip();
        if is_forbidden_webhook_ip(ip) && !(allow_loopback && is_loopback_ip(ip)) {
            return Err(());
        }
    }
    Ok(addrs)
}

fn parse_authority(authority: &str, default_port: u16) -> CpResult<(String, u16)> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((host, tail)) = after_open.split_once(']') else {
            return Err(CpError::invalid("malformed IPv6 bracket in webhook url"));
        };
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| CpError::invalid("invalid port in webhook url"))?
        } else {
            return Err(CpError::invalid("invalid authority suffix in webhook url"));
        };
        return Ok((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) => {
            let port = p
                .parse::<u16>()
                .map_err(|_| CpError::invalid("invalid port in webhook url"))?;
            Ok((h.to_string(), port))
        }
        None => Ok((authority.to_string(), default_port)),
    }
}

/// Sanitize an event kind before emitting it into HTTP or SSE headers so
/// control/CRLF characters can never split headers or frames.
#[must_use]
pub fn sanitize_event_kind(kind: &str) -> String {
    let cleaned: String = kind
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
        .collect();
    if cleaned.is_empty() {
        "event".to_string()
    } else {
        cleaned
    }
}

/// Match an event kind against filter patterns. Empty `patterns` matches all
/// events; supports exact names and trailing `*` prefix wildcards (`change.*`).
#[must_use]
pub fn event_matches_filter(kind: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return true;
    }
    patterns.iter().any(|p| {
        let pat = p.trim();
        pat == "*"
            || pat == kind
            || pat
                .strip_suffix('*')
                .is_some_and(|prefix| kind.starts_with(prefix))
    })
}

/// Compute lowercase hex RFC 2104 HMAC-SHA256.
#[must_use]
pub fn hmac_sha256_hex(secret: &[u8], body: &[u8]) -> String {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0_u8; BLOCK_LEN];
    if secret.len() > BLOCK_LEN {
        let digest = Sha256::digest(secret);
        key_block[..digest.len()].copy_from_slice(&digest);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }
    let mut ipad = [0x36_u8; BLOCK_LEN];
    let mut opad = [0x5c_u8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(body);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let mac = outer.finalize();
    let mut out = String::with_capacity(64);
    for b in mac {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

struct WebhookJob {
    target: WebhookConfig,
    event: Event,
}

#[derive(Default)]
struct WebhookStats {
    delivered: AtomicU64,
    failed: AtomicU64,
    dropped: AtomicU64,
}

/// Bounded asynchronous webhook delivery queue with a small worker pool.
/// Lazily spawns workers on first enqueue so repositories without webhooks
/// spawn no threads; a slow target cannot head-of-line block other repos.
#[derive(Default)]
pub struct WebhookDispatcher {
    tx: OnceLock<SyncSender<WebhookJob>>,
    stats: Arc<WebhookStats>,
}

impl WebhookDispatcher {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of webhook deliveries dropped because the bounded queue was full.
    #[must_use]
    pub fn dropped_jobs(&self) -> u64 {
        self.stats.dropped.load(Ordering::Relaxed)
    }

    /// Snapshot `(delivered, failed, dropped)` webhook delivery counters.
    #[must_use]
    pub fn stats(&self) -> (u64, u64, u64) {
        (
            self.stats.delivered.load(Ordering::Relaxed),
            self.stats.failed.load(Ordering::Relaxed),
            self.stats.dropped.load(Ordering::Relaxed),
        )
    }

    /// Best-effort non-blocking enqueue for matching active webhooks.
    pub fn enqueue(&self, targets: &[WebhookConfig], event: &Event) {
        let matching: Vec<WebhookConfig> = targets
            .iter()
            .filter(|w| w.state.is_active() && event_matches_filter(&event.kind, &w.events))
            .cloned()
            .collect();
        if matching.is_empty() {
            return;
        }
        let sender = self.tx.get_or_init(|| {
            let (tx, rx) = sync_channel::<WebhookJob>(WEBHOOK_QUEUE_CAPACITY);
            let rx = Arc::new(Mutex::new(rx));
            for idx in 0..WEBHOOK_WORKERS {
                let rx = Arc::clone(&rx);
                let stats = Arc::clone(&self.stats);
                let _ = std::thread::Builder::new()
                    .name(format!("graft-webhook-worker-{idx}"))
                    .stack_size(1024 * 1024)
                    .spawn(move || {
                        loop {
                            let job = {
                                let Ok(guard) = rx.lock() else { break };
                                guard.recv()
                            };
                            let Ok(job) = job else { break };
                            if deliver_with_retry(&job.target, &job.event) {
                                stats.delivered.fetch_add(1, Ordering::Relaxed);
                            } else {
                                stats.failed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    });
            }
            tx
        });
        for target in matching {
            if sender
                .try_send(WebhookJob {
                    target,
                    event: event.clone(),
                })
                .is_err()
            {
                self.stats.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

fn deliver_with_retry(target: &WebhookConfig, event: &Event) -> bool {
    let Ok(parsed) = validate_webhook_url(&target.url) else {
        return false;
    };
    let Ok(addrs) = resolve_webhook_addrs(&parsed) else {
        return false;
    };
    let Ok(body) = serde_json::to_vec(event) else {
        return false;
    };
    let sig_header = if target.secret.is_empty() {
        None
    } else {
        Some(format!(
            "sha256={}",
            hmac_sha256_hex(target.secret.as_bytes(), &body)
        ))
    };
    const RETRY_BACKOFF_MS: [u64; 2] = [100, 300];
    for attempt in 0..=RETRY_BACKOFF_MS.len() {
        let ok = match parsed.scheme {
            WebhookScheme::Http {} => {
                deliver_http(&parsed, &addrs, event, &body, sig_header.as_deref()).is_ok()
            }
            WebhookScheme::Https {} => {
                deliver_https(&parsed, &addrs, event, &body, sig_header.as_deref()).is_ok()
            }
        };
        if ok {
            return true;
        }
        if let Some(&delay_ms) = RETRY_BACKOFF_MS.get(attempt) {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
    }
    false
}

fn deliver_http(
    parsed: &ParsedWebhookUrl,
    addrs: &[SocketAddr],
    event: &Event,
    body: &[u8],
    sig: Option<&str>,
) -> Result<(), ()> {
    if addrs.is_empty() {
        return Err(());
    }
    let safe_kind = sanitize_event_kind(&event.kind);
    for addr in addrs {
        let Ok(mut stream) = TcpStream::connect_timeout(addr, WEBHOOK_IO_TIMEOUT) else {
            continue;
        };
        let _ = stream.set_read_timeout(Some(WEBHOOK_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(WEBHOOK_IO_TIMEOUT));
        let mut head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: graft-webhook/1.0\r\nContent-Type: application/json\r\nX-Graft-Event: {}\r\nX-Graft-Delivery: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            parsed.path,
            parsed.host_header,
            safe_kind,
            event.seq,
            body.len(),
        );
        if let Some(s) = sig {
            head.push_str(&format!(
                "X-Hub-Signature-256: {s}\r\nX-Graft-Signature-256: {s}\r\n"
            ));
        }
        head.push_str("\r\n");
        if stream.write_all(head.as_bytes()).is_err()
            || stream.write_all(body).is_err()
            || stream.flush().is_err()
        {
            continue;
        }
        // Read a complete status line even when the server splits TCP chunks.
        let mut resp = Vec::new();
        let mut chunk = [0_u8; 256];
        while resp.len() < WEBHOOK_MAX_HEAD_BYTES {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    resp.extend_from_slice(&chunk[..n]);
                    if resp.contains(&b'\n') {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let status_line = std::str::from_utf8(&resp)
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("");
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        if (200..300).contains(&code) {
            return Ok(());
        }
    }
    Err(())
}

fn deliver_https(
    parsed: &ParsedWebhookUrl,
    addrs: &[SocketAddr],
    event: &Event,
    body: &[u8],
    sig: Option<&str>,
) -> Result<(), ()> {
    if addrs.is_empty() {
        return Err(());
    }
    let safe_kind = sanitize_event_kind(&event.kind);
    let mut cmd = Command::new("curl");
    cmd.args([
        "-q",
        "-sS",
        "--proto",
        "=https",
        "--noproxy",
        "*",
        "--max-time",
        "5",
        "--connect-timeout",
        "3",
        "--max-filesize",
        WEBHOOK_CURL_MAX_FILESIZE,
        "--max-redirs",
        "0",
        "-X",
        "POST",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "-H",
        "Content-Type: application/json",
        "-H",
        "User-Agent: graft-webhook/1.0",
        "-H",
        &format!("X-Graft-Event: {safe_kind}"),
        "-H",
        &format!("X-Graft-Delivery: {}", event.seq),
    ]);
    if parsed.host.parse::<IpAddr>().is_err() {
        let pinned: Vec<String> = addrs
            .iter()
            .map(|a| {
                if a.ip().is_ipv6() {
                    format!("[{}]", a.ip())
                } else {
                    a.ip().to_string()
                }
            })
            .collect();
        cmd.args([
            "--resolve",
            &format!("{}:{}:{}", parsed.host, parsed.port, pinned.join(",")),
        ]);
    }
    if let Some(s) = sig {
        cmd.args([
            "-H",
            &format!("X-Hub-Signature-256: {s}"),
            "-H",
            &format!("X-Graft-Signature-256: {s}"),
        ]);
    }
    cmd.args(["--data-binary", "@-", "--", &parsed.raw])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|_| ())?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(body);
    }
    let out = child.wait_with_output().map_err(|_| ())?;
    let code: u16 = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .unwrap_or(0);
    if out.status.success() && (200..300).contains(&code) {
        Ok(())
    } else {
        Err(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc4231_test_case_2() {
        // RFC 4231 Test Case 2: key="Jefe", data="what do ya want for nothing?"
        let mac = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn event_filter_supports_exact_and_wildcard() {
        assert!(event_matches_filter("change.opened", &[]));
        let pats = vec!["change.*".to_string(), "attestation.recorded".to_string()];
        assert!(event_matches_filter("change.opened", &pats));
        assert!(event_matches_filter("attestation.recorded", &pats));
        assert!(!event_matches_filter("lease.acquired", &pats));
    }

    #[test]
    fn validate_webhook_url_enforces_scheme_and_no_userinfo() {
        // Loopback is only permitted with the explicit test harness opt-in.
        assert!(validate_webhook_url_with_opt_in("http://127.0.0.1:9000/hook", true).is_ok());
        assert!(
            validate_webhook_url_with_opt_in("https://example.com/webhooks/graft", false).is_ok()
        );
        let v6 = validate_webhook_url_with_opt_in("http://[::1]/hook", true).unwrap();
        assert_eq!(v6.host_header, "[::1]");
        let v6p = validate_webhook_url_with_opt_in("http://[::1]:8080/hook", true).unwrap();
        assert_eq!(v6p.host_header, "[::1]:8080");
        assert!(validate_webhook_url_with_opt_in("http://127.0.0.1:9000/hook#frag", true).is_err());
        assert!(validate_webhook_url_with_opt_in("http://example.com#frag", false).is_err());
        assert!(validate_webhook_url_with_opt_in("ftp://example.com/hook", false).is_err());
        assert!(
            validate_webhook_url_with_opt_in("http://user:pass@example.com/hook", false).is_err()
        );
        assert!(
            validate_webhook_url_with_opt_in("http://example.com/hook\r\nX: y", false).is_err()
        );
    }

    #[test]
    fn validate_webhook_url_blocks_ssrf_destinations_by_default() {
        for blocked in [
            "http://127.0.0.1:9000/hook",
            "http://127.1.2.3/hook",
            "http://[::1]:9000/hook",
            "http://[::ffff:127.0.0.1]/hook",
            "http://[::127.0.0.1]/hook",
            "http://[::10.0.0.1]/hook",
            "http://[::192.168.0.1]/hook",
            "http://[::169.254.0.1]/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/hook",
            "http://172.16.0.1/hook",
            "http://192.168.1.10/hook",
            "http://100.64.0.1/hook",
            "http://224.0.0.1/hook",
            "http://0.0.0.0/hook",
            "http://[fe80::1]/hook",
            "http://[fc00::1]/hook",
            "http://localhost:9000/hook",
        ] {
            assert!(
                validate_webhook_url_with_opt_in(blocked, false).is_err(),
                "expected SSRF block for {blocked}"
            );
        }
        // Link-local metadata stays blocked even when loopback test opt-in is on.
        assert!(validate_webhook_url_with_opt_in("http://169.254.169.254/", true).is_err());
        assert!(validate_webhook_url_with_opt_in("http://10.0.0.1/", true).is_err());
        assert!(validate_webhook_url_with_opt_in("http://127.0.0.1:9000/hook", true).is_ok());
        assert!(validate_webhook_url("http://169.254.169.254/latest").is_err());
    }

    #[test]
    fn forbidden_ip_classifier_covers_mapped_and_ipv6_ranges() {
        assert!(is_forbidden_webhook_ip("127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_webhook_ip("169.254.169.254".parse().unwrap()));
        assert!(is_forbidden_webhook_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_webhook_ip(
            "::ffff:169.254.169.254".parse().unwrap()
        ));
        assert!(is_forbidden_webhook_ip("::1".parse().unwrap()));
        // IPv4-compatible ::a.b.c.d forms with a trailing `.0.1` / low word 1
        // must stay blocked (loopback, private, and metadata addresses).
        assert!(is_forbidden_webhook_ip("::127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_webhook_ip("::10.0.0.1".parse().unwrap()));
        assert!(is_forbidden_webhook_ip("::192.168.0.1".parse().unwrap()));
        assert!(is_forbidden_webhook_ip("::169.254.0.1".parse().unwrap()));
        assert!(is_forbidden_webhook_ip("::0.0.0.1".parse().unwrap()));
        assert!(is_forbidden_webhook_ip("fe80::1".parse().unwrap()));
        assert!(is_forbidden_webhook_ip("fc00::1".parse().unwrap()));
        // Transition / deprecated IPv6 ranges that can encode or tunnel
        // internal IPv4 targets.
        assert!(is_forbidden_webhook_ip("64:ff9b::7f00:1".parse().unwrap()));
        assert!(is_forbidden_webhook_ip(
            "64:ff9b::a9fe:a9fe".parse().unwrap()
        ));
        // RFC 8215 local-use NAT64 64:ff9b:1::/48 must be denied fail-closed.
        assert!(is_forbidden_webhook_ip(
            "64:ff9b:1::7f00:1".parse().unwrap()
        ));
        assert!(is_forbidden_webhook_ip(
            "64:ff9b:1::a9fe:a9fe".parse().unwrap()
        ));
        assert!(is_forbidden_webhook_ip("64:ff9b:1::1".parse().unwrap()));
        // IPv4-translated ::ffff:0:a.b.c.d (::ffff:0:0/96) must be denied.
        assert!(is_forbidden_webhook_ip(
            "::ffff:0:127.0.0.1".parse().unwrap()
        ));
        assert!(is_forbidden_webhook_ip(
            "::ffff:0:169.254.169.254".parse().unwrap()
        ));
        assert!(is_forbidden_webhook_ip(
            "::ffff:0:10.0.0.1".parse().unwrap()
        ));
        assert!(is_forbidden_webhook_ip("::ffff:0:0.0.0.1".parse().unwrap()));
        assert!(is_forbidden_webhook_ip("2002:7f00:1::1".parse().unwrap()));
        assert!(is_forbidden_webhook_ip(
            "2001:0:4136:e378:8000:63bf:3fff:fdd2".parse().unwrap()
        ));
        assert!(is_forbidden_webhook_ip("fec0::1".parse().unwrap()));
        assert!(!is_forbidden_webhook_ip("93.184.216.34".parse().unwrap()));
        assert!(!is_forbidden_webhook_ip(
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
        ));
    }

    fn test_event(seq: i64, kind: &str) -> Event {
        Event {
            seq,
            kind: kind.to_string(),
            repo: "o/r".to_string(),
            at: Timestamp::parse("2026-01-01T00:00:00Z").unwrap(),
            data: None,
        }
    }

    fn test_webhook(url: &str) -> WebhookConfig {
        WebhookConfig {
            id: "wh-1".into(),
            url: url.to_string(),
            events: Vec::new(),
            secret: String::new(),
            state: WebhookState::Active {},
            created_at: Timestamp::parse("2026-01-01T00:00:00Z").unwrap(),
        }
    }

    #[test]
    fn deliver_http_fails_over_multi_ip_and_reads_split_status_line() {
        use std::net::{IpAddr, Ipv4Addr, TcpListener};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let live = listener.local_addr().unwrap();
        let dead = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), live.port());
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 ");
            let _ = s.flush();
            std::thread::sleep(Duration::from_millis(10));
            let _ = s.write_all(b"204 No Content\r\nContent-Length: 0\r\n\r\n");
        });
        let parsed =
            validate_webhook_url_with_opt_in(&format!("http://127.0.0.1:{}/h", live.port()), true)
                .unwrap();
        let event = test_event(7, "change.opened");
        let body = serde_json::to_vec(&event).unwrap();
        deliver_http(&parsed, &[dead, live], &event, &body, None).unwrap();
        srv.join().unwrap();
    }

    #[test]
    fn worker_pool_delivers_without_hol_blocking_and_tracks_drops() {
        if std::env::var_os("GRAFT_ALLOW_LOOPBACK_WEBHOOKS").is_none() {
            let name = std::thread::current().name().unwrap().to_string();
            let out = Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg(&name)
                .env("GRAFT_ALLOW_LOOPBACK_WEBHOOKS", "1")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "child test failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        use std::net::TcpListener;
        let slow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_port = slow_listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = slow_listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                std::thread::sleep(Duration::from_millis(800));
            }
        });
        let fast_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fast_port = fast_listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = channel();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = fast_listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = done_tx.send(());
            }
        });
        let dispatcher = WebhookDispatcher::new();
        let event = test_event(1, "change.opened");
        dispatcher.enqueue(
            &[test_webhook(&format!("http://127.0.0.1:{slow_port}/slow"))],
            &event,
        );
        dispatcher.enqueue(
            &[test_webhook(&format!("http://127.0.0.1:{fast_port}/fast"))],
            &event,
        );
        assert!(
            done_rx.recv_timeout(Duration::from_millis(400)).is_ok(),
            "fast webhook must not be head-of-line blocked by a slow target"
        );
        assert_eq!(dispatcher.dropped_jobs(), 0);
        let slow = test_webhook(&format!("http://127.0.0.1:{slow_port}/slow"));
        for i in 0..300 {
            dispatcher.enqueue(
                std::slice::from_ref(&slow),
                &test_event(i + 2, "change.opened"),
            );
        }
        assert!(
            dispatcher.dropped_jobs() > 0,
            "full bounded queue must count dropped deliveries"
        );
    }

    #[test]
    fn sanitize_event_kind_strips_crlf_injection() {
        assert_eq!(
            sanitize_event_kind("safe.event\r\nX-Injected: yes"),
            "safe.eventX-Injected:yes"
        );
        assert_eq!(sanitize_event_kind("\r\n\t "), "event");
    }

    #[test]
    fn dispatcher_counts_delivered_and_failed_outcomes() {
        if std::env::var_os("GRAFT_ALLOW_LOOPBACK_WEBHOOKS").is_none() {
            let name = std::thread::current().name().unwrap().to_string();
            let out = Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg(&name)
                .env("GRAFT_ALLOW_LOOPBACK_WEBHOOKS", "1")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "child test failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        use std::net::TcpListener;
        let ok_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ok_port = ok_listener.local_addr().unwrap().port();
        let ok_srv = std::thread::spawn(move || {
            let (mut s, _) = ok_listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        });
        let err_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let err_port = err_listener.local_addr().unwrap().port();
        let err_srv = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut s, _) = err_listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        let dead_port = {
            let ln = TcpListener::bind("127.0.0.1:0").unwrap();
            ln.local_addr().unwrap().port()
        };
        let dispatcher = WebhookDispatcher::new();
        let event = test_event(42, "change.opened");
        dispatcher.enqueue(
            &[
                test_webhook(&format!("http://127.0.0.1:{ok_port}/ok")),
                test_webhook(&format!("http://127.0.0.1:{err_port}/err")),
                test_webhook(&format!("http://127.0.0.1:{dead_port}/dead")),
            ],
            &event,
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            let (delivered, failed, _) = dispatcher.stats();
            if delivered == 1 && failed == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(dispatcher.stats(), (1, 2, 0));
        assert_eq!(dispatcher.dropped_jobs(), 0);
        ok_srv.join().unwrap();
        err_srv.join().unwrap();
    }
}
