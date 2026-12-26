//! Event-type filtering, RFC 2104 HMAC-SHA256 signing, and bounded async
//! webhook delivery for Graft Control Plane (#22).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::time::Duration;

use graft_core::model::{Event, Timestamp};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::{CpError, CpResult};

/// Maximum webhooks registered per repository.
pub const MAX_WEBHOOKS_PER_REPO: usize = 16;
const MAX_WEBHOOK_URL_LEN: usize = 512;
const WEBHOOK_QUEUE_CAPACITY: usize = 256;
const WEBHOOK_IO_TIMEOUT: Duration = Duration::from_secs(5);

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

/// Validate a webhook URL fail-closed: only `http://` or `https://`, printable
/// ASCII, no userinfo (`@`), no control/whitespace chars, non-empty host.
pub fn validate_webhook_url(raw: &str) -> CpResult<ParsedWebhookUrl> {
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

/// Bounded asynchronous webhook delivery queue. Lazily spawns a single worker
/// thread on first enqueue so repositories without webhooks spawn no threads.
#[derive(Default)]
pub struct WebhookDispatcher {
    tx: OnceLock<SyncSender<WebhookJob>>,
}

impl WebhookDispatcher {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tx: OnceLock::new(),
        }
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
            let _ = std::thread::Builder::new()
                .name("graft-webhook-worker".into())
                .stack_size(1024 * 1024)
                .spawn(move || {
                    while let Ok(job) = rx.recv() {
                        deliver_with_retry(&job.target, &job.event);
                    }
                });
            tx
        });
        for target in matching {
            let _ = sender.try_send(WebhookJob {
                target,
                event: event.clone(),
            });
        }
    }
}

fn deliver_with_retry(target: &WebhookConfig, event: &Event) {
    let Ok(parsed) = validate_webhook_url(&target.url) else {
        return;
    };
    let Ok(body) = serde_json::to_vec(event) else {
        return;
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
                deliver_http(&parsed, event, &body, sig_header.as_deref()).is_ok()
            }
            WebhookScheme::Https {} => {
                deliver_https(&parsed, event, &body, sig_header.as_deref()).is_ok()
            }
        };
        if ok {
            return;
        }
        if let Some(&delay_ms) = RETRY_BACKOFF_MS.get(attempt) {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
    }
}

fn deliver_http(
    parsed: &ParsedWebhookUrl,
    event: &Event,
    body: &[u8],
    sig: Option<&str>,
) -> Result<(), ()> {
    let addr = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|_| ())?
        .next()
        .ok_or(())?;
    let mut stream = TcpStream::connect_timeout(&addr, WEBHOOK_IO_TIMEOUT).map_err(|_| ())?;
    let _ = stream.set_read_timeout(Some(WEBHOOK_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(WEBHOOK_IO_TIMEOUT));

    let safe_kind = sanitize_event_kind(&event.kind);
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
    stream.write_all(head.as_bytes()).map_err(|_| ())?;
    stream.write_all(body).map_err(|_| ())?;
    stream.flush().map_err(|_| ())?;

    let mut resp_buf = [0_u8; 256];
    let n = stream.read(&mut resp_buf).map_err(|_| ())?;
    let status_line = std::str::from_utf8(&resp_buf[..n])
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
        Ok(())
    } else {
        Err(())
    }
}

fn deliver_https(
    parsed: &ParsedWebhookUrl,
    event: &Event,
    body: &[u8],
    sig: Option<&str>,
) -> Result<(), ()> {
    let safe_kind = sanitize_event_kind(&event.kind);
    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS",
        "--proto",
        "=https",
        "--max-time",
        "5",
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
        assert!(validate_webhook_url("http://127.0.0.1:9000/hook").is_ok());
        assert!(validate_webhook_url("https://example.com/webhooks/graft").is_ok());
        let v6 = validate_webhook_url("http://[::1]/hook").unwrap();
        assert_eq!(v6.host_header, "[::1]");
        let v6p = validate_webhook_url("http://[::1]:8080/hook").unwrap();
        assert_eq!(v6p.host_header, "[::1]:8080");
        assert!(validate_webhook_url("http://127.0.0.1:9000/hook#frag").is_err());
        assert!(validate_webhook_url("http://example.com#frag").is_err());
        assert!(validate_webhook_url("ftp://example.com/hook").is_err());
        assert!(validate_webhook_url("http://user:pass@example.com/hook").is_err());
        assert!(validate_webhook_url("http://example.com/hook\r\nX: y").is_err());
    }

    #[test]
    fn sanitize_event_kind_strips_crlf_injection() {
        assert_eq!(
            sanitize_event_kind("safe.event\r\nX-Injected: yes"),
            "safe.eventX-Injected:yes"
        );
        assert_eq!(sanitize_event_kind("\r\n\t "), "event");
    }
}
