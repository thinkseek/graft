//! Event-type filtering, RFC 2104 HMAC-SHA256 signing, and bounded async
//! webhook delivery for Graft Control Plane (#22).

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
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

/// True when `ip` is loopback or an IPv4-mapped loopback address.
#[must_use]
pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6 == Ipv6Addr::LOCALHOST || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Closed SSRF denylist for webhook destinations: loopback, RFC1918 private,
/// link-local/metadata, CGNAT, multicast, unspecified, reserved, and
/// IPv4-mapped IPv6 forms of any forbidden IPv4 address.
#[must_use]
pub fn is_forbidden_webhook_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_webhook_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_webhook_ipv4(mapped);
            }
            let segs = v6.segments();
            let is_unspecified = v6 == Ipv6Addr::UNSPECIFIED;
            let is_loopback = v6 == Ipv6Addr::LOCALHOST;
            let is_unique_local = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_multicast = (segs[0] & 0xff00) == 0xff00;
            // Deprecated site-local fec0::/10.
            let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
            // NAT64 well-known prefix 64:ff9b::/96 and RFC 8215 local-use
            // prefix 64:ff9b:1::/48.
            let is_nat64 =
                segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6].iter().all(|s| *s == 0);
            let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
            // IPv4-translated ::ffff:0:a.b.c.d (::ffff:0:0/96).
            let is_v4_translated = segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0;
            // 6to4 2002::/16 and Teredo 2001::/32 transition prefixes.
            let is_6to4 = segs[0] == 0x2002;
            let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
            // IPv4-compatible ::a.b.c.d (deprecated but still routable on some stacks).
            let is_compat_v4 =
                segs[0..6] == [0, 0, 0, 0, 0, 0] && !segs[6..8].iter().all(|s| *s == 0);
            is_unspecified
                || is_loopback
                || is_unique_local
                || is_link_local
                || is_multicast
                || is_site_local
                || is_nat64
                || is_nat64_local
                || is_v4_translated
                || is_6to4
                || is_teredo
                || (is_compat_v4
                    && is_forbidden_webhook_ipv4(Ipv4Addr::new(
                        (segs[6] >> 8) as u8,
                        segs[6] as u8,
                        (segs[7] >> 8) as u8,
                        segs[7] as u8,
                    )))
        }
    }
}

fn is_forbidden_webhook_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || o[0] == 0
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || o[0] >= 240
}

fn host_is_loopback_literal(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost")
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
fn resolve_webhook_addrs(parsed: &ParsedWebhookUrl) -> Result<Vec<SocketAddr>, ()> {
    let allow_loopback = loopback_webhooks_allowed();
    let addrs: Vec<SocketAddr> = if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, parsed.port)]
    } else {
        if host_is_loopback_literal(&parsed.host) && !allow_loopback {
            return Err(());
        }
        (parsed.host.as_str(), parsed.port)
            .to_socket_addrs()
            .map_err(|_| ())?
            .collect()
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
    let Ok(addrs) = resolve_webhook_addrs(&parsed) else {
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
                deliver_http(&parsed, &addrs, event, &body, sig_header.as_deref()).is_ok()
            }
            WebhookScheme::Https {} => {
                deliver_https(&parsed, &addrs, event, &body, sig_header.as_deref()).is_ok()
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
    addrs: &[SocketAddr],
    event: &Event,
    body: &[u8],
    sig: Option<&str>,
) -> Result<(), ()> {
    let addr = *addrs.first().ok_or(())?;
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
    addrs: &[SocketAddr],
    event: &Event,
    body: &[u8],
    sig: Option<&str>,
) -> Result<(), ()> {
    let pinned = *addrs.first().ok_or(())?;
    let safe_kind = sanitize_event_kind(&event.kind);
    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS",
        "--proto",
        "=https",
        "--noproxy",
        "*",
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
    if parsed.host.parse::<IpAddr>().is_err() {
        let pin_ip = if pinned.is_ipv6() {
            format!("[{}]", pinned.ip())
        } else {
            pinned.ip().to_string()
        };
        cmd.args([
            "--resolve",
            &format!("{}:{}:{pin_ip}", parsed.host, parsed.port),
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

    #[test]
    fn sanitize_event_kind_strips_crlf_injection() {
        assert_eq!(
            sanitize_event_kind("safe.event\r\nX-Injected: yes"),
            "safe.eventX-Injected:yes"
        );
        assert_eq!(sanitize_event_kind("\r\n\t "), "event");
    }
}
