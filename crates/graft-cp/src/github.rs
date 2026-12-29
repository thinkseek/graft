//! GitHub Shadow Sync REST helpers.
//!
//! Rust port of the GitHub PR pagination / ETag machinery in
//! `controlplane.go`. The only subprocess used is `gh api -i` (the same
//! allowed command as Go). A minimal `std::net` HTTP/1.1 client supports
//! plain `http://` API bases (used by local fake-GitHub benchmark servers);
//! real HTTPS is reached through the `gh` CLI so the crate needs no TLS
//! dependency beyond the allowed set.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::process::Command;
use std::time::{Duration, Instant};

use serde::Deserialize;

use graft_core::model::{
    Timestamp, host_is_loopback_literal, is_forbidden_ip, normalize_authority,
};
use graft_core::process::{MAX_TIMEOUT_SECS, parse_timeout_secs, run_command_with_timeout};
use graft_core::text::find_subslice;

use crate::error::{CpError, CpResult};

/// One open pull request as returned by the GitHub REST API.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct GithubPR {
    pub number: i64,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default, rename = "html_url")]
    pub html_url: String,
    #[serde(default)]
    pub updated_at: Timestamp,
    #[serde(default)]
    pub user: GithubUser,
    #[serde(default)]
    pub head: GithubRef,
    #[serde(default)]
    pub base: GithubRef,
    #[serde(default)]
    pub merged_at: Option<String>,
    #[serde(default)]
    pub merge_commit_sha: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct GithubUser {
    #[serde(default)]
    pub login: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct GithubRef {
    #[serde(default, rename = "ref")]
    pub ref_name: String,
    #[serde(default)]
    pub sha: String,
}

/// A parsed raw HTTP response (status + selected headers + body).
#[derive(Debug, Clone)]
pub struct RawHttpResponse {
    pub status: u16,
    pub etag: String,
    pub link: String,
    pub body: Vec<u8>,
}

/// Parse `owner/repo` out of common GitHub remote URL forms.
#[must_use]
pub fn parse_github_repo(raw_url: &str) -> Option<(String, String)> {
    let u = raw_url.trim().trim_end_matches(".git").trim();
    for prefix in [
        "https://github.com/",
        "http://github.com/",
        "git@github.com:",
    ] {
        if let Some(rest) = u.strip_prefix(prefix) {
            let parts: Vec<&str> = rest.trim_matches('/').split('/').collect();
            if parts.len() == 2
                && !parts[0].is_empty()
                && !parts[1].is_empty()
                && graft_core::model::is_valid_github_repo_slug(&format!(
                    "{}/{}",
                    parts[0], parts[1]
                ))
            {
                return Some((parts[0].to_string(), parts[1].to_string()));
            }
        }
    }
    None
}

/// Extract the `rel="next"` URL from a GitHub `Link` header.
#[must_use]
pub fn parse_next_link(link_header: &str) -> String {
    for part in link_header.split(',') {
        let part = part.trim();
        if !part.contains("rel=\"next\"") {
            continue;
        }
        if let Some(start) = part.find('<')
            && let Some(rel) = part[start + 1..].find('>')
        {
            return part[start + 1..start + 1 + rel].to_string();
        }
    }
    String::new()
}

/// Parse the combined output of `gh api -i`, which may carry leading hint
/// lines before the status line.
#[must_use]
pub fn parse_raw_http_response(raw: &[u8]) -> Option<RawHttpResponse> {
    let idx = raw.windows(4).position(|w| w == b"HTTP")?;
    let raw = &raw[idx..];
    let sep = b"\r\n\r\n";
    let (hdr_raw, body) = if let Some(split) = find_subslice(raw, sep) {
        (&raw[..split], &raw[split + sep.len()..])
    } else {
        let sep2 = b"\n\n";
        let split = find_subslice(raw, sep2)?;
        (&raw[..split], &raw[split + sep2.len()..])
    };
    let hdr_text = String::from_utf8_lossy(hdr_raw).replace("\r\n", "\n");
    let mut lines = hdr_text.split('\n');
    let status_line = lines.next()?;
    let fields: Vec<&str> = status_line.split_whitespace().collect();
    if fields.len() < 2 {
        return None;
    }
    let status: u16 = fields[1].parse().ok()?;
    let mut etag = String::new();
    let mut link = String::new();
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "etag" => etag = v.trim().to_string(),
            "link" => link = v.trim().to_string(),
            _ => {}
        }
    }
    Some(RawHttpResponse {
        status,
        etag,
        link,
        body: body.to_vec(),
    })
}

/// Default wall-clock limit for a single `gh api` invocation.
const DEFAULT_GH_TIMEOUT_SECS: u64 = 30;
/// Total connect timeout budget for the in-process `http://` client (seconds).
const HTTP_CONNECT_TIMEOUT_SECS: u64 = 10;
/// Read/write socket timeout for the in-process `http://` client (seconds).
const HTTP_IO_TIMEOUT_SECS: u64 = 30;

fn gh_timeout() -> Duration {
    let raw = std::env::var("GRAFT_GH_TIMEOUT_SECS").ok();
    Duration::from_secs(parse_timeout_secs(
        raw.as_deref(),
        DEFAULT_GH_TIMEOUT_SECS,
        MAX_TIMEOUT_SECS,
    ))
}

/// Fetch one page through the `gh api -i` subprocess.
pub fn fetch_via_gh(endpoint: &str, if_none_match: &str) -> CpResult<RawHttpResponse> {
    let mut cmd = Command::new("gh");
    cmd.arg("api").arg("-i");
    if !if_none_match.is_empty() {
        cmd.arg("-H").arg(format!("If-None-Match: {if_none_match}"));
    }
    cmd.arg(endpoint);
    let out = run_command_with_timeout(cmd, None, gh_timeout(), "gh")
        .map_err(|e| CpError::Upstream(format!("gh api {endpoint}: {e}")))?;
    let mut combined = out.stdout.clone();
    combined.extend_from_slice(&out.stderr);
    match parse_raw_http_response(&combined) {
        Some(resp) => Ok(resp),
        None if !out.status.success() => Err(CpError::Upstream(format!(
            "gh api {endpoint}: {}",
            String::from_utf8_lossy(&combined).trim()
        ))),
        None => Err(CpError::Upstream(format!(
            "gh api {endpoint}: unparseable HTTP response"
        ))),
    }
}

fn http_base_allows_local_opt_in() -> bool {
    std::env::var("GRAFT_ALLOW_LOCAL_UPSTREAM")
        .ok()
        .is_some_and(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

/// Reject SSRF destinations for plaintext `http://` GitHub API bases. Loopback
/// destinations require explicit `GRAFT_ALLOW_LOCAL_UPSTREAM=1` opt-in.
fn check_http_ssrf_with_opt_in(
    parsed: &ParsedUrl,
    addrs: &[SocketAddr],
    allow_local: bool,
) -> CpResult<()> {
    for addr in addrs {
        let ip = addr.ip();
        if is_forbidden_ip(ip) && !(ip.is_loopback() && allow_local) {
            return Err(CpError::Upstream(format!(
                "github api base {} destination {ip} is blocked by SSRF policy",
                parsed.host
            )));
        }
    }
    Ok(())
}

/// Only loopback plaintext HTTP bases with explicit opt-in may receive a
/// GitHub bearer token; non-loopback and non-opt-in `http://` URLs never
/// carry `GITHUB_TOKEN`/`GH_TOKEN`.
fn may_send_http_token_with_opt_in(parsed: &ParsedUrl, token: &str, allow_local: bool) -> bool {
    if token.is_empty() || !allow_local {
        return false;
    }
    parsed
        .host
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
        || host_is_loopback_literal(&parsed.host)
}

fn may_send_http_token(parsed: &ParsedUrl, token: &str) -> bool {
    may_send_http_token_with_opt_in(parsed, token, http_base_allows_local_opt_in())
}

/// Open an HTTP/1.1 TCP connection with a shared connect budget and I/O timeouts.
fn connect_http_with_opt_in(
    url: &str,
    parsed: &ParsedUrl,
    allow_local: bool,
) -> CpResult<TcpStream> {
    let addrs: Vec<SocketAddr> = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|e| CpError::Upstream(format!("resolve {url}: {e}")))?
        .collect();
    check_http_ssrf_with_opt_in(parsed, &addrs, allow_local)?;
    let connect_deadline = Instant::now() + Duration::from_secs(HTTP_CONNECT_TIMEOUT_SECS);
    let mut last_err: Option<std::io::Error> = None;
    for addr in addrs {
        let remaining = connect_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            last_err = Some(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connect timeout budget exhausted",
            ));
            break;
        }
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(stream) => {
                let io_timeout = Some(Duration::from_secs(HTTP_IO_TIMEOUT_SECS));
                let _ = stream.set_read_timeout(io_timeout);
                let _ = stream.set_write_timeout(io_timeout);
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(CpError::Upstream(format!(
        "connect {url}: {}",
        last_err.map_or_else(|| "no addresses resolved".to_string(), |e| e.to_string())
    )))
}

fn connect_http(url: &str, parsed: &ParsedUrl) -> CpResult<TcpStream> {
    connect_http_with_opt_in(url, parsed, http_base_allows_local_opt_in())
}

const MAX_GH_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_GH_HEADER_LINE_BYTES: usize = 16 * 1024;
const MAX_GH_HEADER_COUNT: usize = 128;

/// Read one LF-terminated line with a hard byte cap so a hostile or broken
/// upstream cannot allocate an unbounded header/status line. Delegates the
/// bounded read to `graft_core::http_body` and maps errors to the upstream
/// error surface with the caller's label.
fn read_bounded_line<R: std::io::BufRead>(
    reader: &mut R,
    cap: usize,
    label: &str,
) -> CpResult<Option<String>> {
    use graft_core::http_body::{BoundedLineErr, read_bounded_line as read_line_bounded};
    match read_line_bounded(reader, cap) {
        Ok(line) => Ok(line),
        Err(BoundedLineErr::TooLong {}) => Err(CpError::Upstream(format!(
            "{label} line exceeds {cap} byte limit"
        ))),
        Err(BoundedLineErr::Io(err)) => Err(CpError::Upstream(format!("read {label}: {err}"))),
    }
}

fn read_body_bounded<R: std::io::BufRead>(
    reader: &mut R,
    chunked: bool,
    content_length: Option<usize>,
) -> CpResult<Vec<u8>> {
    if chunked {
        return read_chunked_body(reader);
    }
    if let Some(len) = content_length {
        if len > MAX_GH_RESPONSE_BYTES {
            return Err(CpError::Upstream("github response too large".into()));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| CpError::Upstream(format!("read body: {e}")))?;
        return Ok(buf);
    }
    let mut buf = Vec::new();
    let mut limited = reader.by_ref().take((MAX_GH_RESPONSE_BYTES + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| CpError::Upstream(format!("read body: {e}")))?;
    if buf.len() > MAX_GH_RESPONSE_BYTES {
        return Err(CpError::Upstream("github response too large".into()));
    }
    Ok(buf)
}

/// Minimal blocking HTTP/1.1 GET for `http://` URLs (local mock servers and
/// LAN relays). Returns the parsed status/headers/body.
pub fn fetch_via_http(
    url: &str,
    if_none_match: &str,
    auth_token: &str,
) -> CpResult<RawHttpResponse> {
    fetch_via_http_with_opt_in(
        url,
        if_none_match,
        auth_token,
        http_base_allows_local_opt_in(),
    )
}

fn fetch_via_http_with_opt_in(
    url: &str,
    if_none_match: &str,
    auth_token: &str,
    allow_local: bool,
) -> CpResult<RawHttpResponse> {
    let parsed = parse_http_url(url)?;
    let mut stream = connect_http_with_opt_in(url, &parsed, allow_local)?;

    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/vnd.github+json\r\nConnection: close\r\n",
        parsed.request_target, parsed.host_header
    );
    if !if_none_match.is_empty() {
        req.push_str(&format!("If-None-Match: {if_none_match}\r\n"));
    }
    if may_send_http_token_with_opt_in(&parsed, auth_token, allow_local) {
        req.push_str(&format!("Authorization: Bearer {auth_token}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| CpError::Upstream(format!("write request: {e}")))?;

    // Read the status + header block line by line, then the body according to
    // Content-Length / chunked encoding. This returns as soon as the body is
    // complete instead of waiting for the server to close the connection.
    let mut reader = std::io::BufReader::new(stream);
    let status_line = read_bounded_line(&mut reader, MAX_GH_HEADER_LINE_BYTES, "status")?
        .ok_or_else(|| CpError::Upstream("malformed status line".into()))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| CpError::Upstream("malformed status line".into()))?;
    let mut etag = String::new();
    let mut link = String::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut header_count = 0usize;
    let mut header_bytes = status_line.len();
    while let Some(line) = read_bounded_line(&mut reader, MAX_GH_HEADER_LINE_BYTES, "header")? {
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        header_bytes = header_bytes.saturating_add(line.len());
        if header_count > MAX_GH_HEADER_COUNT || header_bytes > MAX_GH_HEADER_LINE_BYTES * 8 {
            return Err(CpError::Upstream(
                "github response headers too large".into(),
            ));
        }
        if let Some((k, v)) = line.trim_end_matches(['\r', '\n']).split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "etag" => etag = v.trim().to_string(),
                "link" => link = v.trim().to_string(),
                "content-length" => content_length = v.trim().parse().ok(),
                "transfer-encoding" if v.to_ascii_lowercase().contains("chunked") => {
                    chunked = true;
                }
                _ => {}
            }
        }
    }

    let body = read_body_bounded(&mut reader, chunked, content_length)?;

    Ok(RawHttpResponse {
        status,
        etag,
        link,
        body,
    })
}

fn read_chunked_body<R: std::io::BufRead>(reader: &mut R) -> CpResult<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let size_line = read_bounded_line(reader, MAX_GH_HEADER_LINE_BYTES, "chunk size")?
            .ok_or_else(|| CpError::Upstream("chunked: missing size".into()))?;
        let size_str = size_line.trim().split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|e| CpError::Upstream(format!("bad chunk size: {e}")))?;
        if size == 0 {
            break;
        }
        if size > MAX_GH_RESPONSE_BYTES.saturating_sub(out.len()) {
            return Err(CpError::Upstream("github response too large".into()));
        }
        let mut chunk = vec![0u8; size];
        reader
            .read_exact(&mut chunk)
            .map_err(|e| CpError::Upstream(format!("chunk data: {e}")))?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf);
    }
    Ok(out)
}

struct ParsedUrl {
    host: String,
    port: u16,
    host_header: String,
    request_target: String,
}

fn parse_http_authority(authority: &str) -> CpResult<(String, u16)> {
    let invalid = || CpError::Upstream(format!("invalid github api authority {authority:?}"));
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid());
    }
    let (host, port_raw) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or_else(invalid)?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid());
        }
        let port = match tail {
            "" => None,
            _ => Some(tail.strip_prefix(':').ok_or_else(invalid)?),
        };
        (host, port)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(invalid());
        }
        match authority.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, Some(p)),
            Some(_) => return Err(invalid()),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err(invalid());
    }
    let port = match port_raw {
        None => 80,
        Some(raw) => raw.parse::<u16>().map_err(|_| invalid())?,
    };
    Ok((host.to_string(), port))
}

fn parse_http_url(url: &str) -> CpResult<ParsedUrl> {
    let Some(rest) = url.strip_prefix("http://") else {
        return Err(CpError::Upstream(format!(
            "only http:// bases are supported in-process; use gh for https: {url}"
        )));
    };
    if url
        .bytes()
        .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
    {
        return Err(CpError::Upstream(format!(
            "invalid http:// base url: {url}"
        )));
    }
    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let (host, port) = parse_http_authority(authority)?;
    let host_part = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if port == 80 {
        host_part
    } else {
        format!("{host_part}:{port}")
    };
    let path = match tail.split('#').next().unwrap_or("") {
        "" => "/".to_string(),
        p if p.starts_with('/') => p.to_string(),
        p => format!("/{p}"),
    };
    Ok(ParsedUrl {
        host,
        port,
        host_header,
        request_target: path,
    })
}

/// First non-empty of `GH_TOKEN` / `GITHUB_TOKEN`.
#[must_use]
pub fn github_token() -> String {
    std::env::var("GH_TOKEN")
        .or_else(|_| std::env::var("GITHUB_TOKEN"))
        .unwrap_or_default()
}

/// Parameters for [`upsert_pull_request`]. Bundled because the workspace
/// lints `too_many_arguments` as deny and the ADT gate forbids allow attributes.
#[derive(Debug, Clone)]
pub struct UpsertPrRequest<'a> {
    /// Empty means "use `gh api` / the global GitHub base"; an `http://` URL
    /// drives the in-process stdlib client (mock servers / LAN proxies).
    pub api_base: &'a str,
    pub auth_token: &'a str,
    pub owner: &'a str,
    pub repo: &'a str,
    pub head_branch: &'a str,
    pub base_branch: &'a str,
    pub title: &'a str,
    pub body: &'a str,
}

/// Create a PR or update the existing open PR for `head={owner}:{head_branch}`
/// + `base={base_branch}` (#34 idempotent PR sync).
///
/// Works against plain `http://` API bases via the stdlib client (tests/LAN)
/// and real GitHub through `gh api -X POST/PATCH`.
pub fn upsert_pull_request(req: &UpsertPrRequest<'_>) -> CpResult<GithubPR> {
    let slug = format!("{}/{}", req.owner, req.repo);
    if !graft_core::model::is_valid_github_repo_slug(&slug) {
        return Err(CpError::invalid(format!(
            "invalid github owner/repo slug {slug:?}"
        )));
    }
    let base = req.api_base.trim_end_matches('/');
    let list_path = format!(
        "repos/{}/{}/pulls?head={}:{}&base={}&state=open",
        req.owner,
        req.repo,
        req.owner,
        percent_encode_query_component(req.head_branch),
        percent_encode_query_component(req.base_branch)
    );

    let list_resp = if base.starts_with("http://") {
        let url = format!("{base}/{list_path}");
        http_request_json("GET", &url, req.auth_token, &[])?
    } else {
        fetch_via_gh(&list_path, "")?
    };
    if !(200..300).contains(&list_resp.status) {
        return Err(CpError::Upstream(format!(
            "list open PRs HTTP {}: {}",
            list_resp.status,
            String::from_utf8_lossy(&list_resp.body).trim()
        )));
    }
    let open: Vec<serde_json::Value> = serde_json::from_slice(&list_resp.body)
        .map_err(|e| CpError::Upstream(format!("decode PR list: {e}")))?;

    let pr_payload = serde_json::json!({"title": req.title, "body": req.body});
    if let Some(existing) = open.first() {
        let number = existing
            .get("number")
            .and_then(serde_json::Value::as_i64)
            .ok_or_else(|| CpError::Upstream("existing PR missing number".into()))?;
        let patch_path = format!("repos/{}/{}/pulls/{number}", req.owner, req.repo);
        let resp = if base.starts_with("http://") {
            let url = format!("{base}/{patch_path}");
            let body = serde_json::to_vec(&pr_payload)?;
            http_request_json("PATCH", &url, req.auth_token, &body)?
        } else {
            mutate_via_gh(
                "PATCH",
                &patch_path,
                &[("title", req.title), ("body", req.body)],
            )?
        };
        if !(200..300).contains(&resp.status) {
            return Err(CpError::Upstream(format!(
                "PATCH PR #{number} HTTP {}: {}",
                resp.status,
                String::from_utf8_lossy(&resp.body).trim()
            )));
        }
        return parse_pr(&resp.body, number);
    }

    let create_path = format!("repos/{}/{}/pulls", req.owner, req.repo);
    let create_payload = serde_json::json!({
        "title": req.title,
        "head": req.head_branch,
        "base": req.base_branch,
        "body": req.body,
    });
    let resp = if base.starts_with("http://") {
        let url = format!("{base}/{create_path}");
        let body = serde_json::to_vec(&create_payload)?;
        http_request_json("POST", &url, req.auth_token, &body)?
    } else {
        mutate_via_gh(
            "POST",
            &create_path,
            &[
                ("title", req.title),
                ("head", req.head_branch),
                ("base", req.base_branch),
                ("body", req.body),
            ],
        )?
    };
    if !(200..300).contains(&resp.status) {
        return Err(CpError::Upstream(format!(
            "create PR HTTP {}: {}",
            resp.status,
            String::from_utf8_lossy(&resp.body).trim()
        )));
    }
    let pr: GithubPR = serde_json::from_slice(&resp.body)
        .map_err(|e| CpError::Upstream(format!("decode created PR: {e}")))?;
    Ok(pr)
}

/// Percent-encode a GitHub query-string component, preserving RFC 3986
/// unreserved characters only.
fn percent_encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'.' | b'_' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Git object IDs accepted by GitHub commit endpoints (SHA-1 or SHA-256).
fn is_valid_commit_sha(raw: &str) -> bool {
    (raw.len() == 40 || raw.len() == 64) && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_pr(body: &[u8], number: i64) -> CpResult<GithubPR> {
    match serde_json::from_slice::<GithubPR>(body) {
        Ok(pr) => Ok(pr),
        Err(_) => Ok(GithubPR {
            number,
            ..GithubPR::default()
        }),
    }
}

/// Minimal blocking HTTP/1.1 JSON request for `http://` bases (any method).
/// Mirrors [`fetch_via_http`]'s framing but supports a request body.
pub fn http_request_json(
    method: &str,
    url: &str,
    auth_token: &str,
    body: &[u8],
) -> CpResult<RawHttpResponse> {
    let parsed = parse_http_url(url)?;
    let mut stream = connect_http(url, &parsed)?;

    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nAccept: application/vnd.github+json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        parsed.request_target,
        parsed.host_header,
        body.len()
    );
    if may_send_http_token(&parsed, auth_token) {
        req.push_str(&format!("Authorization: Bearer {auth_token}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.write_all(body))
        .map_err(|e| CpError::Upstream(format!("write request: {e}")))?;

    let mut reader = std::io::BufReader::new(stream);
    let status_line = read_bounded_line(&mut reader, MAX_GH_HEADER_LINE_BYTES, "status")?
        .ok_or_else(|| CpError::Upstream("malformed status line".into()))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| CpError::Upstream("malformed status line".into()))?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut header_count = 0usize;
    let mut header_bytes = status_line.len();
    while let Some(line) = read_bounded_line(&mut reader, MAX_GH_HEADER_LINE_BYTES, "header")? {
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        header_bytes = header_bytes.saturating_add(line.len());
        if header_count > MAX_GH_HEADER_COUNT || header_bytes > MAX_GH_HEADER_LINE_BYTES * 8 {
            return Err(CpError::Upstream(
                "github response headers too large".into(),
            ));
        }
        if let Some((k, v)) = line.trim_end_matches(['\r', '\n']).split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => content_length = v.trim().parse().ok(),
                "transfer-encoding" if v.to_ascii_lowercase().contains("chunked") => {
                    chunked = true;
                }
                _ => {}
            }
        }
    }
    let resp_body = read_body_bounded(&mut reader, chunked, content_length)?;
    Ok(RawHttpResponse {
        status,
        etag: String::new(),
        link: String::new(),
        body: resp_body,
    })
}

/// Validate a pagination `Link` URL/path and anchor it to the configured API
/// origin before any auth header (`Authorization: Bearer ...` or `gh api`
/// credentials) is attached to the follow-up request.
pub fn validate_github_next_link(
    base_url: &str,
    next_path: &str,
    use_gh: bool,
) -> CpResult<String> {
    let link = next_path.trim();
    if link.is_empty() {
        return Ok(String::new());
    }
    if link.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CpError::Upstream(
            "github pagination link contains whitespace or control characters".into(),
        ));
    }
    let effective_base = if base_url.trim().is_empty() {
        "https://api.github.com"
    } else {
        base_url.trim().trim_end_matches('/')
    };
    let Some(allowed_origin) = origin_of_url(effective_base) else {
        return Err(CpError::Upstream(format!(
            "invalid configured github api base {base_url:?}"
        )));
    };
    if link.contains("://") {
        let Some(link_origin) = origin_of_url(link) else {
            return Err(CpError::Upstream(format!(
                "invalid github pagination link {link:?}"
            )));
        };
        if link_origin != allowed_origin {
            return Err(CpError::Upstream(format!(
                "github pagination link {link:?} leaves configured api origin {allowed_origin}"
            )));
        }
        return Ok(link.to_string());
    }
    if link.starts_with("//") {
        return Err(CpError::Upstream(
            "github pagination link must not be protocol-relative".into(),
        ));
    }
    if use_gh {
        return Ok(link.to_string());
    }
    Ok(format!(
        "{}/{}",
        effective_base.trim_end_matches('/'),
        link.trim_start_matches('/')
    ))
}

fn origin_of_url(url: &str) -> Option<String> {
    let (scheme_raw, rest) = url.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }
    let default_port = if scheme == "http" { "80" } else { "443" };
    let authority = normalize_authority(authority, default_port)?;
    Some(format!("{scheme}://{authority}"))
}

/// One individual status entry from GitHub Combined Commit Status.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CommitStatusEntry {
    #[serde(default)]
    pub context: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub description: String,
}

/// Combined status response from `GET /repos/{owner}/{repo}/commits/{sha}/status`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CombinedCommitStatus {
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub total_count: i64,
    #[serde(default)]
    pub statuses: Vec<CommitStatusEntry>,
}

/// Fetch GitHub combined commit status for `sha` on `owner/repo`. Returns
/// `Ok(None)` when the endpoint returns 404 or no statuses have been posted.
pub fn fetch_combined_commit_status(
    api_base: &str,
    owner: &str,
    repo: &str,
    sha: &str,
) -> CpResult<Option<CombinedCommitStatus>> {
    if !graft_core::model::is_valid_github_repo_slug(&format!("{owner}/{repo}")) {
        return Err(CpError::invalid(format!(
            "invalid github owner/repo slug {owner}/{repo:?}"
        )));
    }
    let sha = sha.trim();
    if !is_valid_commit_sha(sha) {
        return Err(CpError::invalid(format!(
            "invalid commit sha {sha:?}: must be a 40- or 64-character hex OID"
        )));
    }
    let endpoint = format!("repos/{owner}/{repo}/commits/{sha}/status");
    let resp = if api_base.trim().is_empty() {
        fetch_via_gh(&endpoint, "")?
    } else {
        let url = format!("{}/{}", api_base.trim_end_matches('/'), endpoint);
        let token = std::env::var("GITHUB_TOKEN").unwrap_or_default();
        fetch_via_http(&url, "", &token)?
    };
    if resp.status == 404 {
        return Ok(None);
    }
    if resp.status != 200 {
        return Err(CpError::Upstream(format!(
            "github commit status {owner}/{repo}@{sha} HTTP {}",
            resp.status
        )));
    }
    let parsed: CombinedCommitStatus = serde_json::from_slice(&resp.body)
        .map_err(|e| CpError::Upstream(format!("parse github commit status: {e}")))?;
    Ok(Some(parsed))
}

/// Mutating GitHub call through `gh api` (real HTTPS GitHub). Fields are
/// passed as `-f key=value` string fields; `gh` builds the JSON body.
fn mutate_via_gh(
    method: &str,
    endpoint: &str,
    fields: &[(&str, &str)],
) -> CpResult<RawHttpResponse> {
    let mut cmd = Command::new("gh");
    cmd.arg("api").arg("-i").arg("-X").arg(method).arg(endpoint);
    for (k, v) in fields {
        cmd.arg("-f").arg(format!("{k}={v}"));
    }
    let out = run_command_with_timeout(cmd, None, gh_timeout(), "gh")
        .map_err(|e| CpError::Upstream(format!("gh api {endpoint}: {e}")))?;
    let mut combined = out.stdout.clone();
    combined.extend_from_slice(&out.stderr);
    match parse_raw_http_response(&combined) {
        Some(resp) => Ok(resp),
        None if !out.status.success() => Err(CpError::Upstream(format!(
            "gh api {endpoint}: {}",
            String::from_utf8_lossy(&combined).trim()
        ))),
        None => Err(CpError::Upstream(format!(
            "gh api {endpoint}: unparseable HTTP response"
        ))),
    }
}

#[cfg(test)]
pub(crate) fn test_require_local_upstream_opt_in() -> bool {
    if http_base_allows_local_opt_in() {
        return true;
    }
    let name = std::thread::current().name().map(str::to_string);
    let (Some(name), Ok(exe)) = (name, std::env::current_exe()) else {
        return true;
    };
    let out = Command::new(exe)
        .arg("--exact")
        .arg(&name)
        .env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")
        .output();
    match out {
        Ok(out) => {
            assert!(
                out.status.success(),
                "child test {name} failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            false
        }
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_github_remotes() {
        assert_eq!(
            parse_github_repo("https://github.com/nwverse/persona.git"),
            Some(("nwverse".into(), "persona".into()))
        );
        assert_eq!(
            parse_github_repo("git@github.com:o/r"),
            Some(("o".into(), "r".into()))
        );
        assert!(parse_github_repo("https://gitlab.com/o/r").is_none());
        // Path/query injection and traversal must not parse as a valid slug.
        for bad in [
            "https://github.com/o/r?x=1",
            "https://github.com/o/r#frag",
            "https://github.com/../r",
            "https://github.com/o/..",
            "https://github.com/o/r/extra",
            "git@github.com:o/r?x=1",
        ] {
            assert!(
                parse_github_repo(bad).is_none(),
                "injection URL must be rejected: {bad}"
            );
        }
    }

    #[test]
    fn fetch_combined_commit_status_rejects_invalid_owner_or_repo() {
        for (owner, repo) in [
            ("o", "r?x=1"),
            ("o?x=1", "r"),
            ("..", "r"),
            ("o", ".."),
            ("o", "a/b"),
        ] {
            let err = fetch_combined_commit_status("http://127.0.0.1:1", owner, repo, "abc")
                .expect_err("invalid slug must be rejected before any request");
            assert!(err.to_string().contains("invalid github"), "{err}");
        }
        for bad_sha in [
            "",
            "abc",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            "0123456789abcdef0123456789abcdef01234567/status",
            "../../../../etc/passwd",
        ] {
            let err = fetch_combined_commit_status("http://127.0.0.1:1", "o", "r", bad_sha)
                .expect_err("invalid sha must be rejected before any request");
            assert!(err.to_string().contains("invalid commit sha"), "{err}");
        }
    }

    #[test]
    fn pr_query_percent_encodes_branch_names() {
        assert_eq!(
            percent_encode_query_component("feat/a b#1?x"),
            "feat%2Fa%20b%231%3Fx"
        );
        assert_eq!(
            percent_encode_query_component("release-1.2_x~y"),
            "release-1.2_x~y"
        );
        assert!(is_valid_commit_sha(&"a".repeat(40)));
        assert!(is_valid_commit_sha(&"0123456789abcdef".repeat(4)));
        assert!(!is_valid_commit_sha("abc"));
        assert!(!is_valid_commit_sha(&"g".repeat(40)));
    }

    #[test]
    fn upsert_pull_request_rejects_invalid_owner_repo_slugs() {
        for (owner, repo) in [
            ("", "r"),
            ("o", ""),
            ("o", "a/b"),
            ("o", ".."),
            ("o", "a b"),
        ] {
            let err = upsert_pull_request(&UpsertPrRequest {
                api_base: "http://127.0.0.1:1",
                auth_token: "",
                owner,
                repo,
                head_branch: "head",
                base_branch: "main",
                title: "t",
                body: "b",
            })
            .expect_err("invalid slug must be rejected before any network call");
            assert!(matches!(err, CpError::Invalid(_)), "{err:?}");
        }
    }

    #[test]
    fn parses_next_link() {
        let link = r#"<https://api.github.com/repos/o/r/pulls?page=2>; rel="next", <https://api.github.com/repos/o/r/pulls?page=9>; rel="last""#;
        assert_eq!(
            parse_next_link(link),
            "https://api.github.com/repos/o/r/pulls?page=2"
        );
        assert_eq!(parse_next_link(""), "");
    }

    #[test]
    fn validates_next_link_stays_on_configured_origin() {
        let base = "http://127.0.0.1:8080";
        assert_eq!(
            validate_github_next_link(base, "/repos/o/r/pulls?page=2", false).unwrap(),
            "http://127.0.0.1:8080/repos/o/r/pulls?page=2"
        );
        assert_eq!(
            validate_github_next_link(base, "http://127.0.0.1:8080/repos/o/r/pulls?page=2", false)
                .unwrap(),
            "http://127.0.0.1:8080/repos/o/r/pulls?page=2"
        );
        assert!(validate_github_next_link(base, "http://169.254.169.254/latest", false).is_err());
        assert!(validate_github_next_link(base, "https://127.0.0.1:8080/x", false).is_err());
        assert!(validate_github_next_link(base, "//evil.example/x", false).is_err());
        assert!(validate_github_next_link(base, "/x\r\nX-Token: y", false).is_err());
        assert_eq!(
            validate_github_next_link("", "https://api.github.com/repos/o/r/pulls?page=2", true)
                .unwrap(),
            "https://api.github.com/repos/o/r/pulls?page=2"
        );
        assert!(
            validate_github_next_link("", "https://evil.example/repos/o/r/pulls", true).is_err()
        );
    }

    #[test]
    fn response_body_without_content_length_is_bounded() {
        let oversized = vec![b'a'; MAX_GH_RESPONSE_BYTES + 64];
        let mut reader = std::io::BufReader::new(std::io::Cursor::new(oversized));
        let err = read_body_bounded(&mut reader, false, None).unwrap_err();
        assert!(err.to_string().contains("too large"), "{err}");
    }

    #[test]
    fn oversized_header_line_is_rejected_without_unbounded_allocation() {
        let raw = format!(
            "HTTP/1.1 200 OK\r\nX-Giant: {}\r\n\r\n",
            "A".repeat(64 * 1024)
        );
        let mut reader = std::io::BufReader::new(std::io::Cursor::new(raw.into_bytes()));
        let status = read_bounded_line(&mut reader, MAX_GH_HEADER_LINE_BYTES, "status").unwrap();
        assert!(status.is_some());
        let err = read_bounded_line(&mut reader, MAX_GH_HEADER_LINE_BYTES, "header").unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
    }

    #[test]
    fn parses_gh_raw_response_with_hints() {
        let raw = b"gh: hint line\r\nHTTP/2.0 304 Not Modified\r\nETag: \"abc\"\r\nLink: <u>; rel=\"next\"\r\n\r\n";
        let r = parse_raw_http_response(raw).unwrap();
        assert_eq!(r.status, 304);
        assert_eq!(r.etag, "\"abc\"");
        assert_eq!(r.link, "<u>; rel=\"next\"");
    }

    #[test]
    fn run_command_with_timeout_kills_hung_process_promptly() {
        let dir = std::env::temp_dir().join(format!("graft-github-timeout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("pid");
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg("echo $$ > \"$1\"; exec sleep 5")
            .arg("sh")
            .arg(&pid_file);
        let started = Instant::now();
        let err = run_command_with_timeout(cmd, None, Duration::from_millis(100), "gh")
            .expect_err("sleep 5 must time out after 100ms");
        assert!(err.contains("timed out"), "unexpected error: {err}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "timeout took too long: {:?}",
            started.elapsed()
        );
        let pid: u32 = std::fs::read_to_string(&pid_file)
            .expect("child should record its pid before sleeping")
            .trim()
            .parse()
            .expect("pid should parse");
        assert!(
            !process_alive(pid),
            "timed-out child pid {pid} must be killed and reaped"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_command_with_timeout_drains_stdout_over_pipe_buffer() {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg("head -c 262144 /dev/zero | base64");
        let out = run_command_with_timeout(cmd, None, Duration::from_secs(5), "gh")
            .expect("large stdout must complete without deadlock");
        assert!(out.status.success(), "status={:?}", out.status);
        assert!(
            out.stdout.len() > 128 * 1024,
            "expected >128 KiB stdout, got {} bytes",
            out.stdout.len()
        );
    }

    #[test]
    fn parses_ipv6_and_rejects_ssrf_plaintext_http_bases() {
        let p = parse_http_url("http://[::1]:8080/x?q=1").unwrap();
        assert_eq!(p.host, "::1");
        assert_eq!(p.port, 8080);
        assert_eq!(p.host_header, "[::1]:8080");
        let p = parse_http_url("http://[::1]/x").unwrap();
        assert_eq!(p.port, 80);
        assert_eq!(p.host_header, "[::1]");
        assert!(parse_http_url("http://user:pass@127.0.0.1:1/x").is_err());
        assert!(parse_http_url("http://[::1:8080/x").is_err());
        for blocked in [
            "http://169.254.169.254/latest",
            "http://10.0.0.1/x",
            "http://[fe80::1]/x",
        ] {
            let err = fetch_via_http(blocked, "", "secret").unwrap_err();
            assert!(err.to_string().contains("SSRF policy"), "{blocked}: {err}");
        }
        let remote = parse_http_url("http://93.184.216.34/x").unwrap();
        assert!(!may_send_http_token_with_opt_in(&remote, "secret", true));
        let loopback = parse_http_url("http://127.0.0.1:8080/x").unwrap();
        assert!(!may_send_http_token_with_opt_in(&loopback, "secret", false));
        assert!(may_send_http_token_with_opt_in(&loopback, "secret", true));
        let v6 = parse_http_url("http://[::1]:8080/x").unwrap();
        assert!(!may_send_http_token_with_opt_in(&v6, "secret", false));
        assert!(may_send_http_token_with_opt_in(&v6, "secret", true));
        let addrs = [SocketAddr::from(([127, 0, 0, 1], 9))];
        let err = check_http_ssrf_with_opt_in(&loopback, &addrs, false).unwrap_err();
        assert!(err.to_string().contains("SSRF policy"), "{err}");
        assert!(check_http_ssrf_with_opt_in(&loopback, &addrs, true).is_ok());
    }

    #[test]
    fn loopback_http_requires_opt_in_and_never_sends_token_by_default() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://127.0.0.1:{port}/repos/o/r/pulls");
        let err = fetch_via_http_with_opt_in(&url, "", "secret-token", false).unwrap_err();
        assert!(err.to_string().contains("SSRF policy"), "{err}");
        std::thread::sleep(Duration::from_millis(30));
        assert!(
            listener.accept().is_err(),
            "rejected loopback URL must never connect"
        );
        drop(listener);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/repos/o/r/pulls");
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]");
            req
        });
        let resp = fetch_via_http_with_opt_in(&url, "", "secret-token", true).unwrap();
        assert_eq!(resp.status, 200);
        let req = srv.join().unwrap();
        assert!(req.contains("Authorization: Bearer secret-token"), "{req}");
    }

    #[test]
    fn connect_http_applies_timeouts_and_resolves_local() {
        if !test_require_local_upstream_opt_in() {
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let parsed = parse_http_url(&format!("http://127.0.0.1:{}/x", addr.port())).unwrap();
        let stream = connect_http("http://127.0.0.1/", &parsed).unwrap();
        assert!(stream.read_timeout().unwrap().is_some());
        assert!(stream.write_timeout().unwrap().is_some());
    }

    fn process_alive(pid: u32) -> bool {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        let Some(pos) = stat.rfind(')') else {
            return false;
        };
        !matches!(
            stat.as_bytes().get(pos + 2).copied(),
            Some(b'Z') | Some(b'X')
        )
    }

    #[test]
    fn run_command_with_timeout_kills_grandchild_and_bounds_pipe_drain() {
        assert_eq!(
            parse_timeout_secs(Some("18446744073709551615"), 30, MAX_TIMEOUT_SECS),
            MAX_TIMEOUT_SECS
        );
        for (name, script, timeout_ms) in [
            ("grandchild-live", "sleep 5 & echo $! > \"$1\"; wait", 100),
            (
                "grandchild-after-exit",
                "sleep 5 & echo $! > \"$1\"; exit 0",
                150,
            ),
            (
                "closed-pipes-hung",
                "exec >/dev/null 2>&1; sleep 5 & echo $! > \"$1\"; wait",
                150,
            ),
        ] {
            let dir = std::env::temp_dir().join(format!("graft-gh-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let pid_file = dir.join("pid");
            let mut cmd = Command::new("sh");
            cmd.arg("-c").arg(script).arg("sh").arg(&pid_file);
            let started = Instant::now();
            let err = run_command_with_timeout(cmd, None, Duration::from_millis(timeout_ms), "gh")
                .expect_err("grandchild or hung leader must time out");
            assert!(err.contains("timeout"), "{name}: unexpected error: {err}");
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "{name}: too slow"
            );
            let gpid: u32 = std::fs::read_to_string(&pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            let deadline = Instant::now() + Duration::from_millis(500);
            while process_alive(gpid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(!process_alive(gpid), "{name}: grandchild {gpid} survived");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
