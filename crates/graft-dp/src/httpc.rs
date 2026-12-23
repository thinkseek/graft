//! Minimal blocking HTTP/1.1 client used by the hook bridge and the remote
//! DataPlane/ControlPlane clients. Only `http://` is supported (the internal
//! network is plaintext loopback/LAN; TLS is deliberately out of scope under
//! the no-new-crate constraint). Responses are read with a content-length when
//! present, otherwise until EOF.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        let n = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == n)
            .map(|(_, v)| v.as_str())
    }
}

/// Parsed `http://host[:port]/path?query`.
pub struct UrlParts {
    pub host: String,
    pub port: u16,
    pub request_target: String,
}

pub fn parse_http_url(url: &str) -> Result<UrlParts, String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("HTTP://"))
        .ok_or_else(|| format!("only http:// URLs are supported: {url}"))?;
    let (authority, pathq) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        // Strip brackets for IPv6 literals.
        let h = h.trim_start_matches('[').trim_end_matches(']');
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("bad port in {authority}"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 80u16)
    };
    let request_target = if pathq.is_empty() { "/" } else { pathq };
    Ok(UrlParts {
        host,
        port,
        request_target: request_target.to_string(),
    })
}

/// Perform one HTTP request.
pub fn request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    timeout_secs: u64,
) -> Result<HttpResponse, String> {
    let parts = parse_http_url(url)?;
    let addr = format!("{}:{}", parts.host, parts.port);
    let mut stream = TcpStream::connect(&addr).map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(timeout_secs)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(timeout_secs)));

    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        parts.request_target, addr
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write request: {e}"))?;
    if let Some(b) = body {
        stream
            .write_all(b)
            .map_err(|e| format!("write body: {e}"))?;
    }
    stream.flush().ok();

    const MAX_HTTPC_RESPONSE_BYTES: u64 = 64 << 20;
    let mut raw = Vec::new();
    stream
        .take(MAX_HTTPC_RESPONSE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read response: {e}"))?;
    if raw.len() as u64 > MAX_HTTPC_RESPONSE_BYTES {
        return Err("internal HTTP response exceeded 64 MiB limit".to_string());
    }

    parse_response(&raw)
}

fn parse_response(raw: &[u8]) -> Result<HttpResponse, String> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, 4))
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2)))
        .ok_or_else(|| "malformed HTTP response (no header terminator)".to_string())?;
    let (head_end, sep_len) = sep;
    let head_text = String::from_utf8_lossy(&raw[..head_end]).replace("\r\n", "\n");
    let mut lines = head_text.split('\n');
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let _version = parts.next();
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("bad status line: {status_line:?}"))?;
    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_string();
            let v = v.trim().to_string();
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse().ok();
            }
            headers.push((k, v));
        }
    }
    let mut body = raw[head_end + sep_len..].to_vec();
    if let Some(n) = content_length
        && body.len() > n
    {
        body.truncate(n);
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

/// Convenience JSON POST that decodes into `T` when `out` is requested.
pub fn post_json(
    url: &str,
    token: &str,
    payload: &serde_json::Value,
) -> Result<HttpResponse, String> {
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    if !token.is_empty() {
        headers.push((
            graft_core::wire::INTERNAL_TOKEN_HEADER.to_string(),
            token.to_string(),
        ));
    }
    request("POST", url, &headers, Some(&body), 300)
}
