//! GitHub Shadow Sync REST helpers.
//!
//! Rust port of the GitHub PR pagination / ETag machinery in
//! `controlplane.go`. The only subprocess used is `gh api -i` (the same
//! allowed command as Go). A minimal `std::net` HTTP/1.1 client supports
//! plain `http://` API bases (used by local fake-GitHub benchmark servers);
//! real HTTPS is reached through the `gh` CLI so the crate needs no TLS
//! dependency beyond the allowed set.

use std::io::{BufRead, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use serde::Deserialize;

use graft_core::model::Timestamp;

use crate::error::{CpError, CpResult};

/// One open pull request as returned by the GitHub REST API.
#[derive(Debug, Clone, Deserialize)]
pub struct GithubPR {
    pub number: i64,
    #[serde(default)]
    pub title: String,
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
            if parts.len() == 2 && !parts[0].is_empty() && !parts[1].is_empty() {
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

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Fetch one page through the `gh api -i` subprocess.
pub fn fetch_via_gh(endpoint: &str, if_none_match: &str) -> CpResult<RawHttpResponse> {
    let mut cmd = std::process::Command::new("gh");
    cmd.arg("api").arg("-i");
    if !if_none_match.is_empty() {
        cmd.arg("-H").arg(format!("If-None-Match: {if_none_match}"));
    }
    cmd.arg(endpoint);
    let out = cmd
        .output()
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

/// Minimal blocking HTTP/1.1 GET for `http://` URLs (local mock servers and
/// LAN relays). Returns the parsed status/headers/body.
pub fn fetch_via_http(
    url: &str,
    if_none_match: &str,
    auth_token: &str,
) -> CpResult<RawHttpResponse> {
    let parsed = parse_http_url(url)?;
    let mut stream = TcpStream::connect((parsed.host.as_str(), parsed.port))
        .map_err(|e| CpError::Upstream(format!("connect {url}: {e}")))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/vnd.github+json\r\nConnection: close\r\n",
        parsed.request_target, parsed.host_header
    );
    if !if_none_match.is_empty() {
        req.push_str(&format!("If-None-Match: {if_none_match}\r\n"));
    }
    if !auth_token.is_empty() {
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
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| CpError::Upstream(format!("read status: {e}")))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| CpError::Upstream("malformed status line".into()))?;
    let mut etag = String::new();
    let mut link = String::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| CpError::Upstream(format!("read header: {e}")))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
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

    let body = if chunked {
        read_chunked_body(&mut reader)?
    } else if let Some(len) = content_length {
        if len > 16 << 20 {
            return Err(CpError::Upstream("github response too large".into()));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| CpError::Upstream(format!("read body: {e}")))?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .read_to_end(&mut buf)
            .map_err(|e| CpError::Upstream(format!("read body: {e}")))?;
        buf
    };

    Ok(RawHttpResponse {
        status,
        etag,
        link,
        body,
    })
}

fn read_chunked_body<R: Read>(reader: &mut std::io::BufReader<R>) -> CpResult<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        reader
            .read_line(&mut size_line)
            .map_err(|e| CpError::Upstream(format!("chunk size: {e}")))?;
        let size_str = size_line.trim().split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|e| CpError::Upstream(format!("bad chunk size: {e}")))?;
        if size == 0 {
            break;
        }
        if out.len() + size > 16 << 20 {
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

fn parse_http_url(url: &str) -> CpResult<ParsedUrl> {
    let Some(rest) = url.strip_prefix("http://") else {
        return Err(CpError::Upstream(format!(
            "only http:// bases are supported in-process; use gh for https: {url}"
        )));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().unwrap_or(80)),
        None => (authority.to_string(), 80),
    };
    let host_header = if port == 80 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    Ok(ParsedUrl {
        host,
        port,
        host_header,
        request_target: path.to_string(),
    })
}

/// First non-empty of `GH_TOKEN` / `GITHUB_TOKEN`.
#[must_use]
pub fn github_token() -> String {
    std::env::var("GH_TOKEN")
        .or_else(|_| std::env::var("GITHUB_TOKEN"))
        .unwrap_or_default()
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
    fn parses_gh_raw_response_with_hints() {
        let raw = b"gh: hint line\r\nHTTP/2.0 304 Not Modified\r\nETag: \"abc\"\r\nLink: <u>; rel=\"next\"\r\n\r\n";
        let r = parse_raw_http_response(raw).unwrap();
        assert_eq!(r.status, 304);
        assert_eq!(r.etag, "\"abc\"");
        assert_eq!(r.link, "<u>; rel=\"next\"");
    }
}
