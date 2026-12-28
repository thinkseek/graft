//! Minimal HTTP/1.1 request/response primitives for the `graftd httpd-compat`
//! spike. We deliberately own the wire bytes so that header ordering, custom
//! reason phrases, raw CGI/NPH output and `Connection: close` framing match the
//! proven Go reference byte-for-byte.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use graft_core::http_body::{
    BODY_BUDGET_EXHAUSTED_MSG, BodyFraming, BufferedBodyReservation, HttpHeaderValidator,
    try_acquire_buffered_body,
};
pub use graft_core::text::{base64_decode, percent_decode};

/// Hard caps for the HTTP/1.1 request parser to prevent pre-auth OOM.
const MAX_LINE_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 128;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

/// A parsed HTTP request.
#[derive(Debug)]
pub struct Request {
    pub method: String,
    /// Raw request target exactly as sent (path?query or absolute-URI).
    pub target: String,
    /// Origin-form path exactly as encoded in the request target.
    pub raw_path: String,
    /// Decoded origin-form path (equivalent to Go's url.URL.Path).
    pub path: String,
    /// Raw query string (without `?`).
    pub raw_query: String,
    pub proto: String,
    /// Headers in received order, names as received.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Peer address as `ip:port`.
    pub remote: String,
    /// RAII reservation charging `body` against the global buffered-body budget.
    pub body_budget: Option<BufferedBodyReservation<'static>>,
}

impl Request {
    /// Case-insensitive header lookup (first occurrence).
    pub fn header(&self, name: &str) -> Option<&str> {
        let n = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == n)
            .map(|(_, v)| v.as_str())
    }

    /// All values for a header key, joined with ", " like Go's Header values.
    pub fn header_joined(&self, name: &str) -> Option<String> {
        let n = name.to_ascii_lowercase();
        let vals: Vec<&str> = self
            .headers
            .iter()
            .filter(|(k, _)| k.to_ascii_lowercase() == n)
            .map(|(_, v)| v.as_str())
            .collect();
        if vals.is_empty() {
            None
        } else {
            Some(vals.join(", "))
        }
    }

    /// Basic-auth credentials `(user, pass)` if a valid Basic header is present.
    pub fn basic_auth(&self) -> Option<(String, String)> {
        let h = self.header("Authorization")?;
        let rest = h
            .strip_prefix("Basic ")
            .or_else(|| h.strip_prefix("basic "))?;
        let decoded = base64_decode(rest.trim())?;
        let s = String::from_utf8(decoded).ok()?;
        let (u, p) = s.split_once(':')?;
        Some((u.to_string(), p.to_string()))
    }

    /// Proxy-Authorization basic credentials.
    pub fn proxy_basic_auth(&self) -> Option<(String, String)> {
        let h = self.header("Proxy-Authorization")?;
        let rest = h
            .strip_prefix("Basic ")
            .or_else(|| h.strip_prefix("basic "))?;
        let decoded = base64_decode(rest.trim())?;
        let s = String::from_utf8(decoded).ok()?;
        let (u, p) = s.split_once(':')?;
        Some((u.to_string(), p.to_string()))
    }
}

/// Canonical HTTP reason phrase for a status code.
pub fn reason_phrase(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        207 => "Multi-Status",
        _ => "OK",
    }
}

/// True when a decoded path contains an ASCII control character, backslash,
/// or `.`/`..` traversal segments.
#[must_use]
pub fn has_unsafe_path_segments(path: &str) -> bool {
    path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || path.contains('\\')
        || path.split('/').any(|seg| seg == "." || seg == "..")
}

/// Safe relative path for `resolve_under_dir`: no traversal, NUL, backslash,
/// or absolute prefix.
#[must_use]
pub fn is_safe_rel_path(path: &str) -> bool {
    !path.contains('\0')
        && !path.contains('\\')
        && !path.starts_with('/')
        && !path.split('/').any(|seg| seg == "." || seg == "..")
}

/// Resolve `rel` under `root`, rejecting traversal segments, NUL/backslash,
/// and symlink escapes so the canonical target stays inside `root`.
#[must_use]
pub fn resolve_under_dir(root: &Path, rel: &str) -> Option<PathBuf> {
    if has_unsafe_path_segments(rel) {
        return None;
    }
    let root_canon = std::fs::canonicalize(root).ok()?;
    let joined = root_canon.join(rel.trim_start_matches('/'));
    let mut probe = joined.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if probe.exists() {
            let mut resolved = std::fs::canonicalize(probe).ok()?;
            for seg in tail.iter().rev() {
                resolved.push(seg);
            }
            return resolved.starts_with(&root_canon).then_some(resolved);
        }
        let parent = probe.parent()?;
        if parent == probe {
            return None;
        }
        tail.push(probe.file_name()?.to_os_string());
        probe = parent;
    }
}

fn strip_http_scheme_prefix(target: &str) -> Option<&str> {
    let bytes = target.as_bytes();
    if bytes.len() >= 7 && bytes[..7].eq_ignore_ascii_case(b"http://") {
        Some(&target[7..])
    } else if bytes.len() >= 8 && bytes[..8].eq_ignore_ascii_case(b"https://") {
        Some(&target[8..])
    } else {
        None
    }
}

/// Split a request target into `(path, raw_query)`, handling absolute-URI.
///
/// The target is treated as absolute-form only when it starts with
/// `http://` or `https://`. The query is separated FIRST so `://` inside the
/// query can never rewrite the path or authority.
pub fn split_target(target: &str) -> (String, String) {
    let (path_part, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let path = if let Some(rest) = strip_http_scheme_prefix(path_part) {
        match rest.find('/') {
            Some(i) => &rest[i..],
            None => "/",
        }
    } else {
        path_part
    };
    (path.to_string(), query.to_string())
}

/// A buffered reader that retains the underlying stream for hijacking and
/// implements `Read` so buffered prefix bytes are not lost. It is generic over
/// the transport so the same HTTP/1.1 parser runs over plain TCP and Rustls
/// [`TransportStream`](graft_core::tls::TransportStream).
pub struct ConnReader<S> {
    stream: S,
    buf: [u8; 16384],
    pos: usize,
    len: usize,
}

impl<S: Read> ConnReader<S> {
    pub fn new(stream: S) -> Self {
        ConnReader {
            stream,
            buf: [0u8; 16384],
            pos: 0,
            len: 0,
        }
    }

    fn fill(&mut self) -> io::Result<usize> {
        if self.pos >= self.len {
            self.pos = 0;
            self.len = 0;
        }
        let n = self.stream.read(&mut self.buf[self.len..])?;
        if n == 0 {
            self.len = 0;
            return Ok(0);
        }
        self.len += n;
        Ok(n)
    }

    /// Read a line terminated by LF (tolerating CRLF). Returns None on EOF with
    /// no bytes. Lines longer than [`MAX_LINE_BYTES`] fail closed.
    pub fn read_line(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut line: Vec<u8> = Vec::new();
        loop {
            if self.pos >= self.len {
                let n = self.fill()?;
                if n == 0 {
                    if line.is_empty() {
                        return Ok(None);
                    }
                    return Ok(Some(line));
                }
            }
            let start = self.pos;
            let mut end = self.pos;
            while end < self.len && self.buf[end] != b'\n' {
                end += 1;
            }
            if end < self.len {
                // Found LF.
                let mut chunk = self.buf[start..end].to_vec();
                self.pos = end + 1;
                if chunk.last() == Some(&b'\r') {
                    chunk.pop();
                }
                if line.len() + chunk.len() > MAX_LINE_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "header line too long",
                    ));
                }
                line.extend_from_slice(&chunk);
                return Ok(Some(line));
            }
            // No LF yet; consume whole buffered tail and refill.
            let tail_len = self.len - start;
            if line.len() + tail_len > MAX_LINE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "header line too long",
                ));
            }
            line.extend_from_slice(&self.buf[start..self.len]);
            self.pos = self.len;
        }
    }

    /// Read exactly `n` bytes.
    pub fn read_exact_bytes(&mut self, n: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(n.min(64 * 1024));
        while out.len() < n {
            if self.pos >= self.len {
                let r = self.fill()?;
                if r == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read"));
                }
                continue;
            }
            let avail = self.len - self.pos;
            let take = std::cmp::min(avail, n - out.len());
            out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
        }
        Ok(out)
    }

    /// Drain `Transfer-Encoding: chunked` body into a single buffer, bounded
    /// at [`MAX_BODY_BYTES`].
    pub fn read_chunked(&mut self) -> io::Result<Vec<u8>> {
        self.read_chunked_budgeted(None)
    }

    fn read_chunked_budgeted(
        &mut self,
        mut budget: Option<&mut BufferedBodyReservation<'static>>,
    ) -> io::Result<Vec<u8>> {
        let mut body = Vec::new();
        loop {
            let line = match self.read_line()? {
                Some(l) => l,
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "chunked: missing size",
                    ));
                }
            };
            let s = String::from_utf8_lossy(&line);
            let size_part = s.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_part, 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
            if size == 0 {
                // Read trailing headers until empty line.
                while let Some(l) = self.read_line()? {
                    if l.is_empty() {
                        break;
                    }
                }
                break;
            }
            if size > MAX_BODY_BYTES.saturating_sub(body.len()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request body too large",
                ));
            }
            if let Some(g) = budget.as_deref_mut()
                && !g.try_reserve(size as u64)
            {
                return Err(io::Error::other(BODY_BUDGET_EXHAUSTED_MSG));
            }
            let chunk = self.read_exact_bytes(size)?;
            body.extend_from_slice(&chunk);
            // Consume trailing CRLF after chunk data.
            let mut crlf = [0u8; 2];
            self.read_exact(&mut crlf)?;
        }
        Ok(body)
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let mut off = 0;
        while off < buf.len() {
            if self.pos >= self.len {
                let n = self.fill()?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read"));
                }
                continue;
            }
            let avail = self.len - self.pos;
            let take = std::cmp::min(avail, buf.len() - off);
            buf[off..off + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            off += take;
        }
        Ok(())
    }

    /// Access the underlying transport (for writes / hijacking).
    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// Return any bytes already read into the internal buffer but not yet
    /// consumed (used when handing a connection over to a raw tunnel).
    pub fn drain_remaining(&mut self) -> Vec<u8> {
        if self.pos >= self.len {
            return Vec::new();
        }
        let out = self.buf[self.pos..self.len].to_vec();
        self.pos = self.len;
        out
    }
}

impl<S: Read> Read for ConnReader<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            let n = self.fill()?;
            if n == 0 {
                return Ok(0);
            }
        }
        let avail = self.len - self.pos;
        let take = std::cmp::min(avail, buf.len());
        buf[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
        self.pos += take;
        Ok(take)
    }
}

/// Format a SystemTime as an HTTP RFC1123 date (always GMT).
pub fn http_date(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (y, m, d, hh, mm, ss, wday) = civil_from_unix(secs);
    let days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        days[wday],
        d,
        months[(m - 1) as usize],
        y,
        hh,
        mm,
        ss
    )
}

/// Format the access-log timestamp `02/Jan/2006:15:04:05 +0000`.
pub fn log_date(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (y, m, d, hh, mm, ss, _) = civil_from_unix(secs);
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{:02}/{}/{:04}:{:02}:{:02}:{:02} +0000",
        d,
        months[(m - 1) as usize],
        y,
        hh,
        mm,
        ss
    )
}

/// Convert unix seconds to `(year, month 1-12, day 1-31, hour, min, sec, weekday 0=Mon)`.
fn civil_from_unix(secs: u64) -> (i64, u32, u32, u32, u32, u32, usize) {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let hh = (rem / 3600) as u32;
    let mm = ((rem % 3600) / 60) as u32;
    let ss = (rem % 60) as u32;
    // 1970-01-01 was Thursday (weekday index 3 if Mon=0).
    let wday = ((days + 3).rem_euclid(7)) as usize;

    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1,12]
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d, hh, mm, ss, wday)
}

/// Write a complete buffered response (status line + headers + body) with
/// Content-Length and Connection: close. `headers` are emitted in order.
pub fn write_response<W: Write>(
    stream: &mut W,
    status: u16,
    reason: Option<&str>,
    headers: &[(String, String)],
    body: &[u8],
) -> io::Result<()> {
    let reason = reason.unwrap_or_else(|| reason_phrase(status));
    if reason.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "response reason contains control characters",
        ));
    }
    for (k, v) in headers {
        if k.bytes().any(|b| b < 0x20 || b == 0x7f) || v.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "response header contains control characters",
            ));
        }
    }
    let mut out: Vec<u8> = Vec::with_capacity(body.len() + 256);
    out.extend_from_slice(format!("HTTP/1.1 {status} {reason}\r\n").as_bytes());
    let mut has_len = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_len = true;
        }
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if !has_len {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(body);
    stream.write_all(&out)
}

/// Read one HTTP request from the connection. Returns None on clean EOF before
/// the request line (e.g. the spawn readiness dial).
pub fn read_request<S: Read + Write>(
    reader: &mut ConnReader<S>,
    peer: &str,
) -> io::Result<Option<Request>> {
    let line = match reader.read_line()? {
        Some(l) => l,
        None => return Ok(None),
    };
    let line_str = String::from_utf8_lossy(&line);
    let parts: Vec<&str> = line_str.split_whitespace().collect();
    if parts.len() < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("malformed request line: {line_str:?}"),
        ));
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();
    let proto = parts[2].to_string();

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut header_bytes = line.len();
    let mut validator = HttpHeaderValidator::new();
    while let Some(hl) = reader.read_line()? {
        if hl.is_empty() {
            break;
        }
        header_bytes = header_bytes.saturating_add(hl.len());
        if headers.len() >= MAX_HEADERS || header_bytes > MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request headers too large",
            ));
        }
        let s = String::from_utf8_lossy(&hl);
        let (k, v) = validator
            .parse_header_line(&s)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "malformed request header"))?;
        headers.push((k, v));
    }
    let (framing, expect_continue) = validator
        .finish()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ambiguous request framing"))?;

    let (raw_path, raw_query) = split_target(&target);
    let decoded_path = percent_decode(&raw_path);

    let mut body_budget: Option<BufferedBodyReservation<'static>> = None;
    let body = match framing {
        BodyFraming::Chunked {} => {
            if expect_continue == (graft_core::http_body::ExpectContinue::Requested {}) {
                let _ = reader
                    .stream_mut()
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            }
            let mut budget = try_acquire_buffered_body(0)
                .ok_or_else(|| io::Error::other(BODY_BUDGET_EXHAUSTED_MSG))?;
            let body = reader.read_chunked_budgeted(Some(&mut budget))?;
            body_budget = Some(budget);
            body
        }
        BodyFraming::ContentLength(n64) => {
            if n64 > MAX_BODY_BYTES as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request body too large",
                ));
            }
            let n = n64 as usize;
            let budget = try_acquire_buffered_body(n as u64)
                .ok_or_else(|| io::Error::other(BODY_BUDGET_EXHAUSTED_MSG))?;
            if expect_continue == (graft_core::http_body::ExpectContinue::Requested {}) && n > 0 {
                let _ = reader
                    .stream_mut()
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            }
            let body = reader.read_exact_bytes(n)?;
            body_budget = Some(budget);
            body
        }
        BodyFraming::Empty {} => Vec::new(),
    };

    Ok(Some(Request {
        method,
        target,
        raw_path,
        path: decoded_path,
        raw_query,
        proto,
        headers,
        body,
        remote: peer.to_string(),
        body_budget,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_path_and_response_header_controls_are_rejected() {
        for bad in ["/a/\rb", "/a/\nX:1", "/a/\tb", "/a/\0b", "/a/\x7fb"] {
            assert!(
                has_unsafe_path_segments(bad),
                "control-char path must be rejected: {bad:?}"
            );
        }
        assert!(!has_unsafe_path_segments("/a/normal/path.txt"));
        assert!(!has_unsafe_path_segments("/a%20b"));
        let mut out = Vec::new();
        let err = write_response(
            &mut out,
            200,
            None,
            &[("Location".to_string(), "/x\r\nInjected: 1".to_string())],
            b"ok",
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(out.is_empty(), "rejected response must not be written");
    }

    #[test]
    fn split_target_ignores_authority_like_text_inside_query() {
        let (path, query) = split_target("/a/b/git-receive-pack?x=http://h/internal/dp/git/refs");
        assert_eq!(path, "/a/b/git-receive-pack");
        assert_eq!(query, "x=http://h/internal/dp/git/refs");

        let (path, query) = split_target("http://host:8080/owner/repo/info/refs?service=x");
        assert_eq!(path, "/owner/repo/info/refs");
        assert_eq!(query, "service=x");

        let (path, query) = split_target("https://host/");
        assert_eq!(path, "/");
        assert_eq!(query, "");

        let (path, query) = split_target("http://host");
        assert_eq!(path, "/");
        assert_eq!(query, "");

        // Relative targets containing '://' do NOT get their authority stripped.
        let (path, query) = split_target("/foo/http://h/internal/dp/x?q=1");
        assert_eq!(path, "/foo/http://h/internal/dp/x");
        assert_eq!(query, "q=1");
    }

    #[test]
    fn read_request_rejects_huge_content_length_before_allocating() {
        let raw = b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1099511627776\r\n\r\n";
        let mut reader = ConnReader::new(std::io::Cursor::new(raw.to_vec()));
        let err = read_request(&mut reader, "127.0.0.1:1").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn read_request_rejects_oversized_header_line() {
        let giant = "A".repeat(MAX_LINE_BYTES + 64);
        let raw = format!("GET / HTTP/1.1\r\nHost: x\r\nX-Giant: {giant}\r\n\r\n");
        let mut reader = ConnReader::new(std::io::Cursor::new(raw.into_bytes()));
        let err = read_request(&mut reader, "127.0.0.1:1").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn read_request_rejects_too_many_headers() {
        let mut raw = String::from("GET / HTTP/1.1\r\nHost: x\r\n");
        for i in 0..=MAX_HEADERS {
            raw.push_str(&format!("X-H-{i}: v\r\n"));
        }
        raw.push_str("\r\n");
        let mut reader = ConnReader::new(std::io::Cursor::new(raw.into_bytes()));
        let err = read_request(&mut reader, "127.0.0.1:1").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn read_request_rejects_ambiguous_framing_and_bad_headers() {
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
            let mut reader = ConnReader::new(std::io::Cursor::new(raw.to_vec()));
            let err = read_request(&mut reader, "127.0.0.1:1").expect_err(&format!(
                "malformed/ambiguous request must be rejected: {}",
                String::from_utf8_lossy(raw)
            ));
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidData,
                "wrong error kind for {}: {err}",
                String::from_utf8_lossy(raw)
            );
        }
        let raw = b"POST /x HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
        let mut reader = ConnReader::new(std::io::Cursor::new(raw.to_vec()));
        let req = read_request(&mut reader, "127.0.0.1:1")
            .expect("identical duplicate content-length allowed")
            .unwrap();
        assert_eq!(req.body, b"{}");
        let raw = b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let mut reader = ConnReader::new(std::io::Cursor::new(raw.to_vec()));
        let req = read_request(&mut reader, "127.0.0.1:1")
            .expect("chunked allowed")
            .unwrap();
        assert!(req.body.is_empty());
    }

    #[test]
    fn read_chunked_rejects_body_over_limit_without_allocating() {
        let mut raw = format!("{:x}\r\n", MAX_BODY_BYTES + 1).into_bytes();
        raw.extend_from_slice(b"never-read");
        let mut reader = ConnReader::new(std::io::Cursor::new(raw));
        let err = reader.read_chunked().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
