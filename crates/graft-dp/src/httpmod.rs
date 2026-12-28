//! Minimal HTTP/1.1 request/response primitives for the `graftd httpd-compat`
//! spike. We deliberately own the wire bytes so that header ordering, custom
//! reason phrases, raw CGI/NPH output and `Connection: close` framing match the
//! proven Go reference byte-for-byte.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// A parsed HTTP request.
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

pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(input)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(input.replace('\n', "")))
        .ok()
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

/// Percent-decode a path component sequence (mirrors Go url.URL.Path).
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1]);
            let lo = hex_val(bytes[i + 2]);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// True when a decoded path contains NUL, a backslash, or `.`/`..` segments.
#[must_use]
pub fn has_unsafe_path_segments(path: &str) -> bool {
    path.contains('\0')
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

/// Split a request target into `(path, raw_query)`, handling absolute-URI.
pub fn split_target(target: &str) -> (String, String) {
    // Absolute-form: scheme://host/path?query
    let rest = if let Some(idx) = target.find("://") {
        &target[idx + 3..]
    } else {
        target
    };
    // Strip authority up to the first '/'.
    let pathq = match rest.find('/') {
        Some(i) => &rest[i..],
        None => "/",
    };
    match pathq.find('?') {
        Some(i) => (pathq[..i].to_string(), pathq[i + 1..].to_string()),
        None => (pathq.to_string(), String::new()),
    }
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
    /// no bytes.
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
                line.extend_from_slice(&chunk);
                return Ok(Some(line));
            }
            // No LF yet; consume whole buffered tail and refill.
            line.extend_from_slice(&self.buf[start..self.len]);
            self.pos = self.len;
        }
    }

    /// Read exactly `n` bytes.
    pub fn read_exact_bytes(&mut self, n: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(n);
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

    /// Drain `Transfer-Encoding: chunked` body into a single buffer.
    pub fn read_chunked(&mut self) -> io::Result<Vec<u8>> {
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
    while let Some(hl) = reader.read_line()? {
        if hl.is_empty() {
            break;
        }
        let s = String::from_utf8_lossy(&hl);
        if let Some((k, v)) = s.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let (raw_path, raw_query) = split_target(&target);
    let decoded_path = percent_decode(&raw_path);

    // Expect: 100-continue -> acknowledge before reading the body.
    let expect_continue = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("expect") && v.trim().eq_ignore_ascii_case("100-continue")
    });

    let body = if headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    }) {
        if expect_continue {
            let _ = reader
                .stream_mut()
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        reader.read_chunked()?
    } else if let Some(cl) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.trim().to_string())
    {
        let n: usize = cl.parse().unwrap_or(0);
        if expect_continue && n > 0 {
            let _ = reader
                .stream_mut()
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        reader.read_exact_bytes(n)?
    } else {
        Vec::new()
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
    }))
}
