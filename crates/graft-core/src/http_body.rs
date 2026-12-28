//! Shared HTTP/1.1 streaming body framing and chunked-transfer helpers.
//!
//! Used by both `graft-cp` (request head/body framing & DP reverse proxy) and
//! `graft-dp` (streaming Smart HTTP `git-receive-pack` / `git-upload-pack`) so
//! large packfiles and clones never buffer whole payloads in memory.

use std::io::{self, BufRead, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

/// Process-wide cap for concurrently buffered (non-streaming) HTTP request
/// bodies. Git Smart HTTP RPCs and CAS artifact streams use separate streaming
/// paths and are never charged against this budget.
pub const GLOBAL_BUFFERED_BODY_BUDGET_BYTES: u64 = 256 << 20;

/// Lock-free byte budget for in-flight buffered HTTP request bodies.
#[derive(Debug)]
pub struct BufferedBodyBudget {
    limit: u64,
    in_use: AtomicU64,
}

impl BufferedBodyBudget {
    /// Construct a budget with the given maximum number of bytes.
    #[must_use]
    pub const fn new(limit: u64) -> Self {
        Self {
            limit,
            in_use: AtomicU64::new(0),
        }
    }

    /// Current number of reserved bytes.
    #[must_use]
    pub fn in_use(&self) -> u64 {
        self.in_use.load(Ordering::Acquire)
    }

    /// Reserve `bytes` if the budget allows, returning an RAII guard that
    /// releases the reservation on drop.
    #[must_use]
    pub fn try_acquire(&self, bytes: u64) -> Option<BufferedBodyReservation<'_>> {
        let mut guard = BufferedBodyReservation {
            budget: self,
            bytes: 0,
        };
        if !guard.try_reserve(bytes) {
            return None;
        }
        Some(guard)
    }
}

/// RAII reservation against a [`BufferedBodyBudget`].
#[derive(Debug)]
pub struct BufferedBodyReservation<'a> {
    budget: &'a BufferedBodyBudget,
    bytes: u64,
}

impl BufferedBodyReservation<'_> {
    /// Number of bytes currently reserved by this guard.
    #[must_use]
    pub fn reserved(&self) -> u64 {
        self.bytes
    }

    /// Grow this reservation by `additional` bytes. Returns `false` and leaves
    /// the reservation unchanged when the budget would be exceeded.
    pub fn try_reserve(&mut self, additional: u64) -> bool {
        if additional == 0 {
            return true;
        }
        let mut cur = self.budget.in_use.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(additional) else {
                return false;
            };
            if next > self.budget.limit {
                return false;
            }
            match self.budget.in_use.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.bytes = self.bytes.saturating_add(additional);
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for BufferedBodyReservation<'_> {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.budget.in_use.fetch_sub(self.bytes, Ordering::AcqRel);
            self.bytes = 0;
        }
    }
}

/// Global process-wide buffered body budget shared by CP and DP servers.
static GLOBAL_BUFFERED_BODY_BUDGET: BufferedBodyBudget =
    BufferedBodyBudget::new(GLOBAL_BUFFERED_BODY_BUDGET_BYTES);

/// Reserve `bytes` from the process-wide buffered body budget.
#[must_use]
pub fn try_acquire_buffered_body(bytes: u64) -> Option<BufferedBodyReservation<'static>> {
    GLOBAL_BUFFERED_BODY_BUDGET.try_acquire(bytes)
}

/// Bytes currently reserved from the process-wide buffered body budget.
#[must_use]
pub fn buffered_body_bytes_in_use() -> u64 {
    GLOBAL_BUFFERED_BODY_BUDGET.in_use()
}

/// Error message used by servers when the global buffered body budget is full.
pub const BODY_BUDGET_EXHAUSTED_MSG: &str = "buffered request body budget exhausted";

/// Constant-time comparison of two secret tokens regardless of length.
/// Both inputs are SHA-256 hashed so length differences never leak via timing.
#[must_use]
pub fn constant_time_eq_secret(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    let mut diff: u8 = 0;
    for (x, y) in ha.iter().zip(hb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Maximum byte length of one HTTP/1.1 request line or header line.
pub const MAX_HTTP_LINE_BYTES: usize = 16 * 1024;
/// Maximum number of HTTP/1.1 headers accepted on a single request.
pub const MAX_HTTP_HEADERS: usize = 128;
/// Maximum cumulative bytes accepted across the request line + all headers.
pub const MAX_HTTP_HEAD_BYTES: usize = 64 * 1024;

/// Extract one raw query-string value without percent-decoding (first match
/// wins; a bare key without `=` yields `""`). Shared by CP and DP HTTP routes.
#[must_use]
pub fn query_value<'a>(raw_query: &'a str, key: &str) -> Option<&'a str> {
    for pair in raw_query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v);
            }
        } else if pair == key {
            return Some("");
        }
    }
    None
}

/// Error returned by [`read_bounded_line`].
#[derive(Debug)]
pub enum BoundedLineErr {
    TooLong {},
    Io(io::Error),
}

/// Read one LF-terminated line bounded to at most `max_len` bytes, preventing
/// pre-auth OOM from malicious clients streaming multi-GB header lines without
/// a newline.
pub fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_len: usize,
) -> Result<Option<String>, BoundedLineErr> {
    let mut line = String::new();
    let n = reader
        .by_ref()
        .take((max_len + 1) as u64)
        .read_line(&mut line)
        .map_err(BoundedLineErr::Io)?;
    if n == 0 {
        return Ok(None);
    }
    if n > max_len || (!line.ends_with('\n') && n == max_len) {
        return Err(BoundedLineErr::TooLong {});
    }
    Ok(Some(line))
}

/// Default upper cap for a single streamed Git Smart HTTP RPC body (4 GiB).
/// Overridable via `GRAFT_MAX_GIT_BODY` (in bytes) for tight quotas or tests.
pub const DEFAULT_MAX_GIT_BODY: u64 = 4 << 30;

/// Maximum length of a single chunk-size line (including extensions) or
/// trailer line in `Transfer-Encoding: chunked` framing.
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;

/// Maximum cumulative bytes accepted across trailing headers after the `0`
/// terminating chunk.
const MAX_TRAILER_BYTES: usize = 32 * 1024;

/// Resolve the active streaming Git Smart HTTP body limit in bytes.
#[must_use]
pub fn max_git_body_bytes() -> u64 {
    std::env::var("GRAFT_MAX_GIT_BODY")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_GIT_BODY)
}

/// Closed HTTP/1.1 request body framing parsed from headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFraming {
    Empty {},
    ContentLength(u64),
    Chunked {},
}

/// Closed expectation toggle for `Expect: 100-continue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectContinue {
    None {},
    Requested {},
}

#[must_use]
fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

#[must_use]
fn trim_http_ows(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

/// Transfer-Encoding state for the strict header validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransferEncodingState {
    Absent {},
    Chunked {},
}

/// Validation failure for [`HttpHeaderValidator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpHeaderError {
    /// Malformed, ambiguous, or unsafe HTTP/1.1 header framing.
    Malformed {},
}

/// Strict incremental validator for HTTP/1.1 request header lines.
///
/// Rejects malformed lines, non-token header names, control characters in
/// header values, invalid/conflicting `Content-Length`, malformed or duplicate
/// `Transfer-Encoding`, and simultaneous `Transfer-Encoding` +
/// `Content-Length` (request smuggling / framing ambiguity).
#[derive(Debug)]
pub struct HttpHeaderValidator {
    content_length: Option<u64>,
    transfer_encoding: TransferEncodingState,
    expect: ExpectContinue,
}

impl Default for HttpHeaderValidator {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpHeaderValidator {
    #[must_use]
    pub fn new() -> Self {
        Self {
            content_length: None,
            transfer_encoding: TransferEncodingState::Absent {},
            expect: ExpectContinue::None {},
        }
    }

    /// Validate and parse one header line (without trailing CRLF/LF).
    ///
    /// Returns the original header name (case preserved) and trimmed value.
    pub fn parse_header_line(&mut self, line: &str) -> Result<(String, String), HttpHeaderError> {
        let bad = || HttpHeaderError::Malformed {};
        if line.contains('\r') || line.contains('\n') {
            return Err(bad());
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(bad());
        };
        if k.is_empty() || !k.bytes().all(is_http_token_byte) {
            return Err(bad());
        }
        let ows_value = trim_http_ows(v);
        if ows_value.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(bad());
        }
        let key = k.to_string();
        let lower = key.to_ascii_lowercase();
        let is_framing = matches!(lower.as_str(), "content-length" | "transfer-encoding");
        let val = if is_framing {
            ows_value.to_string()
        } else {
            v.trim().to_string()
        };
        match lower.as_str() {
            "content-length" => {
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(bad());
                }
                let parsed = val.parse::<u64>().map_err(|_| bad())?;
                if self.content_length.is_some_and(|prev| prev != parsed) {
                    return Err(bad());
                }
                self.content_length = Some(parsed);
            }
            "transfer-encoding" => {
                if self.transfer_encoding != (TransferEncodingState::Absent {}) {
                    return Err(bad());
                }
                for coding in val.split(',').map(trim_http_ows) {
                    if coding.is_empty() {
                        return Err(bad());
                    }
                    if coding.eq_ignore_ascii_case("chunked")
                        && self.transfer_encoding == (TransferEncodingState::Absent {})
                    {
                        self.transfer_encoding = TransferEncodingState::Chunked {};
                    } else {
                        return Err(bad());
                    }
                }
            }
            "expect" if val.eq_ignore_ascii_case("100-continue") => {
                self.expect = ExpectContinue::Requested {};
            }
            _ => {}
        }
        Ok((key, val))
    }

    /// Finalize framing after the blank line terminator.
    pub fn finish(self) -> Result<(BodyFraming, ExpectContinue), HttpHeaderError> {
        if self.transfer_encoding != (TransferEncodingState::Absent {})
            && self.content_length.is_some()
        {
            return Err(HttpHeaderError::Malformed {});
        }
        let framing = if self.transfer_encoding == (TransferEncodingState::Chunked {}) {
            BodyFraming::Chunked {}
        } else if let Some(len) = self.content_length {
            if len == 0 {
                BodyFraming::Empty {}
            } else {
                BodyFraming::ContentLength(len)
            }
        } else {
            BodyFraming::Empty {}
        };
        Ok((framing, self.expect))
    }
}

/// Closed internal chunked-reader state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    NeedSize {},
    Reading(u64),
    Done {},
}

/// Streaming reader over either a `Content-Length` or `Transfer-Encoding:
/// chunked` HTTP/1.1 request body with an enforced byte limit.
pub struct FramedBodyReader<'a, R: BufRead> {
    reader: &'a mut R,
    framing: BodyFraming,
    remaining_cl: u64,
    chunk_state: ChunkState,
    bytes_read: u64,
    max_bytes: u64,
    limit_state: LimitState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LimitState {
    WithinLimit {},
    Exceeded {},
}

impl<'a, R: BufRead> FramedBodyReader<'a, R> {
    /// Construct a streaming body reader enforcing `max_bytes`.
    pub fn new(reader: &'a mut R, framing: BodyFraming, max_bytes: u64) -> Self {
        let remaining_cl = match framing {
            BodyFraming::ContentLength(n) => n,
            BodyFraming::Empty {} | BodyFraming::Chunked {} => 0,
        };
        Self {
            reader,
            framing,
            remaining_cl,
            chunk_state: ChunkState::NeedSize {},
            bytes_read: 0,
            max_bytes,
            limit_state: LimitState::WithinLimit {},
        }
    }

    /// True if reading terminated because the body exceeded `max_bytes`.
    #[must_use]
    pub fn exceeded_limit(&self) -> bool {
        self.limit_state == (LimitState::Exceeded {})
    }

    fn read_line_bounded(&mut self, max_len: usize) -> io::Result<Option<String>> {
        let mut line = String::new();
        let n = self
            .reader
            .by_ref()
            .take((max_len + 1) as u64)
            .read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        if n > max_len || (!line.ends_with('\n') && n == max_len) {
            self.limit_state = LimitState::Exceeded {};
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk framing line too large",
            ));
        }
        Ok(Some(line))
    }

    fn read_chunked(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.chunk_state {
                ChunkState::Done {} => return Ok(0),
                ChunkState::NeedSize {} => {
                    let Some(line) = self.read_line_bounded(MAX_CHUNK_LINE_BYTES)? else {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "chunked: unexpected eof reading size",
                        ));
                    };
                    let size_str = line.trim().split(';').next().unwrap_or("").trim();
                    let size = u64::from_str_radix(size_str, 16).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "bad chunk size")
                    })?;
                    if size == 0 {
                        let mut trailer_total = 0usize;
                        while let Some(trailer) = self.read_line_bounded(MAX_CHUNK_LINE_BYTES)? {
                            if trailer == "\r\n" || trailer == "\n" {
                                break;
                            }
                            trailer_total = trailer_total.saturating_add(trailer.len());
                            if trailer_total > MAX_TRAILER_BYTES {
                                self.limit_state = LimitState::Exceeded {};
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "chunked trailers too large",
                                ));
                            }
                        }
                        self.chunk_state = ChunkState::Done {};
                        return Ok(0);
                    }
                    if self.bytes_read.saturating_add(size) > self.max_bytes {
                        self.limit_state = LimitState::Exceeded {};
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "request body too large",
                        ));
                    }
                    self.chunk_state = ChunkState::Reading(size);
                }
                ChunkState::Reading(rem) => {
                    let to_read = usize::try_from(rem).unwrap_or(usize::MAX).min(buf.len());
                    if to_read == 0 {
                        return Ok(0);
                    }
                    let n = self.reader.read(&mut buf[..to_read])?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "chunked: unexpected eof in data",
                        ));
                    }
                    self.bytes_read = self.bytes_read.saturating_add(n as u64);
                    let next_rem = rem - n as u64;
                    if next_rem == 0 {
                        let mut crlf = [0u8; 2];
                        self.reader.read_exact(&mut crlf)?;
                        self.chunk_state = ChunkState::NeedSize {};
                    } else {
                        self.chunk_state = ChunkState::Reading(next_rem);
                    }
                    return Ok(n);
                }
            }
        }
    }
}

impl<R: BufRead> Read for FramedBodyReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self.framing {
            BodyFraming::Empty {} => Ok(0),
            BodyFraming::ContentLength(total) => {
                if total > self.max_bytes {
                    self.limit_state = LimitState::Exceeded {};
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "request body too large",
                    ));
                }
                if self.remaining_cl == 0 {
                    return Ok(0);
                }
                let to_read = usize::try_from(self.remaining_cl)
                    .unwrap_or(usize::MAX)
                    .min(buf.len());
                let n = self.reader.read(&mut buf[..to_read])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "short request body",
                    ));
                }
                self.remaining_cl -= n as u64;
                self.bytes_read = self.bytes_read.saturating_add(n as u64);
                Ok(n)
            }
            BodyFraming::Chunked {} => self.read_chunked(buf),
        }
    }
}

/// Write one non-empty HTTP/1.1 chunk frame.
pub fn write_chunk<W: Write>(w: &mut W, data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    write!(w, "{:x}\r\n", data.len())?;
    w.write_all(data)?;
    w.write_all(b"\r\n")
}

/// Terminate an HTTP/1.1 chunked stream and flush.
pub fn finish_chunked<W: Write>(w: &mut W) -> io::Result<()> {
    w.write_all(b"0\r\n\r\n")?;
    w.flush()
}

/// Outcome of parsing an HTTP `Range: bytes=...` request header (#11, #40).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeParseResult {
    /// No `Range` header (or unsupported non-bytes / multi-range syntax: serve 200 full body).
    None {},
    /// Valid inclusive byte range `[start, end]` within `[0, total_len - 1]`.
    Satisfiable { start: u64, end: u64 },
    /// Syntactically valid single byte range that cannot be satisfied (serve 416).
    Unsatisfiable {},
}

/// Parse an RFC 9110 single-range `Range: bytes=...` header against `total_len`.
#[must_use]
pub fn parse_http_range(header: Option<&str>, total_len: u64) -> RangeParseResult {
    let Some(raw) = header.map(str::trim).filter(|s| !s.is_empty()) else {
        return RangeParseResult::None {};
    };
    let Some((unit, spec)) = raw.split_once('=') else {
        return RangeParseResult::None {};
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return RangeParseResult::None {};
    }
    let spec = spec.trim();
    if spec.contains(',') {
        return RangeParseResult::None {};
    }
    let Some((a, b)) = spec.split_once('-') else {
        return RangeParseResult::None {};
    };
    let a = a.trim();
    let b = b.trim();
    if a.is_empty() && b.is_empty() {
        return RangeParseResult::None {};
    }
    if total_len == 0 {
        return RangeParseResult::Unsatisfiable {};
    }
    if a.is_empty() {
        let Ok(suffix) = b.parse::<u64>() else {
            return RangeParseResult::None {};
        };
        if suffix == 0 {
            return RangeParseResult::Unsatisfiable {};
        }
        let start = total_len.saturating_sub(suffix);
        return RangeParseResult::Satisfiable {
            start,
            end: total_len - 1,
        };
    }
    let Ok(start) = a.parse::<u64>() else {
        return RangeParseResult::None {};
    };
    if start >= total_len {
        return RangeParseResult::Unsatisfiable {};
    }
    if b.is_empty() {
        return RangeParseResult::Satisfiable {
            start,
            end: total_len - 1,
        };
    }
    let Ok(end) = b.parse::<u64>() else {
        return RangeParseResult::None {};
    };
    if end < start {
        return RangeParseResult::Unsatisfiable {};
    }
    RangeParseResult::Satisfiable {
        start,
        end: end.min(total_len - 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn chunked_reader_streams_multiple_chunks_and_enforces_limit() {
        let raw = b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Trailer: ok\r\n\r\n";
        let mut cursor = Cursor::new(&raw[..]);
        let mut r = FramedBodyReader::new(&mut cursor, BodyFraming::Chunked {}, 64);
        let mut out = String::new();
        r.read_to_string(&mut out).unwrap();
        assert_eq!(out, "hello world");
        assert!(!r.exceeded_limit());

        let mut cursor2 = Cursor::new(&raw[..]);
        let mut r2 = FramedBodyReader::new(&mut cursor2, BodyFraming::Chunked {}, 8);
        let mut out2 = Vec::new();
        assert!(r2.read_to_end(&mut out2).is_err());
        assert!(r2.exceeded_limit());
    }

    #[test]
    fn chunked_reader_rejects_oversized_extension_and_trailer_lines() {
        let giant_ext = format!(
            "2;ext={}\r\nhi\r\n0\r\n\r\n",
            "a".repeat(MAX_CHUNK_LINE_BYTES + 64)
        );
        let mut cur = Cursor::new(giant_ext.as_bytes());
        let mut r = FramedBodyReader::new(&mut cur, BodyFraming::Chunked {}, 1024);
        let mut out = Vec::new();
        assert!(r.read_to_end(&mut out).is_err());
        assert!(r.exceeded_limit());

        let giant_trailer = format!(
            "2\r\nhi\r\n0\r\nX-Big: {}\r\n\r\n",
            "b".repeat(MAX_CHUNK_LINE_BYTES + 64)
        );
        let mut cur2 = Cursor::new(giant_trailer.as_bytes());
        let mut r2 = FramedBodyReader::new(&mut cur2, BodyFraming::Chunked {}, 1024);
        let mut out2 = Vec::new();
        assert!(r2.read_to_end(&mut out2).is_err());
        assert!(r2.exceeded_limit());

        // Many small trailer lines exceeding total MAX_TRAILER_BYTES.
        let mut many_trailers = String::from("2\r\nhi\r\n0\r\n");
        let line = format!("X-T: {}\r\n", "c".repeat(1000));
        for _ in 0..40 {
            many_trailers.push_str(&line);
        }
        many_trailers.push_str("\r\n");
        let mut cur3 = Cursor::new(many_trailers.as_bytes());
        let mut r3 = FramedBodyReader::new(&mut cur3, BodyFraming::Chunked {}, 1024);
        let mut out3 = Vec::new();
        assert!(r3.read_to_end(&mut out3).is_err());
        assert!(r3.exceeded_limit());
    }

    #[test]
    fn content_length_reader_enforces_exact_bytes_and_limit() {
        let raw = b"abcdefghij";
        let mut cursor = Cursor::new(&raw[..]);
        let mut r = FramedBodyReader::new(&mut cursor, BodyFraming::ContentLength(5), 10);
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"abcde");

        let mut cursor2 = Cursor::new(&raw[..]);
        let mut r2 = FramedBodyReader::new(&mut cursor2, BodyFraming::ContentLength(10), 4);
        let mut out2 = Vec::new();
        assert!(r2.read_to_end(&mut out2).is_err());
        assert!(r2.exceeded_limit());
    }

    #[test]
    fn bounded_line_and_constant_time_secret_work() {
        assert!(constant_time_eq_secret("secret-abc", "secret-abc"));
        assert!(!constant_time_eq_secret("secret-abc", "secret-abd"));
        assert!(!constant_time_eq_secret("short", "much-longer-secret"));

        let ok_raw = b"GET /healthz HTTP/1.1\r\n";
        let mut cur = Cursor::new(&ok_raw[..]);
        assert_eq!(
            read_bounded_line(&mut cur, 64).unwrap().as_deref(),
            Some("GET /healthz HTTP/1.1\r\n")
        );

        let huge = format!("X-Huge: {}\r\n", "a".repeat(200));
        let mut cur2 = Cursor::new(huge.as_bytes());
        assert!(matches!(
            read_bounded_line(&mut cur2, 64),
            Err(BoundedLineErr::TooLong {})
        ));
    }

    #[test]
    fn parse_http_range_handles_standard_and_unsatisfiable_ranges() {
        assert_eq!(parse_http_range(None, 100), RangeParseResult::None {});
        assert_eq!(
            parse_http_range(Some("bytes=0-9"), 100),
            RangeParseResult::Satisfiable { start: 0, end: 9 }
        );
        assert_eq!(
            parse_http_range(Some("bytes=90-500"), 100),
            RangeParseResult::Satisfiable { start: 90, end: 99 }
        );
        assert_eq!(
            parse_http_range(Some("bytes=95-"), 100),
            RangeParseResult::Satisfiable { start: 95, end: 99 }
        );
        assert_eq!(
            parse_http_range(Some("bytes=-10"), 100),
            RangeParseResult::Satisfiable { start: 90, end: 99 }
        );
        assert_eq!(
            parse_http_range(Some("bytes=-500"), 100),
            RangeParseResult::Satisfiable { start: 0, end: 99 }
        );
        assert_eq!(
            parse_http_range(Some("bytes=100-110"), 100),
            RangeParseResult::Unsatisfiable {}
        );
        assert_eq!(
            parse_http_range(Some("bytes=20-10"), 100),
            RangeParseResult::Unsatisfiable {}
        );
        assert_eq!(
            parse_http_range(Some("bytes=-0"), 100),
            RangeParseResult::Unsatisfiable {}
        );
        assert_eq!(
            parse_http_range(Some("bytes=0-0"), 0),
            RangeParseResult::Unsatisfiable {}
        );
        assert_eq!(
            parse_http_range(Some("bytes=0-1, 5-6"), 100),
            RangeParseResult::None {}
        );
    }

    #[test]
    fn buffered_body_budget_enforces_cap_and_releases_on_drop() {
        let budget = BufferedBodyBudget::new(100);
        let mut first = budget.try_acquire(60).expect("within budget");
        assert_eq!(budget.in_use(), 60);
        assert!(budget.try_acquire(41).is_none(), "aggregate cap exceeded");
        // Growing an existing reservation is checked atomically too.
        assert!(!first.try_reserve(41));
        assert_eq!(first.reserved(), 60);
        assert!(first.try_reserve(30), "grow up to the cap");
        assert_eq!(budget.in_use(), 90);
        assert!(budget.try_acquire(11).is_none());
        drop(first);
        assert_eq!(budget.in_use(), 0, "RAII drop returns bytes");
        let second = budget.try_acquire(100).expect("full cap available again");
        assert_eq!(budget.in_use(), 100);
        drop(second);
        assert_eq!(budget.in_use(), 0);

        // Process-wide global budget rejects over-cap reservations and returns
        // bytes on RAII drop.
        let before = buffered_body_bytes_in_use();
        assert!(
            try_acquire_buffered_body(GLOBAL_BUFFERED_BODY_BUDGET_BYTES.saturating_add(1))
                .is_none()
        );
        let guard = try_acquire_buffered_body(64).expect("small global reservation");
        assert!(buffered_body_bytes_in_use() >= before.saturating_add(64));
        drop(guard);
        assert_eq!(buffered_body_bytes_in_use(), before);
    }
}
