//! Shared HTTP/1.1 streaming body framing and chunked-transfer helpers.
//!
//! Used by both `graft-cp` (request head/body framing & DP reverse proxy) and
//! `graft-dp` (streaming Smart HTTP `git-receive-pack` / `git-upload-pack`) so
//! large packfiles and clones never buffer whole payloads in memory.

use std::io::{self, BufRead, Read, Write};

use sha2::{Digest, Sha256};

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
}
