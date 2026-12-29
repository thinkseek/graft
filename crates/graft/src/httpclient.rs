//! Minimal HTTP/1.1 client built over `std::net::TcpStream` + `graft_core::tls`.
//!
//! Supports `http://` and `https://` origins, HTTP/1.1 keep-alive connection
//! reuse with transparent stale-socket recovery, `Accept-Encoding: gzip` with
//! bounded `flate2` decompression, `Content-Length` / `Transfer-Encoding:
//! chunked` / EOF framing, and streaming SSE connections.

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;
use std::time::Duration;

use flate2::read::MultiGzDecoder;
use graft_core::tls::ClientTransportStream;

/// Hard cap on decompressed `Content-Encoding: gzip` bodies (64 MiB) to stop
/// zip-bomb OOMs while accommodating large JSON payloads.
const DEFAULT_MAX_GZIP_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(300);

/// A completed HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// HTTP status code.
    pub status: u16,
    /// Decoded response body bytes.
    pub body: Vec<u8>,
}

/// Transport-level failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    /// The base URL could not be parsed or uses an unsupported scheme.
    InvalidUrl(String),
    /// The TCP connection could not be established.
    Connect(String),
    /// An I/O failure while sending or receiving.
    Io(String),
    /// The response bytes were not a valid HTTP/1.x message.
    BadResponse(String),
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::InvalidUrl(m) => write!(f, "invalid server URL: {m}"),
            HttpError::Connect(m) => write!(f, "connect failed: {m}"),
            HttpError::Io(m) => write!(f, "I/O error: {m}"),
            HttpError::BadResponse(m) => write!(f, "malformed HTTP response: {m}"),
        }
    }
}

impl std::error::Error for HttpError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Http {},
    Https {},
}

impl Scheme {
    fn as_str(self) -> &'static str {
        match self {
            Scheme::Http {} => "http",
            Scheme::Https {} => "https",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Scheme::Http {} => 80,
            Scheme::Https {} => 443,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Origin {
    scheme: Scheme,
    host: String,
    port: u16,
    prefix: String,
}

impl Origin {
    fn host_header(&self) -> String {
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == self.scheme.default_port() {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Blocking HTTP/1.1 client with single-slot keep-alive connection reuse.
pub struct HttpClient {
    origin: Origin,
    actor: String,
    token: String,
    max_decompressed_bytes: usize,
    idle: Mutex<Option<BufReader<ClientTransportStream>>>,
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClient")
            .field("origin", &self.origin)
            .field("actor", &self.actor)
            .field("has_token", &!self.token.is_empty())
            .finish()
    }
}

impl Clone for HttpClient {
    fn clone(&self) -> Self {
        Self {
            origin: self.origin.clone(),
            actor: self.actor.clone(),
            token: self.token.clone(),
            max_decompressed_bytes: self.max_decompressed_bytes,
            idle: Mutex::new(None),
        }
    }
}

impl HttpClient {
    /// Create a client for `base_url` (e.g. `http://127.0.0.1:8420`) and an
    /// optional actor identity.
    pub fn new(base_url: &str, actor: &str) -> Result<Self, HttpError> {
        let origin = parse_base_url(base_url)?;
        if actor.chars().any(char::is_control) {
            return Err(HttpError::InvalidUrl(
                "actor contains control characters".to_owned(),
            ));
        }
        Ok(Self {
            origin,
            actor: actor.to_owned(),
            token: String::new(),
            max_decompressed_bytes: DEFAULT_MAX_GZIP_DECOMPRESSED_BYTES,
            idle: Mutex::new(None),
        })
    }

    /// Attach a Bearer token (`Authorization: Bearer <token>`).
    #[must_use]
    pub fn with_token(mut self, token: &str) -> Self {
        self.token = token.to_owned();
        self
    }

    #[cfg(test)]
    #[must_use]
    fn with_max_decompressed_bytes(mut self, max_bytes: usize) -> Self {
        self.max_decompressed_bytes = max_bytes;
        self
    }

    /// The configured base URL as supplied by the caller.
    pub fn base_url(&self) -> String {
        format!(
            "{}://{}{}",
            self.origin.scheme.as_str(),
            self.origin.host_header(),
            self.origin.prefix
        )
    }

    fn connect(
        &self,
        read_timeout: Duration,
        write_timeout: Duration,
    ) -> Result<ClientTransportStream, HttpError> {
        let tcp = TcpStream::connect((self.origin.host.as_str(), self.origin.port))
            .map_err(|e| HttpError::Connect(e.to_string()))?;
        let _ = tcp.set_nodelay(true);
        tcp.set_read_timeout(Some(read_timeout)).map_err(io_err)?;
        tcp.set_write_timeout(Some(write_timeout)).map_err(io_err)?;
        match self.origin.scheme {
            Scheme::Http {} => Ok(ClientTransportStream::Plain(tcp)),
            Scheme::Https {} => {
                graft_core::tls::connect_tls(tcp, &self.origin.host).map_err(HttpError::Connect)
            }
        }
    }

    fn take_idle(&self) -> Option<BufReader<ClientTransportStream>> {
        let reader = self.idle.lock().unwrap_or_else(|e| e.into_inner()).take()?;
        (reader.buffer().is_empty() && is_idle_stream_usable(reader.get_ref())).then_some(reader)
    }

    fn return_idle(&self, reader: BufReader<ClientTransportStream>) {
        if reader.buffer().is_empty() {
            *self.idle.lock().unwrap_or_else(|e| e.into_inner()) = Some(reader);
        }
    }

    fn build_request_head(&self, opts: &RequestHeadOpts<'_>) -> Result<(Vec<u8>, bool), HttpError> {
        let has_hdr = |needle: &str| {
            opts.extra
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case(needle))
        };
        let client_close = opts
            .extra
            .iter()
            .rfind(|(k, _)| k.eq_ignore_ascii_case("connection"))
            .map_or_else(
                || opts.connection.eq_ignore_ascii_case("close"),
                |(_, v)| header_has_token(v, "close"),
            );

        let mut head = Vec::with_capacity(256);
        write!(
            head,
            "{} {}{} HTTP/1.1\r\nHost: {}\r\n",
            opts.method,
            self.origin.prefix,
            opts.path,
            self.origin.host_header()
        )
        .map_err(io_err)?;
        if !has_hdr("accept") {
            write!(head, "Accept: {}\r\n", opts.accept).map_err(io_err)?;
        }
        if opts.gzip && !has_hdr("accept-encoding") {
            head.extend_from_slice(b"Accept-Encoding: gzip\r\n");
        }
        if !has_hdr("connection") {
            write!(head, "Connection: {}\r\n", opts.connection).map_err(io_err)?;
        }
        for &(name, value) in opts.extra {
            write!(head, "{name}: {value}\r\n").map_err(io_err)?;
        }
        if let Some(len) = opts.body_len {
            write!(head, "Content-Length: {len}\r\n").map_err(io_err)?;
        }
        if !self.actor.is_empty() {
            write!(head, "X-Graft-Actor: {}\r\n", self.actor).map_err(io_err)?;
        }
        if !self.token.is_empty() {
            write!(head, "Authorization: Bearer {}\r\n", self.token).map_err(io_err)?;
        }
        head.extend_from_slice(b"\r\n");
        Ok((head, client_close))
    }

    /// Perform a JSON API request to `path` (an absolute path beginning with `/`).
    pub fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<Response, HttpError> {
        let headers: &[(&str, &str)] = if body.is_some() {
            &[("Content-Type", "application/json")]
        } else {
            &[]
        };
        self.request_with_headers(method, path, body, headers)
    }

    /// Perform a request with an explicit `Content-Type` (raw artifact bytes).
    pub fn request_bytes(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        content_type: &str,
    ) -> Result<Response, HttpError> {
        self.request_with_headers(method, path, Some(body), &[("Content-Type", content_type)])
    }

    /// Perform a request with explicit extra headers (overrides default
    /// `Accept`, `Accept-Encoding`, or `Connection` when supplied).
    pub fn request_with_headers(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        extra_headers: &[(&str, &str)],
    ) -> Result<Response, HttpError> {
        let (head_bytes, client_close) = self.build_request_head(&RequestHeadOpts {
            method,
            path,
            body_len: body.map(<[u8]>::len),
            accept: "application/json",
            connection: "keep-alive",
            gzip: true,
            extra: extra_headers,
        })?;
        let idempotent = is_idempotent(method);
        let (mut reader, mut reused) = match self.take_idle() {
            Some(r) => (r, true),
            None => (
                BufReader::new(self.connect(DEFAULT_IO_TIMEOUT, DEFAULT_IO_TIMEOUT)?),
                false,
            ),
        };

        loop {
            match self.exchange(&mut reader, method, &head_bytes, body, client_close) {
                Ok((response, keep_alive)) => {
                    if keep_alive {
                        self.return_idle(reader);
                    }
                    return Ok(response);
                }
                Err(AttemptError::StaleBeforeBody(_)) if reused => {
                    reused = false;
                    reader = BufReader::new(self.connect(DEFAULT_IO_TIMEOUT, DEFAULT_IO_TIMEOUT)?);
                }
                Err(AttemptError::StaleBeforeHeaders(_)) if reused && idempotent => {
                    reused = false;
                    reader = BufReader::new(self.connect(DEFAULT_IO_TIMEOUT, DEFAULT_IO_TIMEOUT)?);
                }
                Err(err) => return Err(err.into_http()),
            }
        }
    }

    fn exchange(
        &self,
        reader: &mut BufReader<ClientTransportStream>,
        method: &str,
        head_bytes: &[u8],
        body: Option<&[u8]>,
        client_close: bool,
    ) -> Result<(Response, bool), AttemptError> {
        let idempotent = is_idempotent(method);
        let stream = reader.get_mut();
        stream.write_all(head_bytes).map_err(|err| {
            if is_stale_io_error(&err) && (idempotent || body.is_some()) {
                AttemptError::StaleBeforeBody(io_err(err))
            } else {
                AttemptError::Fatal(io_err(err))
            }
        })?;
        let map_post_head_err = |err: io::Error| {
            if is_stale_io_error(&err) && idempotent {
                AttemptError::StaleBeforeHeaders(io_err(err))
            } else {
                AttemptError::Fatal(io_err(err))
            }
        };
        if let Some(payload) = body {
            stream.write_all(payload).map_err(map_post_head_err)?;
        }
        stream.flush().map_err(map_post_head_err)?;

        let head = read_response_head(reader, method)?;
        let raw_body = read_response_body(reader, head.framing).map_err(AttemptError::Fatal)?;
        let decoded = match (head.framing, head.encoding) {
            (ResponseFraming::NoBody {}, _) | (_, ContentEncoding::Identity {}) => raw_body,
            (_, ContentEncoding::Gzip {}) => gunzip_bounded(&raw_body, self.max_decompressed_bytes)
                .map_err(AttemptError::Fatal)?,
        };
        let keep_alive = !client_close
            && head.conn == ConnPolicy::KeepAlive {}
            && !matches!(head.framing, ResponseFraming::UntilEof {})
            && reader.buffer().is_empty();
        Ok((
            Response {
                status: head.code,
                body: decoded,
            },
            keep_alive,
        ))
    }

    /// Open a streaming SSE `GET` and return the status plus a buffered reader
    /// positioned at the event stream body.
    pub fn open_sse(&self, path: &str) -> Result<SseConnection, HttpError> {
        let mut stream = self.connect(Duration::from_millis(200), Duration::from_secs(30))?;
        let (request, _) = self.build_request_head(&RequestHeadOpts {
            method: "GET",
            path,
            body_len: None,
            accept: "text/event-stream",
            connection: "close",
            gzip: false,
            extra: &[],
        })?;
        stream.write_all(&request).map_err(io_err)?;
        stream.flush().map_err(io_err)?;
        let mut reader = BufReader::new(stream);
        let head = read_response_head(&mut reader, "GET").map_err(AttemptError::into_http)?;
        Ok(SseConnection {
            status: head.code,
            reader,
        })
    }
}

struct RequestHeadOpts<'a> {
    method: &'a str,
    path: &'a str,
    body_len: Option<usize>,
    accept: &'a str,
    connection: &'a str,
    gzip: bool,
    extra: &'a [(&'a str, &'a str)],
}

/// An open SSE response: HTTP status and a line reader over the event body.
pub struct SseConnection {
    /// HTTP status code (200 for a live stream).
    pub status: u16,
    /// Buffered body reader.
    pub reader: BufReader<ClientTransportStream>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseFraming {
    NoBody {},
    ContentLength(usize),
    Chunked {},
    UntilEof {},
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContentEncoding {
    Identity {},
    Gzip {},
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnPolicy {
    KeepAlive {},
    Close {},
}

#[derive(Debug)]
struct ResponseHead {
    code: u16,
    framing: ResponseFraming,
    encoding: ContentEncoding,
    conn: ConnPolicy,
}

enum AttemptError {
    StaleBeforeBody(HttpError),
    StaleBeforeHeaders(HttpError),
    Fatal(HttpError),
}

impl AttemptError {
    fn into_http(self) -> HttpError {
        match self {
            AttemptError::StaleBeforeBody(e)
            | AttemptError::StaleBeforeHeaders(e)
            | AttemptError::Fatal(e) => e,
        }
    }
}

fn is_idempotent(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")
}

fn is_stale_io_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
    )
}

fn is_idle_stream_usable(stream: &ClientTransportStream) -> bool {
    let ClientTransportStream::Plain(tcp) = stream else {
        return true;
    };
    if tcp.set_nonblocking(true).is_err() {
        return false;
    }
    let mut byte = [0_u8; 1];
    let usable = matches!(
        tcp.peek(&mut byte),
        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock
    );
    tcp.set_nonblocking(false).is_ok() && usable
}

fn header_has_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

fn read_response_head<R: BufRead>(
    reader: &mut R,
    method: &str,
) -> Result<ResponseHead, AttemptError> {
    let status_line = read_status_line(reader)?;
    let (is_http11, code) = parse_status_line(&status_line).map_err(AttemptError::Fatal)?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut encoding = ContentEncoding::Identity {};
    let mut conn_close = false;
    let mut conn_keep_alive = false;

    loop {
        let line = read_line(reader).map_err(AttemptError::Fatal)?;
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = parse_header_line(&line) else {
            continue;
        };
        match name.as_str() {
            "content-length" => {
                let parsed = value.parse::<usize>().map_err(|_| {
                    AttemptError::Fatal(HttpError::BadResponse(format!(
                        "invalid Content-Length {value:?}"
                    )))
                })?;
                if content_length.is_some_and(|prev| prev != parsed) {
                    return Err(AttemptError::Fatal(HttpError::BadResponse(
                        "conflicting Content-Length headers".to_owned(),
                    )));
                }
                content_length = Some(parsed);
            }
            "transfer-encoding" => {
                for coding in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if coding.eq_ignore_ascii_case("chunked") && !chunked {
                        chunked = true;
                    } else {
                        return Err(AttemptError::Fatal(HttpError::BadResponse(format!(
                            "unsupported Transfer-Encoding {value:?}"
                        ))));
                    }
                }
            }
            "content-encoding" => {
                for coding in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if coding.eq_ignore_ascii_case("identity") {
                        continue;
                    }
                    if matches!(encoding, ContentEncoding::Identity {})
                        && (coding.eq_ignore_ascii_case("gzip")
                            || coding.eq_ignore_ascii_case("x-gzip"))
                    {
                        encoding = ContentEncoding::Gzip {};
                    } else {
                        return Err(AttemptError::Fatal(HttpError::BadResponse(format!(
                            "unsupported Content-Encoding {value:?}"
                        ))));
                    }
                }
            }
            "connection" => {
                conn_close |= header_has_token(&value, "close");
                conn_keep_alive |= header_has_token(&value, "keep-alive");
            }
            _ => {}
        }
    }

    let ambiguous_framing = chunked && content_length.is_some();
    let framing = if method.eq_ignore_ascii_case("HEAD") {
        ResponseFraming::NoBody {}
    } else if chunked {
        ResponseFraming::Chunked {}
    } else if let Some(len) = content_length {
        ResponseFraming::ContentLength(len)
    } else if code == 204 || code == 304 || (100..200).contains(&code) {
        ResponseFraming::NoBody {}
    } else {
        ResponseFraming::UntilEof {}
    };

    let keep_alive = !ambiguous_framing
        && !matches!(framing, ResponseFraming::UntilEof {})
        && !conn_close
        && (is_http11 || conn_keep_alive);

    Ok(ResponseHead {
        code,
        framing,
        encoding,
        conn: if keep_alive {
            ConnPolicy::KeepAlive {}
        } else {
            ConnPolicy::Close {}
        },
    })
}

fn read_response_body<R: BufRead>(
    reader: &mut R,
    framing: ResponseFraming,
) -> Result<Vec<u8>, HttpError> {
    match framing {
        ResponseFraming::NoBody {} => Ok(Vec::new()),
        ResponseFraming::Chunked {} => read_chunked(reader),
        ResponseFraming::ContentLength(length) => {
            let mut buffer = Vec::with_capacity(length.min(64 * 1024));
            reader
                .take(length as u64)
                .read_to_end(&mut buffer)
                .map_err(io_err)?;
            if buffer.len() != length {
                return Err(HttpError::Io(format!(
                    "unexpected EOF: expected {length} body bytes, got {}",
                    buffer.len()
                )));
            }
            Ok(buffer)
        }
        ResponseFraming::UntilEof {} => {
            let mut buffer = Vec::new();
            reader.read_to_end(&mut buffer).map_err(io_err)?;
            Ok(buffer)
        }
    }
}

fn gunzip_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, HttpError> {
    if compressed.is_empty() {
        return Err(HttpError::BadResponse(
            "truncated gzip response body".to_owned(),
        ));
    }
    let mut decoder = MultiGzDecoder::new(compressed);
    let mut out = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        let n = decoder
            .read(&mut chunk)
            .map_err(|e| HttpError::BadResponse(format!("corrupt gzip response: {e}")))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(HttpError::BadResponse(format!(
                "gzip response exceeds maximum decompressed size ({max_bytes} bytes)"
            )));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

fn io_err<E: fmt::Display>(e: E) -> HttpError {
    HttpError::Io(e.to_string())
}

fn parse_base_url(raw: &str) -> Result<Origin, HttpError> {
    let (scheme, rest) = if let Some(r) = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("HTTPS://"))
    {
        (Scheme::Https {}, r)
    } else if let Some(r) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("HTTP://"))
    {
        (Scheme::Http {}, r)
    } else {
        return Err(HttpError::InvalidUrl(format!(
            "only http:// and https:// URLs are supported: {raw:?}"
        )));
    };
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(HttpError::InvalidUrl(format!("empty host in {raw:?}")));
    }

    let default_port = scheme.default_port();
    let (host, port) = if let Some(bracket_end) = authority.find(']') {
        let host = authority
            .strip_prefix('[')
            .and_then(|h| h.get(..bracket_end - 1))
            .ok_or_else(|| HttpError::InvalidUrl(format!("malformed IPv6 host in {raw:?}")))?;
        let port = authority[bracket_end + 1..]
            .strip_prefix(':')
            .map(str::parse::<u16>)
            .transpose()
            .map_err(|_| HttpError::InvalidUrl(format!("invalid port in {raw:?}")))?
            .unwrap_or(default_port);
        (host.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port_text)) if !host.is_empty() => {
                let port = port_text
                    .parse::<u16>()
                    .map_err(|_| HttpError::InvalidUrl(format!("invalid port in {raw:?}")))?;
                (host.to_owned(), port)
            }
            _ => (authority.to_owned(), default_port),
        }
    };
    if host.is_empty() {
        return Err(HttpError::InvalidUrl(format!("empty host in {raw:?}")));
    }

    Ok(Origin {
        scheme,
        host,
        port,
        prefix: path_part.trim_end_matches('/').to_owned(),
    })
}

fn trim_crlf(line: &mut Vec<u8>) {
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
}

fn read_status_line<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, AttemptError> {
    let mut line = Vec::with_capacity(128);
    match reader.read_until(b'\n', &mut line) {
        Ok(0) => Err(AttemptError::StaleBeforeHeaders(HttpError::BadResponse(
            "connection closed before status line".to_owned(),
        ))),
        Ok(_) if !line.ends_with(b"\n") => Err(AttemptError::Fatal(HttpError::BadResponse(
            "truncated HTTP status line".to_owned(),
        ))),
        Ok(_) => {
            trim_crlf(&mut line);
            Ok(line)
        }
        Err(err) if line.is_empty() && is_stale_io_error(&err) => {
            Err(AttemptError::StaleBeforeHeaders(io_err(err)))
        }
        Err(err) => Err(AttemptError::Fatal(io_err(err))),
    }
}

fn read_line<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, HttpError> {
    let mut line = Vec::with_capacity(128);
    reader.read_until(b'\n', &mut line).map_err(io_err)?;
    if line.is_empty() || !line.ends_with(b"\n") {
        return Err(HttpError::BadResponse(
            "connection closed while reading HTTP line".to_owned(),
        ));
    }
    trim_crlf(&mut line);
    Ok(line)
}

fn parse_status_line(line: &[u8]) -> Result<(bool, u16), HttpError> {
    let text = String::from_utf8_lossy(line);
    let mut parts = text.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| HttpError::BadResponse(format!("empty status line {text:?}")))?;
    if !version.starts_with("HTTP/1.") {
        return Err(HttpError::BadResponse(format!(
            "unexpected HTTP version {version:?}"
        )));
    }
    let code = parts
        .next()
        .ok_or_else(|| HttpError::BadResponse(format!("missing status code in {text:?}")))?
        .parse::<u16>()
        .map_err(|_| HttpError::BadResponse(format!("invalid status code in {text:?}")))?;
    Ok((version == "HTTP/1.1", code))
}

fn parse_header_line(line: &[u8]) -> Option<(String, String)> {
    let text = String::from_utf8_lossy(line);
    let (name, value) = text.split_once(':')?;
    Some((name.trim().to_ascii_lowercase(), value.trim().to_owned()))
}

fn read_chunked<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    loop {
        let size_line = read_line(reader)?;
        let size_text = String::from_utf8_lossy(&size_line);
        let size_hex = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpError::BadResponse(format!("invalid chunk size {size_hex:?}")))?;
        if size == 0 {
            while !read_line(reader)?.is_empty() {}
            break;
        }
        let start = body.len();
        reader
            .take(size as u64)
            .read_to_end(&mut body)
            .map_err(io_err)?;
        if body.len() - start != size {
            return Err(HttpError::Io(format!(
                "unexpected EOF in chunked body: expected {size} bytes, got {}",
                body.len() - start
            )));
        }
        let mut crlf = [0_u8; 2];
        reader.read_exact(&mut crlf).map_err(io_err)?;
        if &crlf != b"\r\n" {
            return Err(HttpError::BadResponse(
                "missing CRLF after chunk data".to_owned(),
            ));
        }
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    #[derive(Debug, Clone)]
    struct Recorded {
        method: String,
        target: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    fn read_mock_req(reader: &mut BufReader<TcpStream>) -> Option<Recorded> {
        let mut request_head = Vec::new();
        loop {
            let mut line = Vec::new();
            if reader.read_until(b'\n', &mut line).ok()? == 0 {
                return None;
            }
            if line == b"\r\n" {
                break;
            }
            request_head.extend_from_slice(&line);
        }
        let head = String::from_utf8_lossy(&request_head);
        let mut lines = head.lines();
        let mut parts = lines.next()?.split_whitespace();
        let method = parts.next().unwrap_or_default().to_owned();
        let target = parts.next().unwrap_or_default().to_owned();
        let mut content_length = 0_usize;
        let mut headers = Vec::new();
        for line in lines {
            if let Some((name, value)) = parse_header_line(line.as_bytes()) {
                if name == "content-length" {
                    content_length = value.parse().unwrap_or(0);
                }
                headers.push((name, value));
            }
        }
        let mut body = vec![0_u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut body).ok()?;
        }
        Some(Recorded {
            method,
            target,
            headers,
            body,
        })
    }

    fn spawn_raw<F>(respond: F) -> (String, Arc<Mutex<Vec<Recorded>>>)
    where
        F: Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec = Arc::clone(&recorded);
        std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let Ok(stream) = stream else { break };
                let mut reader = BufReader::new(stream);
                let Some(req) = read_mock_req(&mut reader) else {
                    continue;
                };
                let body = req.body.clone();
                rec.lock().expect("lock").push(req);
                let _ = reader.get_mut().write_all(&respond(&body));
                let _ = reader.get_mut().flush();
            }
        });
        (url, recorded)
    }

    fn gzip_encode(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw).expect("gzip write");
        enc.finish().expect("gzip finish")
    }

    fn gzip_wire(payload: &[u8]) -> Vec<u8> {
        let mut wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        wire.extend_from_slice(payload);
        wire
    }

    #[test]
    fn parses_content_length_response_and_posts_body() {
        let (url, recorded) = spawn_raw(|_| {
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}".to_vec()
        });
        let client = HttpClient::new(&url, "tester").unwrap();
        let resp = client
            .request("POST", "/api/v1/repos", Some(b"{\"a\":1}"))
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"{\"ok\":true}");
        let reqs = recorded.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "POST");
        assert_eq!(reqs[0].target, "/api/v1/repos");
        assert_eq!(reqs[0].body, b"{\"a\":1}");
        assert!(
            reqs[0]
                .headers
                .iter()
                .any(|(k, v)| k == "accept-encoding" && v == "gzip")
        );
    }

    #[test]
    fn decodes_chunked_response() {
        let body = b"{\"radar\":[1,2]}";
        let mut chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        chunked.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
        chunked.extend_from_slice(body);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        let (url, _) = spawn_raw(move |_| chunked.clone());
        let resp = HttpClient::new(&url, "")
            .unwrap()
            .request("GET", "/radar", None)
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, body);
    }

    #[test]
    fn decodes_chunked_with_extensions_and_trailers() {
        let mut wire = b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for chunk in ["alpha", "beta-gamma"] {
            wire.extend_from_slice(format!("{:x};foo=bar\r\n{chunk}\r\n", chunk.len()).as_bytes());
        }
        wire.extend_from_slice(b"0\r\nX-Trailer: yes\r\n\r\n");
        let (url, _) = spawn_raw(move |_| wire.clone());
        let resp = HttpClient::new(&url, "")
            .unwrap()
            .request("GET", "/x", None)
            .unwrap();
        assert_eq!(resp.status, 204);
        assert_eq!(resp.body, b"alphabeta-gamma");
    }

    #[test]
    fn read_to_end_when_length_absent() {
        let (url, _) =
            spawn_raw(|_| b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello-eof".to_vec());
        let resp = HttpClient::new(&url, "")
            .unwrap()
            .request("GET", "/", None)
            .unwrap();
        assert_eq!(resp.body, b"hello-eof");
    }

    #[test]
    fn sends_actor_header() {
        let (url, recorded) =
            spawn_raw(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec());
        HttpClient::new(&url, "actor-42")
            .unwrap()
            .request("GET", "/x", None)
            .unwrap();
        let reqs = recorded.lock().unwrap();
        let actor = reqs[0]
            .headers
            .iter()
            .find(|(name, _)| name == "x-graft-actor")
            .map(|(_, value)| value.as_str());
        assert_eq!(actor, Some("actor-42"));
    }

    #[test]
    fn gzip_decompression_and_accept_encoding_override() {
        let plain = br#"{"changes":[1,2,3,4,5],"status":"compressed"}"#;
        let wire = gzip_wire(&gzip_encode(plain));
        let (url, recorded) = spawn_raw(move |_| wire.clone());
        let client = HttpClient::new(&url, "").unwrap();
        let resp = client.request("GET", "/api/v1/repos", None).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, plain);

        let _ = client.request_with_headers(
            "GET",
            "/api/v1/repos",
            None,
            &[("Accept-Encoding", "identity")],
        );
        let reqs = recorded.lock().unwrap();
        let ae: Vec<&str> = reqs[1]
            .headers
            .iter()
            .filter(|(k, _)| k == "accept-encoding")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(ae, vec!["identity"]);
    }

    #[test]
    fn gzip_fails_closed_on_oversized_and_corrupt_payloads() {
        let bomb = gzip_encode(&vec![b'A'; 4096]);
        let bomb_wire = gzip_wire(&bomb);
        let (url, _) = spawn_raw(move |_| bomb_wire.clone());
        let err = HttpClient::new(&url, "")
            .unwrap()
            .with_max_decompressed_bytes(512)
            .request("GET", "/bomb", None)
            .unwrap_err();
        assert!(
            matches!(err, HttpError::BadResponse(ref m) if m.contains("exceeds maximum decompressed size")),
            "expected decompressed size cap error, got {err:?}"
        );

        for bad in [&bomb[..bomb.len() / 2], b"not-a-valid-gzip-stream", &[]] {
            let wire = gzip_wire(bad);
            let (url, _) = spawn_raw(move |_| wire.clone());
            assert!(matches!(
                HttpClient::new(&url, "")
                    .unwrap()
                    .request("GET", "/bad", None),
                Err(HttpError::BadResponse(_))
            ));
        }
    }

    #[test]
    fn keep_alive_reuses_single_tcp_connection_and_respects_close() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let conn_count = Arc::new(AtomicUsize::new(0));
        let srv_count = Arc::clone(&conn_count);

        let server = std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let Ok(stream) = stream else { break };
                srv_count.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(stream);
                while let Some(req) = read_mock_req(&mut reader) {
                    let close = req.target == "/close";
                    let wire: &[u8] = match req.target.as_str() {
                        "/chunked" => {
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
                        }
                        "/close" => {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nbye!!"
                        }
                        _ => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                    };
                    reader.get_mut().write_all(wire).expect("write");
                    reader.get_mut().flush().expect("flush");
                    if close {
                        break;
                    }
                }
            }
        });

        let client = HttpClient::new(&url, "").unwrap();
        assert_eq!(client.request("GET", "/one", None).unwrap().body, b"ok");
        assert_eq!(client.request("GET", "/chunked", None).unwrap().body, b"{}");
        assert_eq!(
            client.request("GET", "/close", None).unwrap().body,
            b"bye!!"
        );
        assert_eq!(conn_count.load(Ordering::SeqCst), 1);

        assert_eq!(client.request("GET", "/after", None).unwrap().body, b"ok");
        assert_eq!(conn_count.load(Ordering::SeqCst), 2);
        drop(client);
        let _ = server.join();
    }

    #[test]
    fn stale_socket_eof_reconnects_once_cleanly_on_get() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let conn_count = Arc::new(AtomicUsize::new(0));
        let srv_count = Arc::clone(&conn_count);

        let server = std::thread::spawn(move || {
            let (s1, _) = listener.accept().expect("accept 1");
            srv_count.fetch_add(1, Ordering::SeqCst);
            let mut r1 = BufReader::new(s1);
            assert_eq!(read_mock_req(&mut r1).expect("req 1").target, "/first");
            r1.get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
                .expect("write 1");
            r1.get_mut().flush().expect("flush 1");
            // Drop after receiving GET /second with no response headers.
            assert_eq!(
                read_mock_req(&mut r1).expect("req 2 stale").target,
                "/second"
            );
            drop(r1);

            let (s2, _) = listener.accept().expect("accept 2");
            srv_count.fetch_add(1, Ordering::SeqCst);
            let mut r2 = BufReader::new(s2);
            assert_eq!(
                read_mock_req(&mut r2).expect("req 2 retry").target,
                "/second"
            );
            r2.get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntwo")
                .expect("write 2");
            r2.get_mut().flush().expect("flush 2");
        });

        let client = HttpClient::new(&url, "").unwrap();
        assert_eq!(client.request("GET", "/first", None).unwrap().body, b"one");
        assert_eq!(client.request("GET", "/second", None).unwrap().body, b"two");
        assert_eq!(conn_count.load(Ordering::SeqCst), 2);
        let _ = server.join();
    }

    #[test]
    fn non_idempotent_post_does_not_retry_after_body_written() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let conn_count = Arc::new(AtomicUsize::new(0));
        let srv_count = Arc::clone(&conn_count);

        let server = std::thread::spawn(move || {
            let (s1, _) = listener.accept().expect("accept 1");
            srv_count.fetch_add(1, Ordering::SeqCst);
            let mut r1 = BufReader::new(s1);
            let _ = read_mock_req(&mut r1).expect("req 1");
            r1.get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .expect("write 1");
            r1.get_mut().flush().expect("flush 1");
            assert_eq!(read_mock_req(&mut r1).expect("post").method, "POST");
            drop(r1);
        });

        let client = HttpClient::new(&url, "").unwrap();
        assert_eq!(client.request("GET", "/warm", None).unwrap().body, b"ok");
        assert!(
            client
                .request("POST", "/mutate", Some(b"{\"x\":1}"))
                .is_err()
        );
        assert_eq!(conn_count.load(Ordering::SeqCst), 1);
        let _ = server.join();
    }

    #[test]
    fn parse_base_url_variants() {
        let cases = [
            ("http://127.0.0.1:8420", "http://127.0.0.1:8420"),
            ("http://host.example/graft/", "http://host.example/graft"),
            (
                "http://host.example:8080/base",
                "http://host.example:8080/base",
            ),
            ("https://graft.chenllm.com/", "https://graft.chenllm.com"),
            (
                "https://spawn.chenllm.com:8443/graft/",
                "https://spawn.chenllm.com:8443/graft",
            ),
        ];
        for (raw, expected) in cases {
            assert_eq!(HttpClient::new(raw, "").unwrap().base_url(), expected);
        }
        assert!(HttpClient::new("ftp://host", "").is_err());
        assert!(HttpClient::new("http://host:notaport", "").is_err());
    }

    #[test]
    fn connection_refused_is_transport_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let client = HttpClient::new(&format!("http://127.0.0.1:{port}"), "").unwrap();
        assert!(client.request("GET", "/", None).is_err());
    }
}
