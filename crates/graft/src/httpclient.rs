//! Minimal HTTP/1.1 client built only from `std::net::TcpStream`.
//!
//! The Go CLI uses `net/http`; the Rust cutover must not add crates, so this
//! module implements just enough of HTTP/1.1 for JSON API calls:
//!
//! - absolute `http://host[:port][/prefix]` URLs (TLS is out of scope for the
//!   std-only spike),
//! - request bodies with `Content-Length`,
//! - response bodies framed by `Content-Length`, `Transfer-Encoding: chunked`
//!   or connection close,
//! - the `X-Graft-Actor` header used by `land`.

use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use graft_core::tls::ClientTransportStream;

/// A completed HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// HTTP status code.
    pub status: u16,
    /// Raw response body bytes.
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

/// Transport scheme for [`Origin`]. Closed ADT (no bool flag).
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

/// Parsed origin portion of a base URL.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Origin {
    scheme: Scheme,
    host: String,
    port: u16,
    /// Optional path prefix, e.g. `/graft` (no trailing slash).
    prefix: String,
}

/// Blocking HTTP/1.1 JSON client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpClient {
    origin: Origin,
    actor: String,
    token: String,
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
        })
    }

    /// Attach a Bearer token (`Authorization: Bearer <token>`).
    #[must_use]
    pub fn with_token(mut self, token: &str) -> Self {
        self.token = token.to_owned();
        self
    }

    /// The configured base URL as supplied by the caller.
    pub fn base_url(&self) -> String {
        format!(
            "{}://{}{}{}",
            self.origin.scheme.as_str(),
            format_host(&self.origin.host),
            port_suffix(self.origin.scheme, self.origin.port),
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
        tcp.set_read_timeout(Some(read_timeout))
            .map_err(|e| HttpError::Io(e.to_string()))?;
        tcp.set_write_timeout(Some(write_timeout))
            .map_err(|e| HttpError::Io(e.to_string()))?;
        match self.origin.scheme {
            Scheme::Http {} => Ok(ClientTransportStream::Plain(tcp)),
            Scheme::Https {} => {
                graft_core::tls::connect_tls(tcp, &self.origin.host).map_err(HttpError::Connect)
            }
        }
    }

    /// Perform a request to `path` (an absolute API path beginning with `/`).
    ///
    /// `body` is serialized JSON when `Some`; the caller supplies the bytes so
    /// this module stays free of serde concerns.
    pub fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<Response, HttpError> {
        self.request_with_type(method, path, body, "application/json")
    }

    /// Perform a request with an explicit `Content-Type` (raw artifact bytes).
    pub fn request_bytes(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        content_type: &str,
    ) -> Result<Response, HttpError> {
        self.request_with_type(method, path, Some(body), content_type)
    }

    fn request_with_type(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        content_type: &str,
    ) -> Result<Response, HttpError> {
        let target = format!("{}{}", self.origin.prefix, path);
        // Match the Go client's generous 5-minute overall budget with per-read
        // timeouts; loopback tests complete instantly.
        let mut stream = self.connect(Duration::from_secs(300), Duration::from_secs(300))?;

        let host_header = format!(
            "{}{}",
            format_host(&self.origin.host),
            port_suffix(self.origin.scheme, self.origin.port)
        );
        let mut request = Vec::with_capacity(256 + body.map_or(0, <[u8]>::len));
        write!(request, "{method} {target} HTTP/1.1\r\n").map_err(io_err)?;
        write!(request, "Host: {host_header}\r\n").map_err(io_err)?;
        write!(request, "Accept: application/json\r\n").map_err(io_err)?;
        write!(request, "Connection: close\r\n").map_err(io_err)?;
        if let Some(payload) = body {
            write!(request, "Content-Type: {content_type}\r\n").map_err(io_err)?;
            write!(request, "Content-Length: {}\r\n", payload.len()).map_err(io_err)?;
        }
        if !self.actor.is_empty() {
            write!(request, "X-Graft-Actor: {}\r\n", self.actor).map_err(io_err)?;
        }
        if !self.token.is_empty() {
            write!(request, "Authorization: Bearer {}\r\n", self.token).map_err(io_err)?;
        }
        request.extend_from_slice(b"\r\n");
        if let Some(payload) = body {
            request.extend_from_slice(payload);
        }
        stream.write_all(&request).map_err(io_err)?;
        stream.flush().map_err(io_err)?;

        let mut reader = BufReader::new(stream);
        let status = read_response_head(&mut reader)?;
        let payload = read_response_body(&mut reader, status.chunked, status.content_length)?;

        Ok(Response {
            status: status.code,
            body: payload,
        })
    }

    /// Open a streaming SSE `GET` and return the status plus a buffered reader
    /// positioned at the event stream body. The caller drives line framing and
    /// deadline handling. A short read timeout lets the watch loop honor its
    /// `--timeout` budget instead of blocking forever on a quiet stream.
    pub fn open_sse(&self, path: &str) -> Result<SseConnection, HttpError> {
        let target = format!("{}{}", self.origin.prefix, path);
        let mut stream = self.connect(Duration::from_millis(200), Duration::from_secs(30))?;
        let host_header = format!(
            "{}{}",
            format_host(&self.origin.host),
            port_suffix(self.origin.scheme, self.origin.port)
        );
        let mut request = Vec::with_capacity(256);
        write!(request, "GET {target} HTTP/1.1\r\n").map_err(io_err)?;
        write!(request, "Host: {host_header}\r\n").map_err(io_err)?;
        write!(request, "Accept: text/event-stream\r\n").map_err(io_err)?;
        write!(request, "Connection: close\r\n").map_err(io_err)?;
        if !self.actor.is_empty() {
            write!(request, "X-Graft-Actor: {}\r\n", self.actor).map_err(io_err)?;
        }
        if !self.token.is_empty() {
            write!(request, "Authorization: Bearer {}\r\n", self.token).map_err(io_err)?;
        }
        request.extend_from_slice(b"\r\n");
        stream.write_all(&request).map_err(io_err)?;
        stream.flush().map_err(io_err)?;
        let mut reader = BufReader::new(stream);
        let head = read_response_head(&mut reader)?;
        Ok(SseConnection {
            status: head.code,
            reader,
        })
    }
}

/// An open SSE response: HTTP status and a line reader over the event body.
pub struct SseConnection {
    /// HTTP status code (200 for a live stream).
    pub status: u16,
    /// Buffered body reader.
    pub reader: BufReader<ClientTransportStream>,
}

#[derive(Debug)]
struct ResponseHead {
    code: u16,
    content_length: Option<usize>,
    chunked: bool,
}

fn read_response_head<R: BufRead>(reader: &mut R) -> Result<ResponseHead, HttpError> {
    let status_line = read_line(reader)?;
    let code = parse_status_line(&status_line)?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let line = read_line(reader)?;
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = parse_header_line(&line) {
            match name.as_str() {
                "content-length" => {
                    content_length = Some(value.parse::<usize>().map_err(|_| {
                        HttpError::BadResponse(format!("invalid Content-Length {value:?}"))
                    })?);
                }
                "transfer-encoding" => {
                    chunked = value
                        .split(',')
                        .map(str::trim)
                        .any(|coding| coding.eq_ignore_ascii_case("chunked"));
                }
                _ => {}
            }
        }
    }
    Ok(ResponseHead {
        code,
        content_length,
        chunked,
    })
}

fn read_response_body<R: BufRead>(
    reader: &mut R,
    chunked: bool,
    content_length: Option<usize>,
) -> Result<Vec<u8>, HttpError> {
    if chunked {
        read_chunked(reader)
    } else if let Some(length) = content_length {
        let mut buffer = vec![0_u8; length];
        Read::read_exact(reader, &mut buffer).map_err(|e| HttpError::Io(e.to_string()))?;
        Ok(buffer)
    } else {
        let mut buffer = Vec::new();
        Read::read_to_end(reader, &mut buffer).map_err(|e| HttpError::Io(e.to_string()))?;
        Ok(buffer)
    }
}

fn io_err<E: std::fmt::Display>(e: E) -> HttpError {
    HttpError::Io(e.to_string())
}

fn port_suffix(scheme: Scheme, port: u16) -> String {
    if port == scheme.default_port() {
        String::new()
    } else {
        format!(":{port}")
    }
}

/// Format a host for the `Host` header / URL, bracketing IPv6 literals.
fn format_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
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
    if rest.is_empty() {
        return Err(HttpError::InvalidUrl(format!("empty host in {raw:?}")));
    }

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
        let after = &authority[bracket_end + 1..];
        let port = after
            .strip_prefix(':')
            .map(|p| p.parse::<u16>())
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

    let prefix = path_part.trim_end_matches('/').to_owned();
    Ok(Origin {
        scheme,
        host,
        port,
        prefix,
    })
}

/// Read one header line, stripping the trailing CR/LF.
fn read_line<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, HttpError> {
    let mut line = Vec::with_capacity(128);
    reader
        .read_until(b'\n', &mut line)
        .map_err(|e| HttpError::Io(e.to_string()))?;
    if line.is_empty() {
        return Err(HttpError::BadResponse(
            "connection closed before status line".to_owned(),
        ));
    }
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(line)
}

fn parse_status_line(line: &[u8]) -> Result<u16, HttpError> {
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
        .ok_or_else(|| HttpError::BadResponse(format!("missing status code in {text:?}")))?;
    code.parse::<u16>()
        .map_err(|_| HttpError::BadResponse(format!("invalid status code {code:?}")))
}

fn parse_header_line(line: &[u8]) -> Option<(String, String)> {
    let text = String::from_utf8_lossy(line);
    let (name, value) = text.split_once(':')?;
    Some((name.trim().to_ascii_lowercase(), value.trim().to_owned()))
}

/// Decode an HTTP/1.1 chunked body, consuming the terminating chunk and
/// trailing headers.
fn read_chunked<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    loop {
        let size_line = read_line(reader)?;
        let size_text = String::from_utf8_lossy(&size_line);
        let size_hex = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpError::BadResponse(format!("invalid chunk size {size_hex:?}")))?;
        if size == 0 {
            // Consume trailing headers until the empty terminating line.
            loop {
                let trailer = read_line(reader)?;
                if trailer.is_empty() {
                    break;
                }
            }
            break;
        }
        let mut chunk = vec![0_u8; size];
        reader
            .read_exact(&mut chunk)
            .map_err(|e| HttpError::Io(e.to_string()))?;
        body.extend_from_slice(&chunk);
        let mut crlf = [0_u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| HttpError::Io(e.to_string()))?;
        if crlf != [b'\r', b'\n'] {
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
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[derive(Debug, Clone)]
    struct Recorded {
        method: String,
        target: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    fn spawn_raw<F>(respond: F) -> (String, Arc<Mutex<Vec<Recorded>>>)
    where
        F: Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded_for_thread = Arc::clone(&recorded);
        std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let Ok(stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut request_head = Vec::new();
                loop {
                    let mut line = Vec::new();
                    reader.read_until(b'\n', &mut line).expect("read line");
                    if line == b"\r\n" || line.is_empty() {
                        request_head.extend_from_slice(&line);
                        break;
                    }
                    request_head.extend_from_slice(&line);
                }
                let head = String::from_utf8_lossy(&request_head);
                let mut lines = head.lines();
                let request_line = lines.next().unwrap_or_default();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_owned();
                let target = parts.next().unwrap_or_default().to_owned();
                let mut content_length = 0_usize;
                let mut headers = Vec::new();
                for line in head.lines().skip(1) {
                    if let Some((name, value)) = parse_header_line(line.as_bytes()) {
                        if name == "content-length" {
                            content_length = value.parse().unwrap_or(0);
                        }
                        headers.push((name, value));
                    }
                }
                let mut body = vec![0_u8; content_length];
                if content_length > 0 {
                    reader.read_exact(&mut body).expect("body");
                }
                recorded_for_thread.lock().expect("lock").push(Recorded {
                    method,
                    target,
                    headers,
                    body: body.clone(),
                });
                let response = respond(&body);
                let mut stream = reader.into_inner();
                stream.write_all(&response).expect("write");
            }
        });
        (url, recorded)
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
    }

    #[test]
    fn decodes_chunked_response() {
        let body = b"{\"radar\":[1,2]}";
        let mut chunked = Vec::new();
        chunked.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        );
        chunked.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
        chunked.extend_from_slice(body);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        let (url, _) = spawn_raw(move |_| chunked.clone());
        let client = HttpClient::new(&url, "").unwrap();
        let resp = client.request("GET", "/radar", None).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, body);
    }

    #[test]
    fn decodes_chunked_with_extensions_and_trailers() {
        let chunks = ["alpha", "beta-gamma"];
        let mut wire = Vec::new();
        wire.extend_from_slice(b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n");
        for chunk in chunks {
            wire.extend_from_slice(format!("{:x};foo=bar\r\n", chunk.len()).as_bytes());
            wire.extend_from_slice(chunk.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\nX-Trailer: yes\r\n\r\n");
        let (url, _) = spawn_raw(move |_| wire.clone());
        let client = HttpClient::new(&url, "").unwrap();
        let resp = client.request("GET", "/x", None).unwrap();
        assert_eq!(resp.status, 204);
        assert_eq!(resp.body, b"alphabeta-gamma");
    }

    #[test]
    fn read_to_end_when_length_absent() {
        let (url, _) =
            spawn_raw(|_| b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello-eof".to_vec());
        let client = HttpClient::new(&url, "").unwrap();
        let resp = client.request("GET", "/", None).unwrap();
        assert_eq!(resp.body, b"hello-eof");
    }

    #[test]
    fn sends_actor_header() {
        let (url, recorded) =
            spawn_raw(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec());
        let client = HttpClient::new(&url, "actor-42").unwrap();
        client.request("GET", "/x", None).unwrap();
        let reqs = recorded.lock().unwrap();
        let actor = reqs[0]
            .headers
            .iter()
            .find(|(name, _)| name == "x-graft-actor")
            .map(|(_, value)| value.as_str());
        assert_eq!(actor, Some("actor-42"));
    }

    #[test]
    fn parse_base_url_variants() {
        let c = HttpClient::new("http://127.0.0.1:8420", "").unwrap();
        assert_eq!(c.base_url(), "http://127.0.0.1:8420");
        let c = HttpClient::new("http://host.example/graft/", "").unwrap();
        assert_eq!(c.base_url(), "http://host.example/graft");
        let c = HttpClient::new("http://host.example:8080/base", "").unwrap();
        assert_eq!(c.base_url(), "http://host.example:8080/base");
        let c = HttpClient::new("https://graft.chenllm.com/", "").unwrap();
        assert_eq!(c.base_url(), "https://graft.chenllm.com");
        let c = HttpClient::new("https://spawn.chenllm.com:8443/graft/", "").unwrap();
        assert_eq!(c.base_url(), "https://spawn.chenllm.com:8443/graft");
        assert!(HttpClient::new("ftp://host", "").is_err());
    }

    #[test]
    fn bad_port_is_rejected() {
        assert!(HttpClient::new("http://host:notaport", "").is_err());
    }

    #[test]
    fn connection_refused_is_transport_error() {
        // Bind and immediately close to obtain a free port with no listener.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let client = HttpClient::new(&format!("http://127.0.0.1:{port}"), "").unwrap();
        assert!(client.request("GET", "/", None).is_err());
    }
}
