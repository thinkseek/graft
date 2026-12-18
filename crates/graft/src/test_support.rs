//! Loopback mock HTTP server for CLI round-trip tests.
//!
//! This module is compiled only under `#[cfg(test)]` and uses `std::net`
//! directly; it never touches the network beyond `127.0.0.1`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

/// A recorded HTTP request received by the mock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestRecord {
    /// Request method.
    pub method: String,
    /// Request target (path plus query).
    pub target: String,
    /// Lower-cased header name/value pairs.
    pub headers: Vec<(String, String)>,
    /// Raw request body.
    pub body: Vec<u8>,
}

/// A scripted mock response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockReply {
    /// HTTP status code.
    pub status: u16,
    /// Response body bytes.
    pub body: Vec<u8>,
    /// When true, frame the body with `Transfer-Encoding: chunked`.
    pub chunked: bool,
}

impl MockReply {
    /// A `Content-Length`-framed JSON response.
    pub fn json(status: u16, body: &str) -> Self {
        Self {
            status,
            body: body.as_bytes().to_vec(),
            chunked: false,
        }
    }

    /// A chunked JSON response.
    pub fn chunked_json(body: &str) -> Self {
        Self {
            status: 200,
            body: body.as_bytes().to_vec(),
            chunked: true,
        }
    }
}

/// A running loopback mock server with a shared request log.
pub struct MockServer {
    /// Base URL of the mock, e.g. `http://127.0.0.1:<port>`.
    pub base_url: String,
    /// Every request the mock accepted, in arrival order.
    pub requests: Arc<Mutex<Vec<RequestRecord>>>,
}

impl MockServer {
    /// Bind an ephemeral loopback port and serve requests on a background
    /// thread, invoking `handler` for each accepted connection.
    pub fn start<F>(handler: F) -> Self
    where
        F: Fn(&RequestRecord) -> MockReply + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock listener");
        let base_url = format!("http://{}", listener.local_addr().expect("local addr"));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let handler = Arc::new(handler);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let Some(record) = read_request(&stream) else {
                    continue;
                };
                recorded.lock().expect("request lock").push(record.clone());
                let reply = handler(&record);
                let _ = write_reply(&stream, &reply);
            }
        });
        Self { base_url, requests }
    }
}

fn read_request(stream: &std::net::TcpStream) -> Option<RequestRecord> {
    let cloned = stream.try_clone().ok()?;
    let mut reader = BufReader::new(cloned);
    let mut head = Vec::new();
    loop {
        let mut line = Vec::new();
        reader.read_until(b'\n', &mut line).ok()?;
        if line.is_empty() {
            return None;
        }
        if line == b"\r\n" {
            break;
        }
        head.extend_from_slice(&line);
    }
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();

    let mut headers = Vec::new();
    let mut content_length = 0_usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_owned();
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
    Some(RequestRecord {
        method,
        target,
        headers,
        body,
    })
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        _ => "OK",
    }
}

fn write_reply(stream: &std::net::TcpStream, reply: &MockReply) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(256 + reply.body.len());
    writeln!(
        out,
        "HTTP/1.1 {} {}\r",
        reply.status,
        reason_phrase(reply.status)
    )?;
    out.extend_from_slice(b"Content-Type: application/json\r\n");
    out.extend_from_slice(b"Connection: close\r\n");
    if reply.chunked {
        out.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
        let mut size_line = format!("{:x}\r\n", reply.body.len()).into_bytes();
        out.append(&mut size_line);
        out.extend_from_slice(&reply.body);
        out.extend_from_slice(b"\r\n0\r\n\r\n");
    } else {
        writeln!(out, "Content-Length: {}\r", reply.body.len())?;
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&reply.body);
    }
    let mut writer = stream;
    writer.write_all(&out)?;
    writer.flush()
}
