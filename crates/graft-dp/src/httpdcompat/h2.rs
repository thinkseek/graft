//! Minimal RFC 9113 HTTP/2 connection handler over a completed TLS stream.
//!
//! The handler owns the h2 framing/HPACK state and reuses the EXISTING
//! [`dispatch::dispatch`] engine: every decoded request becomes a
//! [`crate::httpmod::Request`] (proto `HTTP/2.0`) and every reply (structured
//! or raw HTTP/1.1 bytes) is converted into h2 `HEADERS` + `DATA` frames.
//! There is no duplicated Smart Git/CGI/DAV logic.

use std::collections::HashMap;
use std::io::{BufReader, Read, Write};
use std::sync::Arc;

use graft_core::text::find_subslice;
use graft_core::tls::TransportStream;

use super::dispatch;
use super::hpack::{self, Decoder, HeaderField};
use super::state::State;
use crate::httpmod::{Request, percent_decode, split_target};
use crate::reply::Kind;

const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_PRIORITY: u8 = 0x2;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PING: u8 = 0x6;
const FRAME_GOAWAY: u8 = 0x7;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FRAME_CONTINUATION: u8 = 0x9;

const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

const MAX_FRAME_PAYLOAD: usize = 16384;
const INITIAL_WINDOW: i64 = 65535;
const MAX_CONCURRENT_STREAMS: usize = 128;
const MAX_HEADER_BLOCK: usize = 64 * 1024;
const MAX_BODY: usize = 64 << 20;
const MAX_CONN_BUFFERED_BODY: usize = 64 << 20;

/// Status code + response headers + body handed to the h2 frame writer.
type ResponseParts = (u16, Vec<(String, String)>, Vec<u8>);

/// One decoded HTTP/2 frame.
#[derive(Debug)]
struct Frame {
    kind: u8,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

/// Per-stream assembly/state.
struct StreamState {
    header_block: Vec<u8>,
    block_open: bool,
    body: Vec<u8>,
    end_stream: bool,
    send_window: i64,
}

impl StreamState {
    fn new() -> Self {
        StreamState {
            header_block: Vec::new(),
            block_open: false,
            body: Vec::new(),
            end_stream: false,
            send_window: INITIAL_WINDOW,
        }
    }
}

/// Connection-scoped h2 state.
struct H2Conn {
    reader: BufReader<TransportStream>,
    decoder: Decoder,
    streams: HashMap<u32, StreamState>,
    conn_send_window: i64,
    buffered_body_bytes: usize,
    open_header_stream: Option<u32>,
}

/// Serve one HTTP/2 connection until it closes or a GOAWAY/RST condition.
pub(crate) fn serve(stream: TransportStream, state: Arc<State>) -> std::io::Result<()> {
    let mut conn = H2Conn {
        reader: BufReader::new(stream),
        decoder: Decoder::default(),
        streams: HashMap::new(),
        conn_send_window: INITIAL_WINDOW,
        buffered_body_bytes: 0,
        open_header_stream: None,
    };

    // Validate the 24-byte client connection preface.
    let mut preface = [0u8; 24];
    conn.reader.read_exact(&mut preface)?;
    if &preface != PREFACE {
        return Ok(());
    }

    // Server SETTINGS (empty) immediately, then loop on frames.
    conn.write_frame(FRAME_SETTINGS, 0, 0, &[])?;

    loop {
        let frame = match conn.read_frame() {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        if conn.handle_frame(frame, &state).is_err() {
            return Ok(());
        }
    }
}

impl H2Conn {
    fn read_frame(&mut self) -> std::io::Result<Frame> {
        let mut head = [0u8; 9];
        self.reader.read_exact(&mut head)?;
        let length = ((head[0] as usize) << 16) | ((head[1] as usize) << 8) | head[2] as usize;
        if length > MAX_FRAME_PAYLOAD {
            return Err(bad_frame(
                "h2 frame payload exceeds SETTINGS_MAX_FRAME_SIZE",
            ));
        }
        let kind = head[3];
        let flags = head[4];
        let stream_id = u32::from_be_bytes([head[5] & 0x7f, head[6], head[7], head[8]]);
        let mut payload = vec![0u8; length];
        if length > 0 {
            self.reader.read_exact(&mut payload)?;
        }
        Ok(Frame {
            kind,
            flags,
            stream_id,
            payload,
        })
    }

    fn write_frame(
        &mut self,
        kind: u8,
        flags: u8,
        stream_id: u32,
        payload: &[u8],
    ) -> std::io::Result<()> {
        let len = payload.len();
        let mut head = [0u8; 9];
        head[0] = (len >> 16) as u8;
        head[1] = (len >> 8) as u8;
        head[2] = len as u8;
        head[3] = kind;
        head[4] = flags;
        let sid = stream_id & 0x7fff_ffff;
        head[5..9].copy_from_slice(&sid.to_be_bytes());
        let out = self.reader.get_mut();
        out.write_all(&head)?;
        out.write_all(payload)?;
        out.flush()
    }

    fn handle_frame(&mut self, frame: Frame, state: &Arc<State>) -> std::io::Result<()> {
        match frame.kind {
            FRAME_SETTINGS => self.handle_settings(&frame),
            FRAME_PING => self.handle_ping(&frame),
            FRAME_WINDOW_UPDATE => self.handle_window_update(&frame),
            FRAME_GOAWAY => Ok(()),
            FRAME_RST_STREAM => {
                self.remove_stream(frame.stream_id);
                Ok(())
            }
            FRAME_PRIORITY => Ok(()),
            FRAME_HEADERS => self.handle_headers(frame, state),
            FRAME_CONTINUATION => self.handle_continuation(frame, state),
            FRAME_DATA => self.handle_data(frame, state),
            _ => Ok(()),
        }
    }

    fn handle_settings(&mut self, frame: &Frame) -> std::io::Result<()> {
        if frame.flags & FLAG_ACK == 0 {
            self.write_frame(FRAME_SETTINGS, FLAG_ACK, 0, &[])?;
        }
        Ok(())
    }

    fn handle_ping(&mut self, frame: &Frame) -> std::io::Result<()> {
        if frame.flags & FLAG_ACK == 0 {
            self.write_frame(FRAME_PING, FLAG_ACK, 0, &frame.payload)?;
        }
        Ok(())
    }

    fn handle_window_update(&mut self, frame: &Frame) -> std::io::Result<()> {
        if frame.payload.len() < 4 {
            return Ok(());
        }
        let inc = u32::from_be_bytes([
            frame.payload[0] & 0x7f,
            frame.payload[1],
            frame.payload[2],
            frame.payload[3],
        ]) as i64;
        if frame.stream_id == 0 {
            self.conn_send_window = self.conn_send_window.saturating_add(inc);
        } else if let Some(stream) = self.streams.get_mut(&frame.stream_id) {
            stream.send_window = stream.send_window.saturating_add(inc);
        }
        Ok(())
    }

    fn handle_headers(&mut self, frame: Frame, state: &Arc<State>) -> std::io::Result<()> {
        let sid = frame.stream_id;
        if sid == 0 {
            return Err(bad_frame("HEADERS on stream 0"));
        }
        if self.open_header_stream.is_some() {
            return Err(bad_frame("HEADERS while header block continuation open"));
        }
        let block = extract_header_block(&frame)?;
        let end_stream = frame.flags & FLAG_END_STREAM != 0;
        let end_headers = frame.flags & FLAG_END_HEADERS != 0;
        if !self.streams.contains_key(&sid) {
            if self.streams.len() >= MAX_CONCURRENT_STREAMS {
                return Err(bad_frame("h2 concurrent stream limit exceeded"));
            }
            self.streams.insert(sid, StreamState::new());
        }
        let stream = self.streams.get_mut(&sid).expect("stream inserted");
        if !stream.header_block.is_empty() || stream.end_stream {
            return Err(bad_frame("duplicate or trailing HEADERS not supported"));
        }
        stream.header_block.extend_from_slice(&block);
        if stream.header_block.len() > MAX_HEADER_BLOCK {
            return Err(bad_frame("h2 header block too large"));
        }
        stream.block_open = !end_headers;
        stream.end_stream = end_stream;
        if !end_headers {
            self.open_header_stream = Some(sid);
            return Ok(());
        }
        if end_stream {
            self.finalize_stream(sid, state)?;
        }
        Ok(())
    }

    fn handle_continuation(&mut self, frame: Frame, state: &Arc<State>) -> std::io::Result<()> {
        let sid = frame.stream_id;
        if self.open_header_stream != Some(sid) {
            return Err(bad_frame("unexpected CONTINUATION frame"));
        }
        let Some(stream) = self.streams.get_mut(&sid) else {
            return Err(bad_frame("CONTINUATION for unknown stream"));
        };
        if !stream.block_open {
            return Err(bad_frame("CONTINUATION without open header block"));
        }
        if stream.header_block.len() + frame.payload.len() > MAX_HEADER_BLOCK {
            return Err(bad_frame("h2 header block too large"));
        }
        stream.header_block.extend_from_slice(&frame.payload);
        let mut end_stream = false;
        if frame.flags & FLAG_END_HEADERS != 0 {
            stream.block_open = false;
            end_stream = stream.end_stream;
            self.open_header_stream = None;
        }
        if end_stream {
            self.finalize_stream(sid, state)?;
        }
        Ok(())
    }

    fn handle_data(&mut self, frame: Frame, state: &Arc<State>) -> std::io::Result<()> {
        let sid = frame.stream_id;
        if sid == 0 {
            return Err(bad_frame("DATA on stream 0"));
        }
        let data = extract_data(&frame)?;
        let data_len = data.len();
        let end_stream = frame.flags & FLAG_END_STREAM != 0;
        if let Some(stream) = self.streams.get(&sid)
            && (stream.body.len() + data.len() > MAX_BODY
                || self.buffered_body_bytes + data.len() > MAX_CONN_BUFFERED_BODY)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "h2 body too large",
            ));
        }
        {
            let Some(stream) = self.streams.get_mut(&sid) else {
                return Ok(());
            };
            stream.body.extend_from_slice(&data);
            self.buffered_body_bytes += data.len();
        }
        // Replenish receive windows as the body is consumed.
        self.send_window_update(0, data_len)?;
        self.send_window_update(sid, data_len)?;
        if end_stream {
            if let Some(stream) = self.streams.get_mut(&sid) {
                stream.end_stream = true;
            }
            self.finalize_stream(sid, state)?;
        }
        Ok(())
    }

    /// Remove a stream and release its buffered body bytes from the
    /// connection-wide accounting budget.
    fn remove_stream(&mut self, sid: u32) -> Option<StreamState> {
        if self.open_header_stream == Some(sid) {
            self.open_header_stream = None;
        }
        let removed = self.streams.remove(&sid);
        if let Some(stream) = &removed {
            self.buffered_body_bytes = self.buffered_body_bytes.saturating_sub(stream.body.len());
        }
        removed
    }

    fn send_window_update(&mut self, stream_id: u32, increment: usize) -> std::io::Result<()> {
        if increment == 0 {
            return Ok(());
        }
        let value = u32::try_from(increment).unwrap_or(u32::MAX);
        self.write_frame(FRAME_WINDOW_UPDATE, 0, stream_id, &value.to_be_bytes())
    }

    fn finalize_stream(&mut self, sid: u32, state: &Arc<State>) -> std::io::Result<()> {
        let fields = {
            let Some(stream) = self.streams.get_mut(&sid) else {
                return Ok(());
            };
            self.decoder
                .decode(&stream.header_block)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        };
        let (body, remote) = {
            let stream = self.streams.get(&sid).expect("stream present");
            let remote = self
                .reader
                .get_ref()
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| format!("127.0.0.1:{sid}"));
            (stream.body.clone(), remote)
        };
        let req = build_request(sid, &fields, body, &remote);
        let reply = dispatch::dispatch(state, &req);
        let (status, headers, body) = convert_reply(reply)?;
        let log_bytes = body.len();
        self.send_response(sid, status, headers, body)?;
        state.append_access_log(&req, status, log_bytes);
        self.remove_stream(sid);
        Ok(())
    }

    fn send_response(
        &mut self,
        sid: u32,
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> std::io::Result<()> {
        let mut head = hpack::encode_literal(":status", &status.to_string());
        for (name, value) in headers {
            head.extend_from_slice(&hpack::encode_literal(&name.to_ascii_lowercase(), &value));
        }
        if body.is_empty() {
            return self.write_frame(
                FRAME_HEADERS,
                FLAG_END_HEADERS | FLAG_END_STREAM,
                sid,
                &head,
            );
        }
        self.write_frame(FRAME_HEADERS, FLAG_END_HEADERS, sid, &head)?;
        self.send_body(sid, body)
    }

    /// Send body in <=16 KiB DATA frames, honoring send flow-control windows.
    fn send_body(&mut self, sid: u32, body: Vec<u8>) -> std::io::Result<()> {
        let mut offset = 0;
        while offset < body.len() {
            let grant = self.available_send(sid)?;
            let take = std::cmp::min(MAX_FRAME_PAYLOAD, std::cmp::min(grant, body.len() - offset));
            if take == 0 {
                // Wait for a WINDOW_UPDATE while pumping control frames.
                self.pump_for_window(sid)?;
                continue;
            }
            let chunk = &body[offset..offset + take];
            offset += take;
            self.consume_send_window(sid, take);
            let last = offset == body.len();
            let flags = if last { FLAG_END_STREAM } else { 0 };
            self.write_frame(FRAME_DATA, flags, sid, chunk)?;
        }
        Ok(())
    }

    fn available_send(&self, sid: u32) -> std::io::Result<usize> {
        let stream_win = self
            .streams
            .get(&sid)
            .map(|s| s.send_window)
            .unwrap_or(INITIAL_WINDOW);
        let avail = std::cmp::min(self.conn_send_window, stream_win).max(0) as usize;
        Ok(avail)
    }

    fn consume_send_window(&mut self, sid: u32, n: usize) {
        let n = n as i64;
        self.conn_send_window -= n;
        if let Some(s) = self.streams.get_mut(&sid) {
            s.send_window -= n;
        }
    }

    /// Read frames until a WINDOW_UPDATE grants send capacity.
    fn pump_for_window(&mut self, _sid: u32) -> std::io::Result<()> {
        let frame = self.read_frame()?;
        match frame.kind {
            FRAME_WINDOW_UPDATE => self.handle_window_update(&frame),
            FRAME_PING => self.handle_ping(&frame),
            FRAME_SETTINGS => self.handle_settings(&frame),
            FRAME_GOAWAY => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "goaway while waiting for window",
            )),
            _ => Ok(()),
        }
    }
}

/// Strip HEADERS padding/priority and return the header block bytes.
fn extract_header_block(frame: &Frame) -> std::io::Result<Vec<u8>> {
    let mut payload = frame.payload.clone();
    let mut start = 0;
    if frame.flags & FLAG_PRIORITY != 0 {
        if payload.len() < 5 {
            return Err(bad_frame("short priority"));
        }
        start += 5;
    }
    let mut end = payload.len();
    if frame.flags & FLAG_PADDED != 0 {
        if payload.len() <= start {
            return Err(bad_frame("missing pad length"));
        }
        let pad = payload[start] as usize;
        start += 1;
        if pad >= payload.len() - start {
            return Err(bad_frame("bad padding"));
        }
        end -= pad;
    }
    Ok(payload.drain(start..end).collect())
}

/// Strip DATA padding and return the payload bytes.
fn extract_data(frame: &Frame) -> std::io::Result<Vec<u8>> {
    let mut payload = frame.payload.clone();
    let mut start = 0;
    let mut end = payload.len();
    if frame.flags & FLAG_PADDED != 0 {
        if payload.is_empty() {
            return Err(bad_frame("missing pad length"));
        }
        let pad = payload[0] as usize;
        start = 1;
        if pad >= payload.len() - start {
            return Err(bad_frame("bad data padding"));
        }
        end -= pad;
    }
    Ok(payload.drain(start..end).collect())
}

fn bad_frame(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_string())
}

/// Build the shared [`Request`] from decoded HPACK fields.
fn build_request(sid: u32, fields: &[HeaderField], body: Vec<u8>, remote: &str) -> Request {
    let mut method = String::from("GET");
    let mut target = String::from("/");
    let mut authority = String::new();
    let mut headers: Vec<(String, String)> = Vec::new();
    for f in fields {
        match f.name.as_str() {
            ":method" => method = f.value.clone(),
            ":path" => target = f.value.clone(),
            ":authority" => authority = f.value.clone(),
            ":scheme" | ":status" => {}
            other if other.starts_with(':') => {}
            other => headers.push((other.to_string(), f.value.clone())),
        }
    }
    if authority.is_empty()
        && let Some(host) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.clone())
    {
        authority = host;
    }
    if !authority.is_empty() && headers.iter().all(|(k, _)| !k.eq_ignore_ascii_case("host")) {
        headers.push(("host".to_string(), authority));
    }
    let (raw_path, raw_query) = split_target(&target);
    let path = percent_decode(&raw_path);
    let remote = if remote.is_empty() {
        format!("127.0.0.1:{sid}")
    } else {
        remote.to_string()
    };
    Request {
        method,
        target,
        raw_path,
        path,
        raw_query,
        proto: "HTTP/2.0".to_string(),
        headers,
        body,
        remote,
        body_budget: None,
    }
}

/// Convert a dispatch [`Reply`] into h2 `(status, headers, body)`.
fn convert_reply(reply: crate::reply::Reply) -> std::io::Result<ResponseParts> {
    match reply.kind {
        Kind::Buf(b) => {
            let mut headers = b.headers;
            ensure_content_length(&mut headers, b.body.len());
            Ok((b.status, headers, b.body))
        }
        Kind::Raw(bytes) => parse_raw_response(&bytes),
    }
}

fn ensure_content_length(headers: &mut Vec<(String, String)>, len: usize) {
    let has = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    if !has {
        headers.push(("Content-Length".to_string(), len.to_string()));
    }
}

/// Parse a complete HTTP/1.1 raw response and de-chunk if needed.
fn parse_raw_response(bytes: &[u8]) -> std::io::Result<ResponseParts> {
    let sep = find_subslice(bytes, b"\r\n\r\n")
        .ok_or_else(|| bad_frame("raw response missing header terminator"))?;
    let head = &bytes[..sep];
    let mut lines = head.split(|b| *b == b'\n');
    let status_line = lines
        .next()
        .map(|l| String::from_utf8_lossy(l.trim_ascii_end()).into_owned())
        .unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);
    let mut headers = Vec::new();
    let mut chunked = false;
    for line in lines {
        let line = String::from_utf8_lossy(line.trim_ascii_end());
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim().to_string();
            let value = v.trim().to_string();
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
            headers.push((name, value));
        }
    }
    let mut body = bytes[sep + 4..].to_vec();
    if chunked {
        body = dechunk(&body)?;
    }
    // Strip HTTP/1.1 hop-by-hop/framing headers forbidden in HTTP/2.
    headers.retain(|(k, _)| !is_hop_header(k));
    ensure_content_length(&mut headers, body.len());
    Ok((status, headers, body))
}

fn is_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection" | "transfer-encoding" | "keep-alive" | "upgrade" | "proxy-connection"
    )
}

/// Decode an HTTP/1.1 chunked body into contiguous bytes.
fn dechunk(input: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let line_end = find_subslice(&input[pos..], b"\r\n")
            .ok_or_else(|| bad_frame("chunked: missing size line"))?;
        let size_line = &input[pos..pos + line_end];
        let size_str = String::from_utf8_lossy(size_line)
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        let size =
            usize::from_str_radix(&size_str, 16).map_err(|_| bad_frame("chunked: bad size"))?;
        pos += line_end + 2;
        if size == 0 {
            break;
        }
        if pos + size + 2 > input.len() {
            return Err(bad_frame("chunked: truncated data"));
        }
        out.extend_from_slice(&input[pos..pos + size]);
        pos += size + 2;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::net::{TcpListener, TcpStream};

    fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        (client, server)
    }

    fn test_conn(server: TcpStream) -> H2Conn {
        H2Conn {
            reader: BufReader::new(TransportStream::plain(server)),
            decoder: Decoder::default(),
            streams: HashMap::new(),
            conn_send_window: INITIAL_WINDOW,
            buffered_body_bytes: 0,
            open_header_stream: None,
        }
    }

    fn test_state(tag: &str) -> Arc<State> {
        let root = std::env::temp_dir().join(format!(
            "graft-h2-unit-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::create_dir_all(&root);
        Arc::new(State::new(root, BTreeSet::new()))
    }

    #[test]
    fn read_frame_rejects_oversized_frame_payload_before_allocating() {
        let (mut client, server) = loopback_pair();
        let mut conn = test_conn(server);
        // Length 16385 (> RFC default SETTINGS_MAX_FRAME_SIZE 16384).
        let header = [0x00u8, 0x40, 0x01, FRAME_DATA, 0, 0, 0, 0, 1];
        client.write_all(&header).unwrap();
        let err = conn.read_frame().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn continuation_flood_and_wrong_stream_are_rejected() {
        let (client, server) = loopback_pair();
        let mut conn = test_conn(server);
        let state = test_state("continuation");
        // Open a header block on stream 1 without END_HEADERS.
        conn.handle_headers(
            Frame {
                kind: FRAME_HEADERS,
                flags: 0,
                stream_id: 1,
                payload: vec![0x82],
            },
            &state,
        )
        .unwrap();
        // CONTINUATION on a non-active stream must fail closed.
        let err = conn
            .handle_continuation(
                Frame {
                    kind: FRAME_CONTINUATION,
                    flags: FLAG_END_HEADERS,
                    stream_id: 3,
                    payload: vec![],
                },
                &state,
            )
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        // A second connection floods CONTINUATION frames > 64 KiB total.
        let (_client2, server2) = loopback_pair();
        let mut conn2 = test_conn(server2);
        conn2
            .handle_headers(
                Frame {
                    kind: FRAME_HEADERS,
                    flags: 0,
                    stream_id: 1,
                    payload: vec![0u8; MAX_FRAME_PAYLOAD],
                },
                &state,
            )
            .unwrap();
        let mut hit_limit = false;
        for _ in 0..5 {
            match conn2.handle_continuation(
                Frame {
                    kind: FRAME_CONTINUATION,
                    flags: 0,
                    stream_id: 1,
                    payload: vec![0u8; MAX_FRAME_PAYLOAD],
                },
                &state,
            ) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                    hit_limit = true;
                    break;
                }
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
        assert!(
            hit_limit,
            "CONTINUATION header-block flood must be rejected"
        );
        drop(client);
    }

    #[test]
    fn concurrent_stream_cap_is_enforced() {
        let (_client, server) = loopback_pair();
        let mut conn = test_conn(server);
        let state = test_state("stream-cap");
        for i in 0..MAX_CONCURRENT_STREAMS {
            conn.handle_headers(
                Frame {
                    kind: FRAME_HEADERS,
                    flags: FLAG_END_HEADERS,
                    stream_id: (i as u32) * 2 + 1,
                    payload: vec![0x82],
                },
                &state,
            )
            .unwrap();
        }
        let err = conn
            .handle_headers(
                Frame {
                    kind: FRAME_HEADERS,
                    flags: FLAG_END_HEADERS,
                    stream_id: (MAX_CONCURRENT_STREAMS as u32) * 2 + 1,
                    payload: vec![0x82],
                },
                &state,
            )
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
}
