//! Thread-per-connection HTTP/1.1 server built on `graft-core::tls::TransportStream`.
//! Every HTTP/1.1 request is answered with `Connection: close` and the socket
//! closed; this matches the hijacked wire responses the Go reference emits for
//! all smart/CGI paths and keeps framing simple and deterministic. TLS
//! connections that negotiate ALPN `h2` are handed to the RFC 9113 handler.

use std::io::Write;
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use graft_core::rustls::ServerConfig;
use graft_core::tls::{self, TransportStream};

use crate::httpdcompat::dispatch;
use crate::httpdcompat::h2;
use crate::httpdcompat::state::State;
use graft_core::http_body::BODY_BUDGET_EXHAUSTED_MSG;

use crate::httpmod::{ConnReader, read_request, write_response};
use crate::reply::Kind;

/// Maximum concurrently accepted HTTP/compat connections. Excess accepts are
/// dropped immediately instead of spawning unbounded worker threads.
const MAX_CONCURRENT_CONNECTIONS: usize = 256;

struct ActiveConnectionGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn serve(
    listener: TcpListener,
    state: Arc<State>,
    tls: Option<Arc<ServerConfig>>,
) -> std::io::Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                if active.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_CONNECTIONS {
                    active.fetch_sub(1, Ordering::AcqRel);
                    drop(stream);
                    continue;
                }
                let guard_budget = Arc::clone(&active);
                let state = Arc::clone(&state);
                let tls = tls.clone();
                std::thread::spawn(move || {
                    let _guard = ActiveConnectionGuard(guard_budget);
                    let _ = handle_connection(stream, state, tls);
                });
            }
            Err(_) => continue,
        }
    }
    Ok(())
}

fn peer_label(stream: &TransportStream) -> String {
    stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "127.0.0.1:0".to_string())
}

fn handle_connection(
    stream: TcpStream,
    state: Arc<State>,
    tls: Option<Arc<ServerConfig>>,
) -> std::io::Result<()> {
    // Bound header/body reads like Go's ReadHeaderTimeout.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_nodelay(true);

    let transport = match tls {
        Some(cfg) => match tls::accept_tls(stream, cfg) {
            Ok(t) => t,
            // Readiness probes / immediate EOF / aborted handshakes are normal;
            // never panic or spam the accept loop.
            Err(_) => return Ok(()),
        },
        None => TransportStream::Plain(stream),
    };

    // HTTP/2 is selected exclusively via ALPN.
    if transport.alpn_protocol() == Some(b"h2") {
        return h2::serve(transport, state);
    }

    handle_http1(transport, state)
}

fn handle_http1(transport: TransportStream, state: Arc<State>) -> std::io::Result<()> {
    let peer = peer_label(&transport);
    let mut reader = ConnReader::new(transport);
    let req = match read_request(&mut reader, &peer) {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()), // readiness probe / clean EOF
        Err(e) => {
            if e.to_string().contains(BODY_BUDGET_EXHAUSTED_MSG) {
                let _ = write_response(
                    reader.stream_mut(),
                    503,
                    Some("Service Unavailable"),
                    &[("Content-Type".to_string(), "application/json".to_string())],
                    b"{\"error\":\"buffered request body budget exhausted\"}",
                );
            } else if e.kind() == std::io::ErrorKind::InvalidData {
                let _ = write_response(
                    reader.stream_mut(),
                    400,
                    Some("Bad Request"),
                    &[("Content-Type".to_string(), "application/json".to_string())],
                    b"{\"error\":\"bad request\"}",
                );
            }
            return Ok(()); // malformed, over budget, or client gone
        }
    };

    // CONNECT tunnelling (proxy mode) only runs over the plain transport.
    if req.method.eq_ignore_ascii_case("CONNECT") {
        return handle_connect(&mut reader, &req, &state);
    }

    let reply = dispatch::dispatch(&state, &req);
    let log_status = reply.log_status;
    let log_bytes = reply.log_bytes;

    match reply.kind {
        Kind::Raw(bytes) => {
            let out = reader.stream_mut();
            let _ = out.write_all(&bytes);
            let _ = out.flush();
        }
        Kind::Buf(b) => {
            let _ = write_response(
                reader.stream_mut(),
                b.status,
                b.reason.as_deref(),
                &b.headers,
                &b.body,
            );
        }
    }

    state.append_access_log(&req, log_status, log_bytes);
    Ok(())
}

fn handle_connect(
    reader: &mut ConnReader<TransportStream>,
    req: &crate::httpmod::Request,
    state: &Arc<State>,
) -> std::io::Result<()> {
    if !dispatch::check_proxy_auth(req) {
        let reply = dispatch::proxy_auth_required();
        if let Kind::Buf(b) = reply.kind {
            let _ = write_response(
                reader.stream_mut(),
                b.status,
                b.reason.as_deref(),
                &b.headers,
                &b.body,
            );
        }
        state.append_access_log(req, 407, 0);
        return Ok(());
    }

    // CONNECT tunnelling is defined on the plain TCP transport only.
    if reader.stream_mut().plain_tcp().is_none() {
        let _ = write_response(
            reader.stream_mut(),
            405,
            Some("Method Not Allowed"),
            &[(
                "Content-Type".to_string(),
                "text/plain; charset=utf-8".to_string(),
            )],
            b"CONNECT over TLS is not supported\n",
        );
        state.append_access_log(req, 405, 35);
        return Ok(());
    }

    // req.target is host:port (possibly a hostname).
    let host_port = req.target.clone();
    let addr = match host_port.to_socket_addrs() {
        Ok(mut it) => match it.next() {
            Some(a) => a,
            None => {
                return tunnel_bad_gateway(reader, req, state, b"Bad Gateway\n", 12);
            }
        },
        Err(_) => {
            return tunnel_bad_gateway(reader, req, state, b"Bad Gateway\n", 12);
        }
    };
    let dest = match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
        Ok(s) => s,
        Err(_) => {
            return tunnel_bad_gateway(reader, req, state, b"Bad Gateway\n", 12);
        }
    };

    // Hand off any bytes the header reader already buffered (e.g. pipelined
    // tunnel payload) to the destination.
    let prebuffered = reader.drain_remaining();
    let tcp = reader.stream_mut().plain_tcp_mut().expect("plain checked");
    let _ = tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let _ = tcp.flush();
    let _ = tcp.set_read_timeout(None);

    let mut dest = dest;
    let _ = dest.write_all(&prebuffered);
    let _ = dest.flush();

    // Two independent directions over cloned fds.
    let client_c2d = tcp.try_clone()?;
    let dest_c2d = dest.try_clone()?;
    let mut client_d2c = tcp.try_clone()?;
    let mut dest_d2c = dest;

    let t = std::thread::spawn(move || {
        let mut c = client_c2d;
        let mut d = dest_c2d;
        let _ = std::io::copy(&mut c, &mut d);
        let _ = d.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut dest_d2c, &mut client_d2c);
    let _ = client_d2c.shutdown(std::net::Shutdown::Write);
    let _ = t.join();

    state.append_access_log(req, 200, 0);
    Ok(())
}

fn tunnel_bad_gateway(
    reader: &mut ConnReader<TransportStream>,
    req: &crate::httpmod::Request,
    state: &Arc<State>,
    body: &[u8],
    log_bytes: usize,
) -> std::io::Result<()> {
    let _ = write_response(
        reader.stream_mut(),
        502,
        Some("Bad Gateway"),
        &[
            (
                "Content-Type".to_string(),
                "text/plain; charset=utf-8".to_string(),
            ),
            ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
        ],
        body,
    );
    state.append_access_log(req, 502, log_bytes);
    Ok(())
}
