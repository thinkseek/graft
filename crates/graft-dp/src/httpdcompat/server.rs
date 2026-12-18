//! Thread-per-connection HTTP/1.1 server built on std::net. Every request is
//! answered with `Connection: close` and the socket closed; this matches the
//! hijacked wire responses the Go reference emits for all smart/CGI paths and
//! keeps framing simple and deterministic.

use std::io::Write;
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use crate::httpdcompat::dispatch;
use crate::httpdcompat::state::State;
use crate::httpmod::{ConnReader, read_request, write_response};
use crate::reply::Kind;

pub fn serve(listener: TcpListener, state: Arc<State>) -> std::io::Result<()> {
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let state = Arc::clone(&state);
                std::thread::spawn(move || {
                    let _ = handle_connection(stream, state);
                });
            }
            Err(_) => continue,
        }
    }
    Ok(())
}

fn peer_label(stream: &TcpStream) -> String {
    stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "127.0.0.1:0".to_string())
}

fn handle_connection(stream: TcpStream, state: Arc<State>) -> std::io::Result<()> {
    // Bound header/body reads like Go's ReadHeaderTimeout.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_nodelay(true);
    let peer = peer_label(&stream);

    let mut reader = ConnReader::new(stream);
    let req = match read_request(&mut reader, &peer) {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()), // readiness probe / clean EOF
        Err(_) => return Ok(()),   // malformed or client gone
    };

    // CONNECT tunnelling (proxy mode). Needs the raw socket, so handle here.
    if req.method.eq_ignore_ascii_case("CONNECT") {
        return handle_connect(&mut reader, &req, &state);
    }

    let reply = dispatch::dispatch(&state, &req);
    let log_status = reply.log_status;
    let log_bytes = reply.log_bytes;

    match reply.kind {
        Kind::Raw(bytes) => {
            let _ = reader.stream_mut().write_all(&bytes);
            let _ = reader.stream_mut().flush();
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
    reader: &mut ConnReader,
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

    // req.target is host:port (possibly a hostname).
    let host_port = req.target.clone();
    let addr = match host_port.to_socket_addrs() {
        Ok(mut it) => match it.next() {
            Some(a) => a,
            None => {
                let _ = write_response(
                    reader.stream_mut(),
                    502,
                    Some("Bad Gateway"),
                    &[(
                        "Content-Type".to_string(),
                        "text/plain; charset=utf-8".to_string(),
                    )],
                    b"Bad Gateway\n",
                );
                state.append_access_log(req, 502, 12);
                return Ok(());
            }
        },
        Err(_) => {
            let _ = write_response(
                reader.stream_mut(),
                502,
                Some("Bad Gateway"),
                &[(
                    "Content-Type".to_string(),
                    "text/plain; charset=utf-8".to_string(),
                )],
                b"Bad Gateway\n",
            );
            state.append_access_log(req, 502, 12);
            return Ok(());
        }
    };
    let dest = match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
        Ok(s) => s,
        Err(_) => {
            let body = b"Bad Gateway\n";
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
            state.append_access_log(req, 502, body.len());
            return Ok(());
        }
    };

    // Hand off any bytes the header reader already buffered (e.g. pipelined
    // tunnel payload) to the destination.
    let prebuffered = reader.drain_remaining();
    let out = reader.stream_mut();
    let _ = out.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let _ = out.flush();
    let _ = out.set_read_timeout(None);

    let mut dest = dest;
    let _ = dest.write_all(&prebuffered);
    let _ = dest.flush();

    // Two independent directions over cloned fds.
    let client_c2d = reader.clone_stream()?;
    let dest_c2d = dest.try_clone()?;
    let mut client_d2c = reader.clone_stream()?;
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
