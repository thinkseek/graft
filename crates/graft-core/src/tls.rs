//! Shared pure-Rust TLS ingress for every Graft binary.
//!
//! One zero-duplication helper layer used by `graftd httpd-compat` (DP),
//! the Control Plane HTTP server and the Data Plane RPC listener. It lives in
//! `graft-core` so `graft-cp`, `graft-dp` and `graftd` share it while
//! `graft-cp` remains completely decoupled from `graft-dp`.
//!
//! The crypto provider is the audited `ring` provider; no `openssl`/`native-tls`
//! dependency is introduced.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;

/// Default aggregate wall-clock deadline for a TLS handshake.
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Default aggregate wall-clock deadline for reading an HTTP/1.1 request head.
pub const DEFAULT_HTTP_HEAD_TIMEOUT: Duration = Duration::from_secs(15);
/// Default aggregate wall-clock deadline for reading a buffered HTTP/1.1 body.
pub const DEFAULT_HTTP_BODY_TIMEOUT: Duration = Duration::from_secs(60);

/// Aggregate wall-clock deadlines for HTTP/1.1 ingress phases.
///
/// Streaming paths (Git Smart HTTP RPCs, LFS, bundles, CAS artifacts, SSE)
/// clear the read deadline once the request head has been parsed.
#[derive(Debug, Clone, Copy)]
pub struct HttpTimeouts {
    pub tls_handshake: Duration,
    pub head: Duration,
    pub body: Duration,
}

impl Default for HttpTimeouts {
    fn default() -> Self {
        Self {
            tls_handshake: DEFAULT_TLS_HANDSHAKE_TIMEOUT,
            head: DEFAULT_HTTP_HEAD_TIMEOUT,
            body: DEFAULT_HTTP_BODY_TIMEOUT,
        }
    }
}

/// Load a Rustls server config from a PEM certificate chain and private key.
///
/// `cert_path` may be a combined `httpd.pem` (certificate followed by the
/// private key) in which case `key_path` is the same file; the PEM helpers
/// select the certificate chain and the first private-key section
/// independently. `alpn_protocols` is advertised verbatim (e.g.
/// `&[b"h2", b"http/1.1"]`).
pub fn load_server_config(
    cert_path: &Path,
    key_path: &Path,
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ServerConfig>, String> {
    let cert_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| format!("open cert {}: {e}", cert_path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse cert {}: {e}", cert_path.display()))?;
    if cert_chain.is_empty() {
        return Err(format!("no certificate found in {}", cert_path.display()));
    }
    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| format!("load key {}: {e}", key_path.display()))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls protocol versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(|e| format!("tls certificate/key: {e}"))?;
    cfg.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(cfg))
}

/// TCP socket wrapper that enforces optional aggregate wall-clock deadlines on
/// every underlying `read`/`write` call so byte-trickling Slowloris peers
/// cannot reset `SO_RCVTIMEO` indefinitely.
struct DeadlineTcpStream {
    sock: TcpStream,
    read_deadline: Option<Instant>,
    write_deadline: Option<Instant>,
}

impl DeadlineTcpStream {
    fn new(sock: TcpStream) -> Self {
        Self {
            sock,
            read_deadline: None,
            write_deadline: None,
        }
    }
}

impl Read for DeadlineTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(deadline) = self.read_deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "read deadline exceeded",
                ));
            }
            // Clamp to >=1ms so sub-microsecond remainders never turn into a
            // zero timeval (infinite SO_RCVTIMEO on Unix).
            let _ = self
                .sock
                .set_read_timeout(Some(rem.max(Duration::from_millis(1))));
        }
        let res = self.sock.read(buf);
        if let Err(ref e) = res
            && self.read_deadline.is_some()
            && matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            )
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "read deadline exceeded",
            ));
        }
        res
    }
}

impl Write for DeadlineTcpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(deadline) = self.write_deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "write deadline exceeded",
                ));
            }
            let _ = self
                .sock
                .set_write_timeout(Some(rem.max(Duration::from_millis(1))));
        }
        self.sock.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

enum TransportInner {
    /// Unencrypted TCP (loopback, reverse-proxy hop, Apache-compat plain).
    Plain(DeadlineTcpStream),
    /// Handshake-completed TLS stream backed by the same TCP socket.
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, DeadlineTcpStream>>),
}

/// A TCP stream that is either plain HTTP or a completed Rustls TLS session,
/// with optional aggregate wall-clock read deadline enforcement.
pub struct TransportStream {
    inner: TransportInner,
}

impl TransportStream {
    /// Wrap a plain TCP socket as a [`TransportStream`].
    #[must_use]
    pub fn plain(stream: TcpStream) -> Self {
        Self {
            inner: TransportInner::Plain(DeadlineTcpStream::new(stream)),
        }
    }

    /// Arm or clear an aggregate wall-clock deadline enforced on every
    /// underlying socket `read` (both plain TCP and inside TLS record reads).
    pub fn set_read_deadline(&mut self, deadline: Option<Instant>) {
        match &mut self.inner {
            TransportInner::Plain(s) => s.read_deadline = deadline,
            TransportInner::Tls(t) => t.sock.read_deadline = deadline,
        }
    }

    /// Clear any active aggregate read deadline and restore the underlying
    /// socket `SO_RCVTIMEO` to `timeout`.
    pub fn clear_read_deadline(&mut self, timeout: Option<Duration>) {
        self.set_read_deadline(None);
        let _ = self.set_read_timeout(timeout);
    }

    /// Peer socket address, independent of transport.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        match &self.inner {
            TransportInner::Plain(s) => s.sock.peer_addr(),
            TransportInner::Tls(t) => t.sock.sock.peer_addr(),
        }
    }

    /// Set the read timeout on the underlying socket.
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match &self.inner {
            TransportInner::Plain(s) => s.sock.set_read_timeout(dur),
            TransportInner::Tls(t) => t.sock.sock.set_read_timeout(dur),
        }
    }

    /// Set the write timeout on the underlying socket.
    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match &self.inner {
            TransportInner::Plain(s) => s.sock.set_write_timeout(dur),
            TransportInner::Tls(t) => t.sock.sock.set_write_timeout(dur),
        }
    }

    /// Negotiated ALPN protocol (e.g. `Some(b"h2")`), or `None` for plain.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match &self.inner {
            TransportInner::Plain(_) => None,
            TransportInner::Tls(t) => t.conn.alpn_protocol(),
        }
    }

    /// Borrow the inner plain TCP socket when this is a `Plain` stream.
    ///
    /// Used only by HTTP `CONNECT` tunnelling, which is defined for the
    /// unencrypted proxy path.
    pub fn plain_tcp_mut(&mut self) -> Option<&mut TcpStream> {
        match &mut self.inner {
            TransportInner::Plain(s) => Some(&mut s.sock),
            TransportInner::Tls(_) => None,
        }
    }

    /// Borrow the inner plain TCP socket immutably when plain.
    pub fn plain_tcp(&self) -> Option<&TcpStream> {
        match &self.inner {
            TransportInner::Plain(s) => Some(&s.sock),
            TransportInner::Tls(_) => None,
        }
    }
}

impl Read for TransportStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.inner {
            TransportInner::Plain(s) => s.read(buf),
            TransportInner::Tls(t) => t.read(buf),
        }
    }
}

impl Write for TransportStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.inner {
            TransportInner::Plain(s) => s.write(buf),
            TransportInner::Tls(t) => t.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.inner {
            TransportInner::Plain(s) => s.flush(),
            TransportInner::Tls(t) => t.flush(),
        }
    }
}

/// Complete a server-side TLS handshake bounded by an aggregate wall-clock
/// `deadline`.
///
/// Readiness probes and aggressive health checks may connect and close
/// immediately; such EOF/handshake/deadline failures are returned as an error
/// string and the caller's accept loop drops the connection silently.
pub fn accept_tls_with_deadline(
    stream: TcpStream,
    cfg: Arc<ServerConfig>,
    deadline: Instant,
) -> Result<TransportStream, String> {
    let orig_read_timeout = stream.read_timeout().ok().flatten();
    let orig_write_timeout = stream.write_timeout().ok().flatten();
    let conn = rustls::ServerConnection::new(cfg).map_err(|e| format!("tls conn: {e}"))?;
    let mut dstream = DeadlineTcpStream::new(stream);
    dstream.read_deadline = Some(deadline);
    dstream.write_deadline = Some(deadline);
    let mut tls = rustls::StreamOwned::new(conn, dstream);
    // Drive the handshake to completion under the aggregate wall-clock
    // deadline. `complete_io` performs reads/writes as needed through
    // `DeadlineTcpStream` and aborts once `deadline` elapses.
    tls.conn
        .complete_io(&mut tls.sock)
        .map_err(|e| format!("tls handshake: {e}"))?;
    tls.sock.read_deadline = None;
    tls.sock.write_deadline = None;
    let _ = tls.sock.sock.set_read_timeout(orig_read_timeout);
    let _ = tls.sock.sock.set_write_timeout(orig_write_timeout);
    Ok(TransportStream {
        inner: TransportInner::Tls(Box::new(tls)),
    })
}

/// Complete a server-side TLS handshake using [`DEFAULT_TLS_HANDSHAKE_TIMEOUT`].
pub fn accept_tls(stream: TcpStream, cfg: Arc<ServerConfig>) -> Result<TransportStream, String> {
    accept_tls_with_deadline(stream, cfg, Instant::now() + DEFAULT_TLS_HANDSHAKE_TIMEOUT)
}

/// A client TCP stream that is either plain HTTP or a completed Rustls TLS
/// session. Closed ADT matching [`TransportStream`].
pub enum ClientTransportStream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Read for ClientTransportStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            ClientTransportStream::Plain(s) => s.read(buf),
            ClientTransportStream::Tls(t) => t.read(buf),
        }
    }
}

impl Write for ClientTransportStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            ClientTransportStream::Plain(s) => s.write(buf),
            ClientTransportStream::Tls(t) => t.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            ClientTransportStream::Plain(s) => s.flush(),
            ClientTransportStream::Tls(t) => t.flush(),
        }
    }
}

const SYSTEM_CA_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
];

fn build_client_config(ca_path: Option<&Path>) -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    let mut loaded = 0usize;
    let candidates: Vec<PathBuf> = match ca_path {
        Some(p) => vec![p.to_path_buf()],
        None => SYSTEM_CA_PATHS.iter().map(PathBuf::from).collect(),
    };
    for path in candidates {
        if !path.is_file() {
            continue;
        }
        let Ok(iter) = CertificateDer::pem_file_iter(&path) else {
            continue;
        };
        for cert in iter.flatten() {
            if roots.add(cert).is_ok() {
                loaded += 1;
            }
        }
        if loaded > 0 {
            break;
        }
    }
    if loaded == 0 {
        return Err(
            "no trusted TLS root certificates found (set SSL_CERT_FILE or install system CA bundle)"
                .to_string(),
        );
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls client versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

fn default_client_config() -> Result<Arc<ClientConfig>, String> {
    if let Ok(explicit) = std::env::var("SSL_CERT_FILE")
        && !explicit.trim().is_empty()
    {
        return build_client_config(Some(Path::new(explicit.trim())));
    }
    static CACHED: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    CACHED.get_or_init(|| build_client_config(None)).clone()
}

/// Complete a client-side TLS handshake over an already-connected `TcpStream`
/// bounded by an aggregate wall-clock `deadline`.
///
/// The socket is wrapped in [`DeadlineTcpStream`] during the handshake so a
/// stalled or byte-trickling TLS server cannot hang the client indefinitely;
/// after the handshake completes, original socket timeouts are restored.
pub fn connect_tls_with_deadline(
    stream: TcpStream,
    host: &str,
    deadline: Instant,
) -> Result<ClientTransportStream, String> {
    let cfg = default_client_config()?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("invalid TLS server name {host:?}: {e}"))?;
    let conn = rustls::ClientConnection::new(cfg, server_name)
        .map_err(|e| format!("tls client conn: {e}"))?;
    let orig_read_timeout = stream.read_timeout().ok().flatten();
    let orig_write_timeout = stream.write_timeout().ok().flatten();
    let mut sock = DeadlineTcpStream::new(stream);
    sock.read_deadline = Some(deadline);
    sock.write_deadline = Some(deadline);
    let mut tls = rustls::StreamOwned::new(conn, sock);
    tls.conn
        .complete_io(&mut tls.sock)
        .map_err(|e| format!("tls client handshake: {e}"))?;
    let rustls::StreamOwned { conn, sock } = tls;
    let raw = sock.sock;
    let _ = raw.set_read_timeout(orig_read_timeout);
    let _ = raw.set_write_timeout(orig_write_timeout);
    Ok(ClientTransportStream::Tls(Box::new(
        rustls::StreamOwned::new(conn, raw),
    )))
}

/// Complete a client-side TLS handshake using [`DEFAULT_TLS_HANDSHAKE_TIMEOUT`].
pub fn connect_tls(stream: TcpStream, host: &str) -> Result<ClientTransportStream, String> {
    connect_tls_with_deadline(stream, host, Instant::now() + DEFAULT_TLS_HANDSHAKE_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::net::TcpListener;

    #[test]
    fn transport_read_deadline_cuts_off_byte_trickler_and_clears_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let mut client = TcpStream::connect(addr).expect("connect");
        let (server, _) = listener.accept().expect("accept");

        let mut transport = TransportStream::plain(server);
        transport.set_read_deadline(Some(Instant::now() + Duration::from_millis(250)));
        let mut reader = io::BufReader::new(transport);

        let writer = std::thread::spawn(move || {
            for _ in 0..40 {
                if client.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        });

        let started = Instant::now();
        let mut line = String::new();
        let err = reader
            .read_line(&mut line)
            .expect_err("trickler without newline must hit aggregate deadline");
        let elapsed = started.elapsed();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            elapsed < Duration::from_secs(2),
            "aggregate deadline took too long: {elapsed:?}"
        );
        reader
            .get_mut()
            .clear_read_deadline(Some(Duration::from_secs(5)));
        drop(reader);
        let _ = writer.join();
    }

    #[test]
    fn client_tls_handshake_enforces_aggregate_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let server = std::thread::spawn(move || {
            let (_stream, _) = listener.accept().expect("accept");
            std::thread::sleep(Duration::from_millis(600));
        });
        let stream = TcpStream::connect(addr).expect("connect");
        let started = Instant::now();
        let err = match connect_tls_with_deadline(
            stream,
            "localhost",
            Instant::now() + Duration::from_millis(150),
        ) {
            Ok(_) => panic!("stalled TLS server must not hang"),
            Err(err) => err,
        };
        let elapsed = started.elapsed();
        assert!(
            err.contains("tls client handshake") && err.contains("deadline"),
            "expected handshake deadline error, got: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "client handshake deadline took too long: {elapsed:?}"
        );
        let _ = server.join();
    }
}
