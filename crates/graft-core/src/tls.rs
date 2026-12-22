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
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;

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

/// A TCP stream that is either plain HTTP or a completed Rustls TLS session.
///
/// This closed ADT lets the CP/DP HTTP engines run one code path over both
/// transports without `Box<dyn ReadWrite>` and without any unsafe code.
pub enum TransportStream {
    /// Unencrypted TCP (loopback, reverse-proxy hop, Apache-compat plain).
    Plain(TcpStream),
    /// Handshake-completed TLS stream backed by the same TCP socket.
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>),
}

impl TransportStream {
    /// Peer socket address, independent of transport.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self {
            TransportStream::Plain(s) => s.peer_addr(),
            TransportStream::Tls(t) => t.sock.peer_addr(),
        }
    }

    /// Set the read timeout on the underlying socket.
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            TransportStream::Plain(s) => s.set_read_timeout(dur),
            TransportStream::Tls(t) => t.sock.set_read_timeout(dur),
        }
    }

    /// Set the write timeout on the underlying socket.
    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            TransportStream::Plain(s) => s.set_write_timeout(dur),
            TransportStream::Tls(t) => t.sock.set_write_timeout(dur),
        }
    }

    /// Negotiated ALPN protocol (e.g. `Some(b"h2")`), or `None` for plain.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            TransportStream::Plain(_) => None,
            TransportStream::Tls(t) => t.conn.alpn_protocol(),
        }
    }

    /// Borrow the inner plain TCP socket when this is a `Plain` stream.
    ///
    /// Used only by HTTP `CONNECT` tunnelling, which is defined for the
    /// unencrypted proxy path.
    pub fn plain_tcp_mut(&mut self) -> Option<&mut TcpStream> {
        match self {
            TransportStream::Plain(s) => Some(s),
            TransportStream::Tls(_) => None,
        }
    }

    /// Borrow the inner plain TCP socket immutably when plain.
    pub fn plain_tcp(&self) -> Option<&TcpStream> {
        match self {
            TransportStream::Plain(s) => Some(s),
            TransportStream::Tls(_) => None,
        }
    }
}

impl Read for TransportStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            TransportStream::Plain(s) => s.read(buf),
            TransportStream::Tls(t) => t.read(buf),
        }
    }
}

impl Write for TransportStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            TransportStream::Plain(s) => s.write(buf),
            TransportStream::Tls(t) => t.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            TransportStream::Plain(s) => s.flush(),
            TransportStream::Tls(t) => t.flush(),
        }
    }
}

/// Complete a server-side TLS handshake.
///
/// Readiness probes and aggressive health checks may connect and close
/// immediately; such EOF/handshake failures are returned as an error string
/// and the caller's accept loop drops the connection silently (no panic).
pub fn accept_tls(stream: TcpStream, cfg: Arc<ServerConfig>) -> Result<TransportStream, String> {
    let conn = rustls::ServerConnection::new(cfg).map_err(|e| format!("tls conn: {e}"))?;
    let mut tls = rustls::StreamOwned::new(conn, stream);
    // Drive the handshake to completion. `complete_io` performs reads/writes
    // as needed and returns once the handshake is done (or the peer closes).
    tls.conn
        .complete_io(&mut tls.sock)
        .map_err(|e| format!("tls handshake: {e}"))?;
    Ok(TransportStream::Tls(Box::new(tls)))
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

/// Complete a client-side TLS handshake over an already-connected `TcpStream`.
pub fn connect_tls(stream: TcpStream, host: &str) -> Result<ClientTransportStream, String> {
    let cfg = default_client_config()?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("invalid TLS server name {host:?}: {e}"))?;
    let conn = rustls::ClientConnection::new(cfg, server_name)
        .map_err(|e| format!("tls client conn: {e}"))?;
    let mut tls = rustls::StreamOwned::new(conn, stream);
    tls.conn
        .complete_io(&mut tls.sock)
        .map_err(|e| format!("tls client handshake: {e}"))?;
    Ok(ClientTransportStream::Tls(Box::new(tls)))
}
