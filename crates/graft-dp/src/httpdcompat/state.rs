//! Shared, thread-safe compat server state.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use crate::httpmod::{Request, log_date};

/// Closed set of optional compat-server features (CLI `-D...` flags).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CompatFeature {
    /// `-DPROXY`: forward-proxy / absolute-URI / CONNECT handling.
    Proxy,
    /// `-DDAV`: WebDAV methods on dumb/auth zones.
    Dav,
    /// `-DSSL`: native Rustls TLS listener with ALPN.
    Ssl,
    /// `-DHTTP2`: advertise/serve HTTP/2 over TLS ALPN (`h2`).
    Http2,
}

pub struct State {
    pub root_dir: PathBuf,
    pub www_dir: PathBuf,
    pub features: BTreeSet<CompatFeature>,
    pub lock_seq: AtomicU64,
    log_mu: Mutex<()>,
}

impl State {
    pub fn new(root_dir: PathBuf, features: BTreeSet<CompatFeature>) -> Self {
        let www_dir = root_dir.join("www");
        State {
            root_dir,
            www_dir,
            features,
            lock_seq: AtomicU64::new(0),
            log_mu: Mutex::new(()),
        }
    }

    pub fn has(&self, feature: CompatFeature) -> bool {
        self.features.contains(&feature)
    }

    /// Append a Common Log Format access-log line, matching the Go handler.
    pub fn append_access_log(&self, req: &Request, status: u16, nbytes: usize) {
        let _guard = self.log_mu.lock().unwrap_or_else(|e| e.into_inner());
        let user = req
            .basic_auth()
            .map(|(u, _)| u)
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| "-".to_string());
        let uri = if req.raw_path.is_empty() {
            req.path.clone()
        } else if req.raw_query.is_empty() {
            req.raw_path.clone()
        } else {
            format!("{}?{}", req.raw_path, req.raw_query)
        };
        let size = if nbytes > 0 {
            nbytes.to_string()
        } else {
            "-".to_string()
        };
        let ts = log_date(SystemTime::now());
        let line = format!(
            "127.0.0.1 - {user} [{ts}] \"{} {uri} {}\" {status} {size}\n",
            req.method, req.proto
        );
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root_dir.join("access.log"))
        {
            let _ = f.write_all(line.as_bytes());
        }
    }

    pub fn next_lock_token(&self) -> u64 {
        self.lock_seq.fetch_add(1, Ordering::SeqCst) + 1
    }
}
