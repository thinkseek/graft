//! The result of handling one request: either a fully-framed raw byte vector
//! (exact header order / custom reason / CGI output) or structured buffered
//! fields the server frames uniformly. `log_status`/`log_bytes` reproduce the
//! Go `statusRecorder` accounting for the Common Log Format access log.

pub struct Reply {
    pub kind: Kind,
    pub log_status: u16,
    pub log_bytes: usize,
}

pub enum Kind {
    /// Complete HTTP response bytes (status line + headers + body), written
    /// verbatim and the connection closed.
    Raw(Vec<u8>),
    /// Structured response framed by the server.
    Buf(BufReply),
}

pub struct BufReply {
    pub status: u16,
    pub reason: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    /// Structured buffered reply; access-log bytes equal the body length.
    pub fn buf(status: u16, headers: Vec<(String, String)>, body: Vec<u8>) -> Self {
        let n = body.len();
        Reply {
            kind: Kind::Buf(BufReply {
                status,
                reason: None,
                headers,
                body,
            }),
            log_status: status,
            log_bytes: n,
        }
    }

    pub fn buf_reason(
        status: u16,
        reason: impl Into<String>,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Self {
        let n = body.len();
        Reply {
            kind: Kind::Buf(BufReply {
                status,
                reason: Some(reason.into()),
                headers,
                body,
            }),
            log_status: status,
            log_bytes: n,
        }
    }

    /// Raw complete response with explicit recorder accounting.
    pub fn raw(bytes: Vec<u8>, log_status: u16, log_bytes: usize) -> Self {
        Reply {
            kind: Kind::Raw(bytes),
            log_status,
            log_bytes,
        }
    }

    /// Raw response logged like the Go hijacked-CGI path (200, zero bytes).
    pub fn raw_cgi(bytes: Vec<u8>) -> Self {
        Reply::raw(bytes, 200, 0)
    }
}

/// Header helpers.
pub fn h(k: &str, v: impl Into<String>) -> (String, String) {
    (k.to_string(), v.into())
}
