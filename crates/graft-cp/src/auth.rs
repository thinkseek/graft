//! Organization AuthN/AuthZ: token store, Authorization-header parsing,
//! constant-time digest verification and repo-scope matching.
//!
//! Security invariants:
//! * Only SHA-256 hex digests of tokens are stored — never plaintext.
//! * Digest comparison is constant-time (byte-XOR accumulator over 32 bytes).
//! * The client-supplied `X-Graft-Actor` header is never consulted here.

#![forbid(unsafe_code)]

use std::sync::Mutex;

use sha2::{Digest, Sha256};

use graft_core::model::{Principal, PrincipalKind, Role, Timestamp, TokenRecord, TokenStatus};

/// Hash a raw token to its lowercase hex SHA-256 digest.
#[must_use]
pub fn hash_token(raw: &str) -> String {
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    hex_encode(&h.finalize())
}

/// Hex-encode bytes.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Constant-time equality of two equal-length 32-byte digests.
#[must_use]
pub fn constant_time_eq_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = (b[i * 2] as char).to_digit(16)?;
        let lo = (b[i * 2 + 1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// Generate an unpredictable raw token (`ga_` + 64 hex chars) using
/// `/dev/urandom` when available, with a SHA-256 time/pid/counter fallback.
#[must_use]
pub fn generate_raw_token() -> String {
    let mut seed = [0u8; 32];
    let mut filled = false;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut seed).is_ok() {
            filled = true;
        }
    }
    if !filled {
        let mut h = Sha256::new();
        h.update(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos().to_le_bytes())
                .unwrap_or_default(),
        );
        h.update(std::process::id().to_le_bytes());
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        h.update(
            COUNTER
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                .to_le_bytes(),
        );
        seed.copy_from_slice(&h.finalize());
    }
    format!("ga_{}", hex_encode(&seed))
}

/// Parse a raw `Authorization` header value into the presented token string.
///
/// Supports `Bearer <tok>` and `Basic base64(user:pass)` where the password is
/// the token; when the password is empty the username is accepted as the
/// token (common for git clients that put the token in the username).
#[must_use]
pub fn parse_authorization(header: Option<&str>) -> Option<String> {
    let raw = header?.trim();
    if let Some(tok) = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
    {
        let tok = tok.trim();
        return (!tok.is_empty()).then(|| tok.to_string());
    }
    let b64 = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))?
        .trim();
    let decoded = base64_decode(b64)?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, pass) = text.split_once(':').unwrap_or((text.as_str(), ""));
    if !pass.is_empty() {
        Some(pass.to_string())
    } else if !user.is_empty() {
        Some(user.to_string())
    } else {
        None
    }
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(input.trim())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(input.trim()))
        .ok()
}

/// Whether a token record's repo scope matches `owner/name`.
#[must_use]
pub fn repo_scope_allows(repos: &[String], owner: &str, name: &str) -> bool {
    if repos.is_empty() {
        return true; // empty scope == all repos
    }
    let full = format!("{owner}/{name}");
    for scope in repos {
        let s = scope.trim();
        if s.is_empty() || s == "*" {
            return true;
        }
        if let Some(prefix) = s.strip_suffix("/*") {
            if prefix == owner {
                return true;
            }
        } else if s == full || s == name {
            return true;
        }
    }
    false
}

/// In-memory token registry. Records are never mutated to plaintext.
#[derive(Debug, Default)]
pub struct TokenRegistry {
    tokens: Mutex<Vec<TokenRecord>>,
}

impl TokenRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self {
            tokens: Mutex::new(Vec::new()),
        }
    }

    /// Insert a token record (already hashed).
    pub fn add(&self, record: TokenRecord) {
        let mut tokens = self.tokens.lock().expect("token lock poisoned");
        tokens.push(record);
    }

    /// Register a raw token, hashing it immediately. Returns the stored
    /// record (without the raw secret).
    pub fn register_raw(
        &self,
        id: impl Into<String>,
        raw_token: &str,
        login: impl Into<String>,
        kind: PrincipalKind,
        role: Role,
        repos: Vec<String>,
    ) -> TokenRecord {
        let record = TokenRecord {
            id: id.into(),
            token_sha256: hash_token(raw_token),
            principal: Principal {
                kind,
                login: login.into(),
                agent_id: String::new(),
                machine_id: String::new(),
                session_id: String::new(),
                role: Some(role),
            },
            role,
            repos,
            status: TokenStatus::Active {},
            created_at: Timestamp::now_utc(),
        };
        self.add(record.clone());
        record
    }

    /// Bootstrap the `GRAFT_ADMIN_TOKEN` env secret as an admin record. The
    /// raw value is hashed immediately and never logged or persisted.
    #[must_use]
    pub fn bootstrap_admin(raw_token: &str) -> TokenRecord {
        TokenRecord {
            id: "env-admin".to_string(),
            token_sha256: hash_token(raw_token),
            principal: Principal {
                kind: PrincipalKind::Human,
                login: "admin".to_string(),
                agent_id: String::new(),
                machine_id: String::new(),
                session_id: String::new(),
                role: Some(Role::Admin),
            },
            role: Role::Admin,
            repos: Vec::new(),
            status: TokenStatus::Active {},
            created_at: Timestamp::now_utc(),
        }
    }

    /// Load tokens from a JSON file. Accepts either a bare array of
    /// [`TokenRecord`]s or `{"tokens": [...]}`.
    pub fn load_tokens_file(path: &str) -> Result<Vec<TokenRecord>, String> {
        let raw =
            std::fs::read_to_string(path).map_err(|e| format!("read tokens file {path}: {e}"))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        if let Ok(records) = serde_json::from_str::<Vec<TokenRecord>>(trimmed) {
            return Ok(records);
        }
        #[derive(serde::Deserialize)]
        struct TokensFile {
            tokens: Vec<TokenRecord>,
        }
        let wrapped: TokensFile =
            serde_json::from_str(trimmed).map_err(|e| format!("parse tokens file {path}: {e}"))?;
        Ok(wrapped.tokens)
    }

    /// Authenticate a raw token string against active records using a
    /// constant-time digest comparison. Returns a clone of the matching record.
    #[must_use]
    pub fn authenticate_raw(&self, raw: &str) -> Option<TokenRecord> {
        let presented = Sha256::digest(raw.as_bytes());
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&presented);
        let tokens = self.tokens.lock().expect("token lock poisoned");
        for rec in tokens.iter() {
            if !matches!(rec.status, TokenStatus::Active {}) {
                continue;
            }
            let Some(stored) = decode_hex32(&rec.token_sha256) else {
                continue;
            };
            if constant_time_eq_digest(&digest, &stored) {
                return Some(rec.clone());
            }
        }
        None
    }

    /// Authenticate an `Authorization` header value.
    #[must_use]
    pub fn authenticate_header(&self, header: Option<&str>) -> Option<TokenRecord> {
        let raw = parse_authorization(header)?;
        self.authenticate_raw(&raw)
    }

    /// List token metadata (records contain only digests, never plaintext).
    #[must_use]
    pub fn list(&self) -> Vec<TokenRecord> {
        self.tokens.lock().expect("token lock poisoned").clone()
    }
}

/// Outcome of authenticating an HTTP request in the current auth mode.
#[derive(Debug, Clone)]
pub enum HttpAuth {
    /// No credentials were supplied and the mode permits anonymous access.
    Anonymous { dev_role: Role },
    /// A valid token was presented (boxed to keep the enum compact).
    Token(Box<TokenRecord>),
    /// Credentials were supplied but invalid/revoked.
    Invalid,
}

impl HttpAuth {
    /// The effective principal to bind for a request. In dev-open anonymous
    /// callers get a bounded developer principal (Write, never Admin).
    #[must_use]
    pub fn principal(&self) -> Option<Principal> {
        match self {
            Self::Token(rec) => Some(rec.principal.clone()),
            Self::Anonymous { dev_role } => Some(Principal {
                kind: PrincipalKind::Human,
                login: "dev".to_string(),
                agent_id: String::new(),
                machine_id: String::new(),
                session_id: String::new(),
                role: Some(*dev_role),
            }),
            Self::Invalid => None,
        }
    }

    #[must_use]
    pub fn role(&self) -> Option<Role> {
        match self {
            Self::Token(rec) => Some(rec.role),
            Self::Anonymous { dev_role } => Some(*dev_role),
            Self::Invalid => None,
        }
    }
}

/// Default developer role in [`AuthMode::DevOpen`].
pub const DEV_OPEN_ROLE: Role = Role::Write;
