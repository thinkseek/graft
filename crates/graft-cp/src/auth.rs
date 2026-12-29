//! Organization AuthN/AuthZ: token store, Authorization-header parsing,
//! constant-time digest verification and repo-scope matching.
//!
//! Security invariants:
//! * Only SHA-256 hex digests of tokens are stored — never plaintext.
//! * Digest comparison is constant-time (byte-XOR accumulator over 32 bytes).
//! * The client-supplied `X-Graft-Actor` header is never consulted here.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

use sha2::{Digest, Sha256};

use graft_core::model::{Principal, PrincipalKind, Role, Timestamp, TokenRecord, TokenStatus};
use graft_core::text::{base64_decode, hex_encode};

/// Hash a raw token to its lowercase hex SHA-256 digest.
#[must_use]
pub fn hash_token(raw: &str) -> String {
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    hex_encode(&h.finalize())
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

/// Generate an unpredictable raw token (`ga_` + 64 hex chars) strictly from
/// `/dev/urandom`, returning an error if the OS CSPRNG is unavailable.
pub fn try_generate_raw_token() -> Result<String, String> {
    use std::io::Read;
    let mut seed = [0u8; 32];
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("open /dev/urandom for token generation: {e}"))?;
    f.read_exact(&mut seed)
        .map_err(|e| format!("read /dev/urandom for token generation: {e}"))?;
    Ok(format!("ga_{}", hex_encode(&seed)))
}

/// Generate an unpredictable raw token (`ga_` + 64 hex chars) from the OS CSPRNG.
/// Panics if `/dev/urandom` cannot be read.
#[must_use]
pub fn generate_raw_token() -> String {
    try_generate_raw_token().expect("OS CSPRNG /dev/urandom unavailable")
}

/// Maximum accepted `Authorization` header length. Rejects oversized
/// credentials early so they can never be amplified into responses or hashed.
const MAX_AUTHORIZATION_HEADER_BYTES: usize = 8192;
/// Maximum decoded Basic-auth username length.
const MAX_BASIC_USERNAME_BYTES: usize = 256;

/// Parse a raw `Authorization` header value into the presented token string.
///
/// Supports `Bearer <tok>` and `Basic base64(user:pass)` where the password is
/// the token; when the password is empty the username is accepted as the
/// token (common for git clients that put the token in the username).
/// Overlong headers and overlong Basic usernames are rejected.
#[must_use]
pub fn parse_authorization(header: Option<&str>) -> Option<String> {
    let raw = header?.trim();
    if raw.len() > MAX_AUTHORIZATION_HEADER_BYTES {
        return None;
    }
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
    if user.len() > MAX_BASIC_USERNAME_BYTES {
        return None;
    }
    if !pass.is_empty() {
        Some(pass.to_string())
    } else if !user.is_empty() {
        Some(user.to_string())
    } else {
        None
    }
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
        if s.is_empty() {
            continue;
        }
        if s == "*" {
            return true;
        }
        if let Some(prefix) = s.strip_suffix("/*") {
            if prefix == owner {
                return true;
            }
        } else if s == full {
            return true;
        }
    }
    false
}

/// Validate token repo scopes at creation: each entry must be `*`, `owner/*`,
/// or an exact `owner/name` pair. Bare repo names are ambiguous across owners
/// and are rejected rather than silently matching any owner.
pub fn validate_repo_scopes(repos: &[String]) -> Result<(), String> {
    for scope in repos {
        let s = scope.trim();
        if s == "*" {
            continue;
        }
        let valid = s.split_once('/').is_some_and(|(owner, name)| {
            !owner.is_empty() && !name.is_empty() && !name.contains('/')
        });
        if !valid {
            return Err(format!(
                "invalid repo scope {scope:?}: expected owner/name, owner/*, or *"
            ));
        }
    }
    Ok(())
}

/// A stored token record paired with its pre-decoded 32-byte SHA-256 digest
/// so the hot authentication path performs zero hex decoding.
#[derive(Debug, Clone)]
struct StoredToken {
    record: TokenRecord,
    digest: Option<[u8; 32]>,
}

impl StoredToken {
    fn new(record: TokenRecord) -> Self {
        let digest = decode_hex32(&record.token_sha256);
        Self { record, digest }
    }

    fn with_digest(record: TokenRecord, digest: [u8; 32]) -> Self {
        Self {
            record,
            digest: Some(digest),
        }
    }
}

/// In-memory token registry with optional atomic persistence to `tokens.json`.
/// Records are never mutated to plaintext.
#[derive(Debug, Default)]
pub struct TokenRegistry {
    tokens: RwLock<Vec<StoredToken>>,
    persist_path: Mutex<Option<PathBuf>>,
    /// Serializes persist snapshots off the token write lock so fsync never
    /// blocks concurrent authentication reads.
    persist_lock: Mutex<()>,
}

fn normalize_parent_dir(path: &Path) -> Result<&Path, String> {
    let parent = path
        .parent()
        .ok_or_else(|| "tokens file has no parent directory".to_string())?;
    Ok(if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    })
}

/// Atomically write `raw` to `path` (`0600` temp file + fsync + rename).
///
/// The parent directory FD is opened BEFORE the temp file is written so that
/// any directory-open error cleans up `tmp` and leaves `path` untouched. The
/// `rename` is the commit point: a post-rename directory fsync failure is
/// logged but treated as success so the in-memory `TokenRegistry` never
/// diverges from the already-committed `tokens.json` on disk.
fn persist_tokens_atomic(
    path: &Path,
    raw: &[u8],
    sync_dir: impl FnOnce(&std::fs::File) -> std::io::Result<()>,
) -> Result<(), String> {
    let dir = normalize_parent_dir(path)?;
    std::fs::create_dir_all(dir).map_err(|e| format!("mkdir tokens dir: {e}"))?;
    let df = std::fs::File::open(dir).map_err(|e| format!("open tokens dir for fsync: {e}"))?;
    let tmp = dir.join(format!(
        "tokens-{}-{}.tmp",
        std::process::id(),
        crate::timex::unix_nanos()
    ));
    let write_res = (|| -> Result<(), String> {
        use std::io::Write;
        let mut opts = std::fs::File::options();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .map_err(|e| format!("create temp tokens file: {e}"))?;
        f.write_all(raw)
            .map_err(|e| format!("write temp tokens file: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("fsync temp tokens file: {e}"))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("rename tokens file: {e}"));
    }
    if let Err(e) = sync_dir(&df) {
        crate::timex::log_line(format!(
            "warning: tokens.json committed but directory fsync failed: {e}"
        ));
    }
    Ok(())
}

impl TokenRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self {
            tokens: RwLock::new(Vec::new()),
            persist_path: Mutex::new(None),
            persist_lock: Mutex::new(()),
        }
    }

    /// Bind a `tokens.json` file so API-created and revoked tokens survive
    /// daemon restarts atomically (`0600` + `sync_all` + rename).
    pub fn set_persist_path(&self, path: impl AsRef<Path>) {
        *self
            .persist_path
            .lock()
            .expect("token persist_path poisoned") = Some(path.as_ref().to_path_buf());
    }

    /// Insert a token record (already hashed) without triggering a disk write
    /// (used while loading initial records from `tokens.json` or env).
    pub fn add(&self, record: TokenRecord) {
        let mut tokens = self.tokens.write().expect("token lock poisoned");
        tokens.push(StoredToken::new(record));
    }

    fn snapshot_records(&self) -> Vec<TokenRecord> {
        self.tokens
            .read()
            .expect("token lock poisoned")
            .iter()
            .map(|stored| stored.record.clone())
            .collect()
    }

    fn persist_snapshot(&self, tokens: &[TokenRecord]) -> Result<(), String> {
        let Some(path) = self
            .persist_path
            .lock()
            .expect("token persist_path poisoned")
            .clone()
        else {
            return Ok(());
        };
        let persisted: Vec<&TokenRecord> = tokens.iter().filter(|r| r.id != "env-admin").collect();
        let raw = serde_json::to_vec_pretty(&persisted)
            .map_err(|e| format!("encode tokens.json: {e}"))?;
        persist_tokens_atomic(&path, &raw, |df| df.sync_all())
    }

    /// Register a raw token, hashing it immediately and persisting atomically
    /// when a `tokens.json` path is bound. Rolls back in-memory state if disk
    /// persistence fails so RAM and disk never diverge.
    pub fn try_register_raw(
        &self,
        id: impl Into<String>,
        raw_token: &str,
        login: impl Into<String>,
        kind: PrincipalKind,
        role: Role,
        repos: Vec<String>,
    ) -> Result<TokenRecord, String> {
        validate_repo_scopes(&repos)?;
        let digest = Sha256::digest(raw_token.as_bytes());
        let mut digest_bytes = [0u8; 32];
        digest_bytes.copy_from_slice(&digest);
        let record = TokenRecord {
            id: id.into(),
            token_sha256: hex_encode(&digest_bytes),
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
        let _persist = self
            .persist_lock
            .lock()
            .expect("token persist lock poisoned");
        {
            let mut tokens = self.tokens.write().expect("token lock poisoned");
            tokens.push(StoredToken::with_digest(record.clone(), digest_bytes));
        }
        let snapshot = self.snapshot_records();
        if let Err(e) = self.persist_snapshot(&snapshot) {
            let mut tokens = self.tokens.write().expect("token lock poisoned");
            if let Some(pos) = tokens
                .iter()
                .rposition(|stored| stored.record.id == record.id)
            {
                tokens.remove(pos);
            }
            return Err(e);
        }
        Ok(record)
    }

    /// Revoke an active token by id and persist the revocation if bound.
    /// Returns `Ok(true)` if found and revoked, `Ok(false)` if not found.
    pub fn revoke(&self, id: &str) -> Result<bool, String> {
        if id == "env-admin" {
            return Err(
                "bootstrap env-admin token cannot be revoked via API; rotate GRAFT_ADMIN_TOKEN"
                    .to_string(),
            );
        }
        let _persist = self
            .persist_lock
            .lock()
            .expect("token persist lock poisoned");
        let prev = {
            let mut tokens = self.tokens.write().expect("token lock poisoned");
            let Some(stored) = tokens.iter_mut().find(|s| s.record.id == id) else {
                return Ok(false);
            };
            let prev = stored.record.status;
            stored.record.status = TokenStatus::Revoked {};
            prev
        };
        let snapshot = self.snapshot_records();
        if let Err(e) = self.persist_snapshot(&snapshot) {
            let mut tokens = self.tokens.write().expect("token lock poisoned");
            if let Some(stored) = tokens.iter_mut().find(|s| s.record.id == id) {
                stored.record.status = prev;
            }
            return Err(e);
        }
        Ok(true)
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
        let tokens = self.tokens.read().expect("token lock poisoned");
        for stored in tokens.iter() {
            if !matches!(stored.record.status, TokenStatus::Active {}) {
                continue;
            }
            let Some(stored_digest) = &stored.digest else {
                continue;
            };
            if constant_time_eq_digest(&digest, stored_digest) {
                return Some(stored.record.clone());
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
        self.snapshot_records()
    }

    /// True when at least one token record is still active. Revoked-only
    /// registries must not keep DevOpen locked down after the last revocation.
    #[must_use]
    pub fn has_active(&self) -> bool {
        self.tokens
            .read()
            .expect("token lock poisoned")
            .iter()
            .any(|stored| matches!(stored.record.status, TokenStatus::Active {}))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_scope_blank_entry_never_grants_wildcard_access() {
        assert!(!repo_scope_allows(
            &["owner/a".to_string(), "".to_string()],
            "victim",
            "secret"
        ));
        assert!(!repo_scope_allows(&["".to_string()], "victim", "secret"));
        assert!(!repo_scope_allows(&["   ".to_string()], "victim", "secret"));
        assert!(repo_scope_allows(
            &["owner/a".to_string(), "".to_string()],
            "owner",
            "a"
        ));
        assert!(repo_scope_allows(&[], "victim", "secret"));
    }

    #[test]
    fn repo_scope_bare_name_never_matches_other_owner() {
        assert!(!repo_scope_allows(
            &["secret".to_string()],
            "victim",
            "secret"
        ));
        assert!(repo_scope_allows(
            &["victim/secret".to_string()],
            "victim",
            "secret"
        ));
        assert!(!repo_scope_allows(
            &["victim/secret".to_string()],
            "other",
            "secret"
        ));
        assert!(repo_scope_allows(
            &["victim/*".to_string()],
            "victim",
            "secret"
        ));
        assert!(!repo_scope_allows(
            &["other/*".to_string()],
            "victim",
            "secret"
        ));
        assert!(repo_scope_allows(&["*".to_string()], "victim", "secret"));
        assert!(repo_scope_allows(&[], "victim", "secret"));
    }

    #[test]
    fn validate_repo_scopes_rejects_bare_names() {
        assert!(validate_repo_scopes(&["secret".to_string()]).is_err());
        assert!(validate_repo_scopes(&["".to_string()]).is_err());
        assert!(validate_repo_scopes(&["owner/".to_string()]).is_err());
        assert!(validate_repo_scopes(&["/name".to_string()]).is_err());
        assert!(validate_repo_scopes(&["*".to_string()]).is_ok());
        assert!(validate_repo_scopes(&["owner/*".to_string()]).is_ok());
        assert!(validate_repo_scopes(&["owner/name".to_string()]).is_ok());
    }

    #[test]
    fn parse_authorization_bounds_header_and_basic_username_lengths() {
        use base64::Engine as _;
        fn basic(user: &str, pass: &str) -> String {
            let raw = format!("{user}:{pass}");
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(raw.as_bytes())
            )
        }
        let ok = basic("alice", "ga_secret");
        assert_eq!(parse_authorization(Some(&ok)).as_deref(), Some("ga_secret"));
        let long_user = "u".repeat(MAX_BASIC_USERNAME_BYTES + 1);
        assert_eq!(
            parse_authorization(Some(&basic(&long_user, "ga_secret"))),
            None,
            "overlong Basic username must be rejected"
        );
        let overlong_header = format!("Bearer {}", "a".repeat(MAX_AUTHORIZATION_HEADER_BYTES));
        assert_eq!(
            parse_authorization(Some(&overlong_header)),
            None,
            "overlong Authorization header must be rejected"
        );
        assert_eq!(
            parse_authorization(Some("Bearer ok")),
            Some("ok".to_string())
        );
    }

    #[test]
    fn try_generate_raw_token_and_normalize_parent_dir() {
        let t1 = try_generate_raw_token().expect("urandom available");
        let t2 = try_generate_raw_token().expect("urandom available");
        assert!(t1.starts_with("ga_") && t1.len() == 67);
        assert!(t1[3..].bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(t1, t2);
        assert_eq!(
            normalize_parent_dir(Path::new("tokens.json")).unwrap(),
            Path::new(".")
        );
        assert_eq!(
            normalize_parent_dir(Path::new("/tmp/x/tokens.json")).unwrap(),
            Path::new("/tmp/x")
        );
    }

    #[test]
    fn persist_tokens_atomic_commits_on_rename_and_cleans_tmp() {
        let base = std::env::temp_dir().join(format!(
            "graft-auth-persist-{}-{}",
            std::process::id(),
            crate::timex::unix_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let path = base.join("tokens.json");
        // Post-rename directory fsync failure must NOT report an error: the
        // rename already committed tokens.json, so callers must keep in-memory
        // state instead of rolling back and diverging from disk.
        let res = persist_tokens_atomic(&path, b"[]", |_| {
            Err(std::io::Error::other("injected dir fsync failure"))
        });
        assert!(
            res.is_ok(),
            "post-rename fsync failure must be non-fatal: {res:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"[]");
        let tmp_files = |dir: &Path| -> Vec<String> {
            std::fs::read_dir(dir)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.ends_with(".tmp"))
                .collect()
        };
        assert!(
            tmp_files(&base).is_empty(),
            "temp tokens file must not leak: {:?}",
            tmp_files(&base)
        );
        // Rename failure is pre-commit: must return Err and remove tmp.
        let dir_target = base.join("tokens-is-a-dir");
        std::fs::create_dir(&dir_target).unwrap();
        let err = persist_tokens_atomic(&dir_target, b"new", |_| Ok(()));
        assert!(err.is_err(), "rename onto a directory must fail");
        assert!(
            tmp_files(&base).is_empty(),
            "pre-rename failure must remove tmp: {:?}",
            tmp_files(&base)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "tokens.json must stay 0600");
        }
        // A bound registry persists through the same commit-point path.
        let reg_path = base.join("registry-tokens.json");
        let reg = TokenRegistry::new();
        reg.set_persist_path(&reg_path);
        let rec = reg
            .try_register_raw(
                "tok-test",
                "ga_raw_secret",
                "alice",
                PrincipalKind::Human,
                Role::Write,
                Vec::new(),
            )
            .unwrap();
        assert_eq!(rec.id, "tok-test");
        assert!(reg.authenticate_raw("ga_raw_secret").is_some());
        let loaded = TokenRegistry::load_tokens_file(reg_path.to_str().unwrap()).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, "tok-test");
        let _ = std::fs::remove_dir_all(&base);
    }
}
