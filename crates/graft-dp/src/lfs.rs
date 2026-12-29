//! Standard Git LFS Batch API v1 & content-addressed streaming object store.
//!
//! Endpoints (standard `git-lfs` client derivation from `/{owner}/{repo}[.git]`):
//! - `POST /{owner}/{repo}[.git]/info/lfs/objects/batch`
//! - `PUT  /{owner}/{repo}[.git]/info/lfs/objects/{oid}` (streaming SHA-256 verified)
//! - `GET  /{owner}/{repo}[.git]/info/lfs/objects/{oid}` (streaming download)
//! - `HEAD /{owner}/{repo}[.git]/info/lfs/objects/{oid}`
//! - `POST /{owner}/{repo}[.git]/info/lfs/verify`
//!
//! Objects live under `<data_dir>/dp-lfs/<owner>/<repo>/<oid[0..2]>/<oid>`,
//! isolated from ephemeral `dp-artifacts` so artifact TTL sweeps never delete
//! committed Git LFS blobs.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use graft_core::http_body::{
    BodyFraming, ExpectContinue, FramedBodyReader, constant_time_eq_secret,
};
use graft_core::model::{is_safe_host_authority, valid_segment};
use graft_core::wire::INTERNAL_TOKEN_HEADER;

use crate::dataplane::DataPlane;
use crate::reply::{Reply, h};
use crate::rpc::{HttpRequest, actor_from_request, rpc_error_reply, write_reply};

const LFS_MEDIA_TYPE: &str = "application/vnd.git-lfs+json";
const DEFAULT_MAX_LFS_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
const MAX_LFS_JSON_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
const MAX_LFS_BATCH_OBJECTS: usize = 1000;
const LFS_LINK_TTL_SECS: u64 = 3600;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Parsed Git LFS HTTP route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LfsRoute {
    Batch {
        owner: String,
        repo: String,
    },
    Object {
        owner: String,
        repo: String,
        oid: String,
    },
    Verify {
        owner: String,
        repo: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LfsOperation {
    Download {},
    Upload {},
}

impl LfsOperation {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "download" => Some(Self::Download {}),
            "upload" => Some(Self::Upload {}),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct BatchRequest {
    operation: String,
    #[serde(default)]
    transfers: Vec<String>,
    #[serde(default)]
    objects: Vec<LfsObjectSpec>,
}

#[derive(Debug, Deserialize)]
struct LfsObjectSpec {
    oid: String,
    size: u64,
}

#[derive(Debug, Serialize)]
struct BatchResponse {
    transfer: &'static str,
    objects: Vec<BatchObjectResponse>,
}

#[derive(Debug, Serialize)]
struct BatchObjectResponse {
    oid: String,
    size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    authenticated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    actions: Option<BTreeMap<&'static str, LfsAction>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<LfsObjectError>,
}

#[derive(Debug, Serialize)]
struct LfsAction {
    href: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    header: BTreeMap<String, String>,
    expires_in: u64,
}

#[derive(Debug, Serialize)]
struct LfsObjectError {
    code: u16,
    message: String,
}

enum StreamError {
    TooLarge {},
    DigestMismatch { expected: String, actual: String },
    BadFraming(String),
    Io(io::Error),
}

fn max_lfs_bytes() -> u64 {
    std::env::var("GRAFT_MAX_LFS_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_LFS_BYTES)
}

/// Validate a Git LFS SHA-256 object ID (exact 64 lowercase hex characters).
#[must_use]
pub fn is_valid_lfs_oid(oid: &str) -> bool {
    oid.len() == 64 && oid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

const LFS_POINTER_VERSIONS: [&str; 3] = [
    "https://git-lfs.github.com/spec/v1",
    "https://hawser.github.com/spec/v1",
    "http://git-media.io/v/2",
];
/// git-lfs `BlobSizeCutoff`: blobs of this size or larger are never pointers.
const MAX_LFS_POINTER_BYTES: usize = 1024;

/// Parsed canonical Git LFS pointer (`oid sha256:<hex>` + `size <n>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LfsPointer {
    pub oid: String,
    pub size: u64,
}

fn is_lfs_version_value(value: &str) -> bool {
    LFS_POINTER_VERSIONS.contains(&value)
}

fn go_space_prefix_len(b: &[u8]) -> usize {
    match b {
        [0x09 | 0x0a | 0x0b | 0x0c | 0x0d | 0x20, ..] => 1,
        [0xc2, 0x85 | 0xa0, ..] => 2,
        [0xe1, 0x9a, 0x80, ..] | [0xe2, 0x81, 0x9f, ..] | [0xe3, 0x80, 0x80, ..] => 3,
        [0xe2, 0x80, 0x80..=0x8a | 0xa8 | 0xa9 | 0xaf, ..] => 3,
        _ => 0,
    }
}

fn go_space_suffix_len(b: &[u8]) -> usize {
    match b {
        [.., 0x09 | 0x0a | 0x0b | 0x0c | 0x0d | 0x20] => 1,
        [.., 0xc2, 0x85 | 0xa0] => 2,
        [.., 0xe1, 0x9a, 0x80] | [.., 0xe2, 0x81, 0x9f] | [.., 0xe3, 0x80, 0x80] => 3,
        [.., 0xe2, 0x80, 0x80..=0x8a | 0xa8 | 0xa9 | 0xaf] => 3,
        _ => 0,
    }
}

/// Strip all Go `bytes.TrimSpace` whitespace (ASCII + Unicode `IsSpace`)
/// from both ends so LFS pointer detection matches `git-lfs` parity.
#[must_use]
pub fn trim_go_space(mut data: &[u8]) -> &[u8] {
    loop {
        let n = go_space_prefix_len(data);
        if n == 0 {
            break;
        }
        data = &data[n..];
    }
    loop {
        let n = go_space_suffix_len(data);
        if n == 0 {
            break;
        }
        data = &data[..data.len() - n];
    }
    data
}

fn pointer_trimmed(data: &[u8]) -> Option<&[u8]> {
    if data.len() >= MAX_LFS_POINTER_BYTES {
        return None;
    }
    Some(trim_go_space(data))
}

fn is_lfs_version_line(line: &[u8]) -> bool {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    line.strip_prefix(b"version ")
        .and_then(|v| std::str::from_utf8(v).ok())
        .is_some_and(is_lfs_version_value)
}

/// Parse a canonical Git LFS v1 pointer blob. Returns `None` for anything
/// that is not an exact pointer (so ordinary files containing the marker are
/// still scanned as blob content).
#[must_use]
pub fn parse_lfs_pointer(data: &[u8]) -> Option<LfsPointer> {
    let body = pointer_trimmed(data)?;
    if body.is_empty() {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    let mut saw_version = false;
    let mut oid: Option<String> = None;
    let mut size: Option<u64> = None;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_once(' ')?;
        match key {
            "version" => {
                if saw_version || oid.is_some() || size.is_some() || !is_lfs_version_value(value) {
                    return None;
                }
                saw_version = true;
            }
            "oid" => {
                if !saw_version || oid.is_some() {
                    return None;
                }
                let hex = value.strip_prefix("sha256:")?;
                if !is_valid_lfs_oid(hex) {
                    return None;
                }
                oid = Some(hex.to_string());
            }
            "size" => {
                if !saw_version
                    || oid.is_none()
                    || size.is_some()
                    || value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                size = Some(value.parse::<u64>().ok()?);
            }
            _ if key.starts_with("ext-") => {
                let name = &key[4..];
                if name.is_empty()
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
                    || value.trim().is_empty()
                {
                    return None;
                }
            }
            _ => return None,
        }
    }
    if !saw_version {
        return None;
    }
    Some(LfsPointer {
        oid: oid?,
        size: size?,
    })
}

/// True when a small blob begins with a known Git LFS pointer version line
/// (optionally preceded by `ext-` lines). Used by quarantine to fail closed on
/// pointers that fail strict parsing instead of silently scanning them as
/// ordinary file content.
#[must_use]
pub fn looks_like_lfs_pointer(data: &[u8]) -> bool {
    let Some(body) = pointer_trimmed(data) else {
        return false;
    };
    for line in body.split(|&b| b == b'\n') {
        if is_lfs_version_line(line) {
            return true;
        }
        let is_ext = line
            .strip_prefix(b"ext-")
            .is_some_and(|rest| rest.contains(&b' '));
        if !is_ext {
            return false;
        }
    }
    false
}

/// Validated `<data_dir>/dp-lfs/<owner>/<repo>` directory for LFS objects.
#[must_use]
pub fn lfs_repo_dir(data_dir: &Path, owner: &str, repo: &str) -> Option<PathBuf> {
    if !valid_segment(owner) || !valid_segment(repo) {
        return None;
    }
    Some(data_dir.join("dp-lfs").join(owner).join(repo))
}

/// Validated `<repo_dir>/<oid[0..2]>/<oid>` path for one LFS object.
#[must_use]
pub fn lfs_object_path_in(repo_dir: &Path, oid: &str) -> Option<PathBuf> {
    if !is_valid_lfs_oid(oid) {
        return None;
    }
    Some(repo_dir.join(&oid[..2]).join(oid))
}

/// Classify a Git LFS HTTP path (`/{owner}/{repo}[.git]/info/lfs/...`).
#[must_use]
pub fn classify_lfs_path(path: &str) -> Option<LfsRoute> {
    let mut segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.first().is_some_and(|s| *s == "all") {
        segs.remove(0);
    }
    if segs.len() < 5 || segs[2] != "info" || segs[3] != "lfs" {
        return None;
    }
    let owner = segs[0];
    let repo = segs[1].strip_suffix(".git").unwrap_or(segs[1]);
    if !valid_segment(owner) || !valid_segment(repo) {
        return None;
    }
    match &segs[4..] {
        ["objects", "batch"] => Some(LfsRoute::Batch {
            owner: owner.to_string(),
            repo: repo.to_string(),
        }),
        ["objects", oid] => Some(LfsRoute::Object {
            owner: owner.to_string(),
            repo: repo.to_string(),
            oid: (*oid).to_string(),
        }),
        ["verify"] => Some(LfsRoute::Verify {
            owner: owner.to_string(),
            repo: repo.to_string(),
        }),
        _ => None,
    }
}

fn lfs_object_path(dp: &DataPlane, owner: &str, repo: &str, oid: &str) -> Option<PathBuf> {
    lfs_object_path_in(&lfs_repo_dir(dp.data_dir(), owner, repo)?, oid)
}

fn lfs_json_reply<T: Serialize>(status: u16, value: &T) -> Reply {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    Reply::buf(status, vec![h("Content-Type", LFS_MEDIA_TYPE)], body)
}

fn lfs_error_reply(status: u16, message: &str) -> Reply {
    lfs_json_reply(status, &serde_json::json!({"message": message}))
}

const LFS_PUBLIC_ORIGIN_HEADER: &str = "X-Graft-Public-Origin";

fn is_valid_forwarded_prefix(raw: &str) -> bool {
    let p = raw.trim().trim_end_matches('/');
    !p.is_empty()
        && p.starts_with('/')
        && !p.contains("..")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

fn is_valid_origin_url(raw: &str) -> bool {
    let rest = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"));
    let Some(rest) = rest else {
        return false;
    };
    let (host, prefix) = match rest.split_once('/') {
        Some((h, p)) => (h, Some(format!("/{p}"))),
        None => (rest, None),
    };
    is_safe_host_authority(host) && prefix.as_deref().is_none_or(is_valid_forwarded_prefix)
}

fn derive_origin(dp: &DataPlane, req: &HttpRequest) -> String {
    // In split CP -> DP mode, trust the CP-validated public origin only when
    // authenticated by the shared internal token.
    if !dp.internal_token().is_empty()
        && let Some(tok) = req.header(INTERNAL_TOKEN_HEADER)
        && constant_time_eq_secret(tok, dp.internal_token())
        && let Some(cp_origin) = req.header(LFS_PUBLIC_ORIGIN_HEADER).map(str::trim)
        && is_valid_origin_url(cp_origin)
    {
        return cp_origin.trim_end_matches('/').to_string();
    }

    let fallback = dp.public_origin();
    let default_scheme = if fallback.starts_with("https://") {
        "https"
    } else {
        "http"
    };
    let valid_host = req
        .header("Host")
        .map(str::trim)
        .filter(|h| is_safe_host_authority(h));

    if !dp.trust_proxy() {
        return match valid_host {
            Some(host) => format!("{default_scheme}://{host}"),
            None => fallback,
        };
    }

    let scheme = req
        .header("X-Forwarded-Proto")
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|p| p.eq_ignore_ascii_case("http") || p.eq_ignore_ascii_case("https"))
        .map(|p| {
            if p.eq_ignore_ascii_case("http") {
                "http"
            } else {
                "https"
            }
        })
        .unwrap_or(default_scheme);
    let host = req
        .header("X-Forwarded-Host")
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|h| is_safe_host_authority(h))
        .or(valid_host);
    let prefix = req
        .header("X-Forwarded-Prefix")
        .map(|v| v.trim().trim_end_matches('/'))
        .filter(|p| is_valid_forwarded_prefix(p))
        .unwrap_or("");
    match host {
        Some(h) => format!("{scheme}://{h}{prefix}"),
        None => format!("{fallback}{prefix}"),
    }
}

fn authorize_lfs(
    dp: &DataPlane,
    req: &HttpRequest,
    owner: &str,
    repo: &str,
    service: &str,
) -> Result<(), Reply> {
    let actor = actor_from_request(req);
    let authorization = req.header("Authorization").unwrap_or("");
    let auth = dp
        .git_authorization(owner, repo, service, &actor, "default", authorization)
        .map_err(rpc_error_reply)?;
    if !auth.allowed {
        return Err(DataPlane::auth_failure_reply(&auth));
    }
    Ok(())
}

/// Handle streaming Git LFS HTTP requests directly between transport and disk.
/// Returns `true` if `req.path` is a Git LFS endpoint.
pub fn handle_streaming_lfs<S: Read + Write>(
    dp: &DataPlane,
    reader: &mut BufReader<S>,
    req: &HttpRequest,
    framing: BodyFraming,
    expect: ExpectContinue,
) -> bool {
    let Some(route) = classify_lfs_path(&req.path) else {
        return false;
    };
    let method = req.method.to_ascii_uppercase();
    match (method.as_str(), route) {
        ("POST", LfsRoute::Batch { owner, repo }) => {
            let reply = match read_small_body(reader, framing, expect, MAX_LFS_JSON_BYTES) {
                Ok(body) => handle_batch(dp, req, &owner, &repo, &body),
                Err(reply) => reply,
            };
            write_reply(reader.get_mut(), reply);
        }
        ("POST", LfsRoute::Verify { owner, repo }) => {
            let reply = match read_small_body(reader, framing, expect, MAX_LFS_JSON_BYTES) {
                Ok(body) => handle_verify(dp, req, &owner, &repo, &body),
                Err(reply) => reply,
            };
            write_reply(reader.get_mut(), reply);
        }
        ("PUT", LfsRoute::Object { owner, repo, oid }) => {
            handle_put_object(
                PutTarget {
                    dp,
                    owner: &owner,
                    repo: &repo,
                    oid: &oid,
                },
                reader,
                req,
                framing,
                expect,
            );
        }
        ("GET", LfsRoute::Object { owner, repo, oid }) => {
            handle_get_object(dp, reader.get_mut(), req, &owner, &repo, &oid, false);
        }
        ("HEAD", LfsRoute::Object { owner, repo, oid }) => {
            handle_get_object(dp, reader.get_mut(), req, &owner, &repo, &oid, true);
        }
        _ => write_reply(reader.get_mut(), lfs_error_reply(405, "method not allowed")),
    }
    true
}

fn read_small_body<S: Read + Write>(
    reader: &mut BufReader<S>,
    framing: BodyFraming,
    expect: ExpectContinue,
    limit: usize,
) -> Result<Vec<u8>, Reply> {
    if expect == (ExpectContinue::Requested {}) && framing != (BodyFraming::Empty {}) {
        let _ = reader.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = reader.get_mut().flush();
    }
    if let BodyFraming::ContentLength(n) = framing
        && n > limit as u64
    {
        return Err(lfs_error_reply(413, "LFS request body too large"));
    }
    let mut buf = Vec::new();
    if framing == (BodyFraming::Empty {}) {
        return Ok(buf);
    }
    stream_framed_into(reader, framing, limit as u64, &mut buf).map_err(|e| match e {
        StreamError::TooLarge {} => lfs_error_reply(413, "LFS request body too large"),
        _ => lfs_error_reply(400, "invalid LFS request body"),
    })?;
    Ok(buf)
}

fn handle_batch(dp: &DataPlane, req: &HttpRequest, owner: &str, repo: &str, body: &[u8]) -> Reply {
    let parsed: BatchRequest = match serde_json::from_slice(body) {
        Ok(b) => b,
        Err(e) => return lfs_error_reply(422, &format!("invalid LFS batch request: {e}")),
    };
    let Some(operation) = LfsOperation::parse(&parsed.operation) else {
        return lfs_error_reply(422, "invalid LFS operation: expected download or upload");
    };
    let service = match operation {
        LfsOperation::Download {} => "git-upload-pack",
        LfsOperation::Upload {} => "git-receive-pack",
    };
    if let Err(reply) = authorize_lfs(dp, req, owner, repo, service) {
        return reply;
    }
    if !parsed.transfers.is_empty() && !parsed.transfers.iter().any(|t| t == "basic") {
        return lfs_error_reply(422, "unsupported transfer adapter; only basic is supported");
    }
    if parsed.objects.len() > MAX_LFS_BATCH_OBJECTS {
        return lfs_error_reply(422, "too many objects in single LFS batch");
    }

    let origin = derive_origin(dp, req);
    let max_bytes = max_lfs_bytes();
    let mut auth_hdr = BTreeMap::new();
    lfs_echo_auth_header(req.header("Authorization"), &mut auth_hdr);

    let ctx = BatchCtx {
        dp,
        owner,
        repo,
        op: operation,
        origin: &origin,
        auth_hdr: &auth_hdr,
        max_bytes,
    };
    let mut objects = Vec::with_capacity(parsed.objects.len());
    for obj in parsed.objects {
        objects.push(build_batch_object(&ctx, obj));
    }
    lfs_json_reply(
        200,
        &BatchResponse {
            transfer: "basic",
            objects,
        },
    )
}

struct BatchCtx<'a> {
    dp: &'a DataPlane,
    owner: &'a str,
    repo: &'a str,
    op: LfsOperation,
    origin: &'a str,
    auth_hdr: &'a BTreeMap<String, String>,
    max_bytes: u64,
}

/// Maximum `Authorization` header value echoed into LFS batch action headers.
/// Bound prevents response amplification across up to `MAX_LFS_BATCH_OBJECTS`
/// objects.
const MAX_LFS_AUTH_ECHO_BYTES: usize = 1024;

fn lfs_echo_auth_header(auth: Option<&str>, dst: &mut BTreeMap<String, String>) {
    if let Some(a) = auth
        && !a.is_empty()
        && a.len() <= MAX_LFS_AUTH_ECHO_BYTES
    {
        dst.insert("Authorization".to_string(), a.to_string());
    }
}

fn build_batch_object(ctx: &BatchCtx<'_>, obj: LfsObjectSpec) -> BatchObjectResponse {
    let Some(path) = lfs_object_path(ctx.dp, ctx.owner, ctx.repo, &obj.oid) else {
        return batch_obj_err(obj, 422, "invalid oid: expected 64 lowercase hex chars");
    };
    if obj.size > ctx.max_bytes {
        return batch_obj_err(obj, 422, "object exceeds maximum LFS size limit");
    }
    let existing = fs::metadata(&path).ok().map(|m| m.len());
    let obj_href = format!(
        "{}/{}/{}.git/info/lfs/objects/{}",
        ctx.origin, ctx.owner, ctx.repo, obj.oid
    );
    match ctx.op {
        LfsOperation::Download {} => match existing {
            Some(len) if len == obj.size => {
                let mut actions = BTreeMap::new();
                actions.insert(
                    "download",
                    LfsAction {
                        href: obj_href,
                        header: ctx.auth_hdr.clone(),
                        expires_in: LFS_LINK_TTL_SECS,
                    },
                );
                BatchObjectResponse {
                    oid: obj.oid,
                    size: obj.size,
                    authenticated: Some(true),
                    actions: Some(actions),
                    error: None,
                }
            }
            Some(_) => batch_obj_err(obj, 422, "stored object size mismatch"),
            None => batch_obj_err(obj, 404, "object not found"),
        },
        LfsOperation::Upload {} => {
            if existing == Some(obj.size) {
                return BatchObjectResponse {
                    oid: obj.oid,
                    size: obj.size,
                    authenticated: Some(true),
                    actions: None,
                    error: None,
                };
            }
            let verify_href = format!(
                "{}/{}/{}.git/info/lfs/verify",
                ctx.origin, ctx.owner, ctx.repo
            );
            let mut actions = BTreeMap::new();
            actions.insert(
                "upload",
                LfsAction {
                    href: obj_href,
                    header: ctx.auth_hdr.clone(),
                    expires_in: LFS_LINK_TTL_SECS,
                },
            );
            actions.insert(
                "verify",
                LfsAction {
                    href: verify_href,
                    header: ctx.auth_hdr.clone(),
                    expires_in: LFS_LINK_TTL_SECS,
                },
            );
            BatchObjectResponse {
                oid: obj.oid,
                size: obj.size,
                authenticated: Some(true),
                actions: Some(actions),
                error: None,
            }
        }
    }
}

fn batch_obj_err(obj: LfsObjectSpec, code: u16, msg: &str) -> BatchObjectResponse {
    BatchObjectResponse {
        oid: obj.oid,
        size: obj.size,
        authenticated: None,
        actions: None,
        error: Some(LfsObjectError {
            code,
            message: msg.to_string(),
        }),
    }
}

fn handle_verify(dp: &DataPlane, req: &HttpRequest, owner: &str, repo: &str, body: &[u8]) -> Reply {
    if let Err(reply) = authorize_lfs(dp, req, owner, repo, "git-receive-pack") {
        return reply;
    }
    let spec: LfsObjectSpec = match serde_json::from_slice(body) {
        Ok(s) => s,
        Err(e) => return lfs_error_reply(422, &format!("invalid verify payload: {e}")),
    };
    let Some(path) = lfs_object_path(dp, owner, repo, &spec.oid) else {
        return lfs_error_reply(422, "invalid oid");
    };
    match fs::metadata(&path) {
        Ok(m) if m.len() == spec.size => {
            Reply::buf(200, vec![h("Content-Type", LFS_MEDIA_TYPE)], Vec::new())
        }
        Ok(_) => lfs_error_reply(422, "object size does not match"),
        Err(_) => lfs_error_reply(404, "object not found"),
    }
}

struct PutTarget<'a> {
    dp: &'a DataPlane,
    owner: &'a str,
    repo: &'a str,
    oid: &'a str,
}

fn handle_put_object<S: Read + Write>(
    target: PutTarget<'_>,
    reader: &mut BufReader<S>,
    req: &HttpRequest,
    framing: BodyFraming,
    expect: ExpectContinue,
) {
    if let Err(reply) = authorize_lfs(
        target.dp,
        req,
        target.owner,
        target.repo,
        "git-receive-pack",
    ) {
        write_reply(reader.get_mut(), reply);
        return;
    }
    let Some(final_path) = lfs_object_path(target.dp, target.owner, target.repo, target.oid) else {
        write_reply(reader.get_mut(), lfs_error_reply(422, "invalid oid"));
        return;
    };
    let max_bytes = max_lfs_bytes();
    if let BodyFraming::ContentLength(n) = framing
        && n > max_bytes
    {
        write_reply(
            reader.get_mut(),
            lfs_error_reply(413, "LFS object too large"),
        );
        return;
    }
    if expect == (ExpectContinue::Requested {}) && framing != (BodyFraming::Empty {}) {
        let _ = reader.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = reader.get_mut().flush();
    }
    let reply = match stream_put_to_disk(reader, framing, max_bytes, &final_path, target.oid) {
        Ok(()) => Reply::buf(
            200,
            vec![h("ETag", format!("\"{}\"", target.oid))],
            Vec::new(),
        ),
        Err(StreamError::TooLarge {}) => lfs_error_reply(413, "LFS object too large"),
        Err(StreamError::DigestMismatch { expected, actual }) => lfs_error_reply(
            422,
            &format!("sha256 mismatch: expected {expected}, got {actual}"),
        ),
        Err(StreamError::BadFraming(m)) => lfs_error_reply(400, &m),
        Err(StreamError::Io(e)) => lfs_error_reply(500, &format!("storage error: {e}")),
    };
    write_reply(reader.get_mut(), reply);
}

fn stream_put_to_disk<S: Read + Write>(
    reader: &mut BufReader<S>,
    framing: BodyFraming,
    max_bytes: u64,
    final_path: &Path,
    expected_oid: &str,
) -> Result<(), StreamError> {
    let parent = final_path
        .parent()
        .ok_or_else(|| StreamError::Io(io::Error::other("missing parent dir")))?;
    fs::create_dir_all(parent).map_err(StreamError::Io)?;
    let mut tmp: Option<PathBuf> = None;
    let mut last_err: Option<StreamError> = None;
    for _ in 0..16 {
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{expected_oid}.{}.{n}.tmp", std::process::id()));
        match write_and_hash_tmp(reader, framing, max_bytes, &candidate, expected_oid) {
            Ok(()) => {
                tmp = Some(candidate);
                break;
            }
            Err(StreamError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(StreamError::Io(e));
            }
            Err(err) => {
                let _ = fs::remove_file(&candidate);
                return Err(err);
            }
        }
    }
    let Some(tmp) = tmp else {
        return Err(last_err.unwrap_or_else(|| {
            StreamError::Io(io::Error::other("could not allocate LFS temp file"))
        }));
    };
    if let Err(err) = fs::rename(&tmp, final_path) {
        let _ = fs::remove_file(&tmp);
        return Err(StreamError::Io(err));
    }
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn write_and_hash_tmp<S: Read + Write>(
    reader: &mut BufReader<S>,
    framing: BodyFraming,
    max_bytes: u64,
    tmp: &Path,
    expected_oid: &str,
) -> Result<(), StreamError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts.open(tmp).map_err(StreamError::Io)?;
    let mut sink = HashingWriter::new(file);
    if framing != (BodyFraming::Empty {}) {
        stream_framed_into(reader, framing, max_bytes, &mut sink)?;
    }
    let (file, actual) = sink.finish().map_err(StreamError::Io)?;
    file.sync_all().map_err(StreamError::Io)?;
    if actual != expected_oid {
        return Err(StreamError::DigestMismatch {
            expected: expected_oid.to_string(),
            actual,
        });
    }
    Ok(())
}

struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn finish(mut self) -> io::Result<(W, String)> {
        self.inner.flush()?;
        let digest = self.hasher.finalize();
        Ok((self.inner, hex_lower(&digest)))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn stream_framed_into<S: Read, W: Write>(
    reader: &mut BufReader<S>,
    framing: BodyFraming,
    max_bytes: u64,
    out: &mut W,
) -> Result<(), StreamError> {
    let mut body_reader = FramedBodyReader::new(reader, framing, max_bytes);
    let mut buf = [0u8; 64 * 1024];
    loop {
        match body_reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => out.write_all(&buf[..n]).map_err(StreamError::Io)?,
            Err(e) if body_reader.exceeded_limit() => {
                let _ = e;
                return Err(StreamError::TooLarge {});
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                return Err(StreamError::BadFraming(e.to_string()));
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(StreamError::BadFraming(e.to_string()));
            }
            Err(e) => return Err(StreamError::Io(e)),
        }
    }
}

fn handle_get_object<W: Write>(
    dp: &DataPlane,
    out: &mut W,
    req: &HttpRequest,
    owner: &str,
    repo: &str,
    oid: &str,
    head_only: bool,
) {
    if let Err(reply) = authorize_lfs(dp, req, owner, repo, "git-upload-pack") {
        write_reply(out, reply);
        return;
    }
    let Some(path) = lfs_object_path(dp, owner, repo, oid) else {
        write_reply(out, lfs_error_reply(422, "invalid oid"));
        return;
    };
    let Ok(mut f) = File::open(&path) else {
        write_reply(out, lfs_error_reply(404, "object not found"));
        return;
    };
    let Ok(meta) = f.metadata() else {
        write_reply(out, lfs_error_reply(404, "object not found"));
        return;
    };
    let head = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/octet-stream\r\n\
         Content-Length: {}\r\n\
         ETag: \"{oid}\"\r\n\
         Cache-Control: private, max-age=31536000, immutable\r\n\
         Connection: close\r\n\r\n",
        meta.len()
    );
    if out.write_all(head.as_bytes()).is_ok() {
        if !head_only {
            let _ = io::copy(&mut f, out);
        }
        let _ = out.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_lfs_routes_with_and_without_git_suffix() {
        let oid = "a".repeat(64);
        assert_eq!(
            classify_lfs_path("/acme/app.git/info/lfs/objects/batch"),
            Some(LfsRoute::Batch {
                owner: "acme".into(),
                repo: "app".into(),
            })
        );
        assert_eq!(
            classify_lfs_path(&format!("/acme/app/info/lfs/objects/{oid}")),
            Some(LfsRoute::Object {
                owner: "acme".into(),
                repo: "app".into(),
                oid: oid.clone(),
            })
        );
        assert_eq!(
            classify_lfs_path("/all/acme/app.git/info/lfs/verify"),
            Some(LfsRoute::Verify {
                owner: "acme".into(),
                repo: "app".into(),
            })
        );
        assert_eq!(classify_lfs_path("/acme/app/info/refs"), None);
        assert!(is_valid_lfs_oid(&oid));
        assert!(!is_valid_lfs_oid(&"A".repeat(64)));
        assert!(!is_valid_lfs_oid("../etc/passwd"));
    }

    #[test]
    fn lfs_batch_auth_echo_bounds_header_length() {
        let mut echoed = BTreeMap::new();
        lfs_echo_auth_header(Some("Basic dXNlcjp0b2tlbg=="), &mut echoed);
        assert_eq!(
            echoed.get("Authorization").map(String::as_str),
            Some("Basic dXNlcjp0b2tlbg==")
        );
        let mut omitted = BTreeMap::new();
        let overlong = format!("Bearer {}", "a".repeat(MAX_LFS_AUTH_ECHO_BYTES));
        lfs_echo_auth_header(Some(&overlong), &mut omitted);
        assert!(
            omitted.is_empty(),
            "overlong Authorization header must not be echoed per object"
        );
        lfs_echo_auth_header(Some(""), &mut omitted);
        assert!(omitted.is_empty());
        lfs_echo_auth_header(None, &mut omitted);
        assert!(omitted.is_empty());
    }

    #[test]
    fn parses_only_strict_lfs_pointers() {
        let oid = "b".repeat(64);
        let parse = |s: &str| parse_lfs_pointer(s.as_bytes());
        let valid =
            format!("version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize 12345\n");
        assert_eq!(
            parse(&valid),
            Some(LfsPointer {
                oid: oid.clone(),
                size: 12345
            })
        );
        let traversal =
            "version https://git-lfs.github.com/spec/v1\noid sha256:../../etc/passwd\nsize 1\n";
        assert!(parse(traversal).is_none());
        let uppercase = format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize 1\n",
            "B".repeat(64)
        );
        assert!(parse(&uppercase).is_none());
        let missing_size =
            format!("version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\n");
        assert!(parse(&missing_size).is_none());
        let extra = format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize 1\nextra value\n"
        );
        assert!(parse(&extra).is_none());
        let with_ext = format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize 1\next-0-foo bar\n"
        );
        assert_eq!(
            parse(&with_ext),
            Some(LfsPointer {
                oid: oid.clone(),
                size: 1
            })
        );
        assert!(looks_like_lfs_pointer(with_ext.as_bytes()));
        assert!(!looks_like_lfs_pointer(b"ordinary file\n"));
        assert!(parse("version https://git-lfs.github.com/spec/v1\n").is_none());
        assert!(parse("ordinary file\n").is_none());

        for version in [
            "https://git-lfs.github.com/spec/v1",
            "https://hawser.github.com/spec/v1",
            "http://git-media.io/v/2",
        ] {
            let p = format!("version {version}\noid sha256:{oid}\nsize 1\n");
            let ws = format!("\r\n  {p}\t\n");
            let want = Some(LfsPointer {
                oid: oid.clone(),
                size: 1,
            });
            assert_eq!(parse(&p), want, "version {version}");
            assert_eq!(parse(&ws), want, "whitespace-wrapped version {version}");
        }
        let ext_first = format!(
            "\n ext-0-foo bar\nversion https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize 1\n"
        );
        assert_eq!(
            parse(&ext_first),
            Some(LfsPointer {
                oid: oid.clone(),
                size: 1
            })
        );
        assert!(looks_like_lfs_pointer(ext_first.as_bytes()));
        assert!(looks_like_lfs_pointer(
            b"ext-0-foo bar\nversion http://git-media.io/v/2\nwrong\n"
        ));
        // git-lfs BlobSizeCutoff is strict: >= 1024 bytes is never a pointer.
        let large = format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize 1\n{}",
            "a".repeat(1024)
        );
        assert!(large.len() >= 1024);
        assert!(parse(&large).is_none());
        assert!(!looks_like_lfs_pointer(large.as_bytes()));
    }

    #[test]
    fn trims_go_unicode_space_around_lfs_pointers() {
        let oid = "c".repeat(64);
        let pointer =
            format!("version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize 7\n");
        for prefix in [
            "\x0b", "\x0c", "\u{00a0}", "\u{1680}", "\u{2000}", "\u{3000}",
        ] {
            let raw = format!("{prefix}{pointer}\u{202f}");
            let bytes = raw.as_bytes();
            assert_eq!(
                trim_go_space(bytes),
                pointer.trim_end().as_bytes(),
                "prefix {prefix:?}"
            );
            assert_eq!(
                parse_lfs_pointer(bytes),
                Some(LfsPointer {
                    oid: oid.clone(),
                    size: 7
                })
            );
            assert!(looks_like_lfs_pointer(bytes));
        }
        assert_eq!(trim_go_space(b" \t\n\x0b\x0c\r\xc2\xa0x\xe3\x80\x80"), b"x");
        assert_eq!(trim_go_space(b"ordinary\xc2\xa0"), b"ordinary");
    }

    #[test]
    fn stream_put_to_disk_retries_existing_temp_collision() {
        let body = b"hello lfs object";
        let oid = hex_lower(&Sha256::digest(body));
        let root = std::env::temp_dir().join(format!(
            "graft-lfs-retry-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let final_path = root.join(&oid[..2]).join(&oid);
        let parent = final_path.parent().unwrap().to_path_buf();
        fs::create_dir_all(&parent).unwrap();
        TMP_COUNTER.store(0, Ordering::Relaxed);
        let stale = parent.join(format!(".{oid}.{}.0.tmp", std::process::id()));
        fs::write(&stale, b"stale crash leftover").unwrap();
        let mut reader = BufReader::new(io::Cursor::new(body.to_vec()));
        assert!(
            stream_put_to_disk(
                &mut reader,
                BodyFraming::ContentLength(body.len() as u64),
                1024,
                &final_path,
                &oid,
            )
            .is_ok()
        );
        assert_eq!(fs::read(&final_path).unwrap(), body);
        assert!(stale.exists(), "pre-existing temp file must be preserved");
        let _ = fs::remove_dir_all(&root);
    }
}
