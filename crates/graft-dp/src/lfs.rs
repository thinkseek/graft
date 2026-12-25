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
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use graft_core::http_body::{BodyFraming, ExpectContinue};
use graft_core::model::valid_segment;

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
    if !valid_segment(owner) || !valid_segment(repo) || !is_valid_lfs_oid(oid) {
        return None;
    }
    Some(
        dp.data_dir()
            .join("dp-lfs")
            .join(owner)
            .join(repo)
            .join(&oid[..2])
            .join(oid),
    )
}

fn lfs_json_reply<T: Serialize>(status: u16, value: &T) -> Reply {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    Reply::buf(status, vec![h("Content-Type", LFS_MEDIA_TYPE)], body)
}

fn lfs_error_reply(status: u16, message: &str) -> Reply {
    lfs_json_reply(status, &serde_json::json!({"message": message}))
}

fn derive_origin(dp: &DataPlane, req: &HttpRequest) -> String {
    let prefix = req
        .header("X-Forwarded-Prefix")
        .map(|v| v.trim().trim_end_matches('/'))
        .filter(|v| v.starts_with('/'))
        .unwrap_or("");
    if let Some(host) = req
        .header("Host")
        .map(str::trim)
        .filter(|h| !h.is_empty() && !h.contains('/') && !h.contains('\r') && !h.contains('\n'))
    {
        let proto = req
            .header("X-Forwarded-Proto")
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .filter(|p| matches!(*p, "http" | "https"))
            .unwrap_or("http");
        return format!("{proto}://{host}{prefix}");
    }
    format!("{}{prefix}", dp.base_url().trim_end_matches('/'))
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
    let mut buf = Vec::new();
    match framing {
        BodyFraming::Empty {} => Ok(buf),
        BodyFraming::ContentLength(n) => {
            if n > limit as u64 {
                return Err(lfs_error_reply(413, "LFS request body too large"));
            }
            buf.resize(n as usize, 0);
            reader
                .read_exact(&mut buf)
                .map_err(|_| lfs_error_reply(400, "incomplete request body"))?;
            Ok(buf)
        }
        BodyFraming::Chunked {} => {
            stream_chunked_into(reader, limit as u64, &mut buf).map_err(|e| match e {
                StreamError::TooLarge {} => lfs_error_reply(413, "LFS request body too large"),
                _ => lfs_error_reply(400, "invalid chunked request body"),
            })?;
            Ok(buf)
        }
    }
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
    if let Some(a) = req.header("Authorization")
        && !a.is_empty()
    {
        auth_hdr.insert("Authorization".to_string(), a.to_string());
    }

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
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{expected_oid}.{}.{n}.tmp", std::process::id()));
    let res = write_and_hash_tmp(reader, framing, max_bytes, &tmp, expected_oid);
    if let Err(err) = res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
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
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts.open(tmp).map_err(StreamError::Io)?;
    let mut sink = HashingWriter::new(file);
    match framing {
        BodyFraming::Empty {} => {}
        BodyFraming::ContentLength(len) => {
            stream_fixed_into(reader, len, max_bytes, &mut sink)?;
        }
        BodyFraming::Chunked {} => {
            stream_chunked_into(reader, max_bytes, &mut sink)?;
        }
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

fn stream_fixed_into<R: Read, W: Write>(
    reader: &mut R,
    len: u64,
    max_bytes: u64,
    out: &mut W,
) -> Result<(), StreamError> {
    if len > max_bytes {
        return Err(StreamError::TooLarge {});
    }
    let mut rem = len;
    let mut buf = [0u8; 64 * 1024];
    while rem > 0 {
        let want = usize::try_from(rem.min(buf.len() as u64)).unwrap_or(buf.len());
        let n = reader.read(&mut buf[..want]).map_err(StreamError::Io)?;
        if n == 0 {
            return Err(StreamError::BadFraming(
                "unexpected EOF in LFS upload".into(),
            ));
        }
        out.write_all(&buf[..n]).map_err(StreamError::Io)?;
        rem -= n as u64;
    }
    Ok(())
}

fn stream_chunked_into<R: BufRead, W: Write>(
    reader: &mut R,
    max_bytes: u64,
    out: &mut W,
) -> Result<(), StreamError> {
    let mut total: u64 = 0;
    let mut line = String::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        line.clear();
        let n = reader.read_line(&mut line).map_err(StreamError::Io)?;
        if n == 0 {
            return Err(StreamError::BadFraming("chunked EOF".into()));
        }
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let chunk_len = u64::from_str_radix(size_hex, 16)
            .map_err(|_| StreamError::BadFraming("invalid chunk size".into()))?;
        if chunk_len == 0 {
            loop {
                line.clear();
                let tn = reader.read_line(&mut line).map_err(StreamError::Io)?;
                if tn == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }
            return Ok(());
        }
        total = total.saturating_add(chunk_len);
        if total > max_bytes {
            return Err(StreamError::TooLarge {});
        }
        let mut rem = chunk_len;
        while rem > 0 {
            let want = usize::try_from(rem.min(buf.len() as u64)).unwrap_or(buf.len());
            let r = reader.read(&mut buf[..want]).map_err(StreamError::Io)?;
            if r == 0 {
                return Err(StreamError::BadFraming("truncated chunk".into()));
            }
            out.write_all(&buf[..r]).map_err(StreamError::Io)?;
            rem -= r as u64;
        }
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|_| StreamError::BadFraming("missing chunk CRLF".into()))?;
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
}
