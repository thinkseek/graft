//! End-to-end regression proofs for Git LFS Batch API v1 & streaming object
//! transfer across `all-in-one` and split `control-plane` / `data-plane` roles.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

fn graftd_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_graftd"))
}

fn free_addr() -> SocketAddr {
    let ln = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    ln.local_addr().expect("local_addr")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(prefix: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "graftd-lfs-{prefix}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&base).expect("create scratch dir");
        Self(base)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct DaemonGuard {
    child: Child,
}

impl DaemonGuard {
    fn spawn(args: &[&str], envs: &[(&str, &str)], addr: SocketAddr, log: &Path) -> Self {
        let log_file = fs::File::create(log).expect("create log");
        let mut cmd = Command::new(graftd_bin());
        cmd.args(args)
            .env_remove("GRAFT_AUTH_MODE")
            .env_remove("GRAFT_INTERNAL_TOKEN")
            .env_remove("GRAFT_ADMIN_TOKEN")
            .stdout(Stdio::from(log_file.try_clone().unwrap()))
            .stderr(Stdio::from(log_file));
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let child = cmd.spawn().expect("spawn graftd");
        let guard = Self { child };
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if let Ok((200, _, _)) = http_call(addr, "GET", "/healthz", &[], None, &[]) {
                return guard;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("graftd failed healthz on {addr}; see {}", log.display());
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

type RawResponse = (u16, Vec<(String, String)>, Vec<u8>);

fn read_http_response(stream: TcpStream, head_only: bool) -> Result<RawResponse, String> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| format!("read status: {e}"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("bad status line: {status_line:?}"))?;
    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|e| format!("read header: {e}"))?;
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.trim_end_matches(['\r', '\n']).split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<usize>().ok();
            }
            headers.push((key, val));
        }
    }
    let mut body = Vec::new();
    if !head_only {
        if let Some(n) = content_length {
            body.resize(n, 0);
            reader
                .read_exact(&mut body)
                .map_err(|e| format!("read body: {e}"))?;
        } else {
            reader
                .read_to_end(&mut body)
                .map_err(|e| format!("read eof body: {e}"))?;
        }
    }
    Ok((status, headers, body))
}

fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    authorization: Option<&str>,
    body: &[u8],
) -> Result<RawResponse, String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(auth) = authorization {
        head.push_str(&format!("Authorization: {auth}\r\n"));
    }
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .map_err(|e| format!("write head: {e}"))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .map_err(|e| format!("write body: {e}"))?;
    }
    stream.flush().map_err(|e| format!("flush: {e}"))?;
    read_http_response(stream, method.eq_ignore_ascii_case("HEAD"))
}

fn http_put_chunked(
    addr: SocketAddr,
    path: &str,
    authorization: &str,
    chunks: &[&[u8]],
) -> Result<RawResponse, String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let head = format!(
        "PUT {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: {authorization}\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(head.as_bytes())
        .map_err(|e| format!("write head: {e}"))?;
    for c in chunks {
        stream
            .write_all(format!("{:x}\r\n", c.len()).as_bytes())
            .map_err(|e| format!("write chunk len: {e}"))?;
        stream
            .write_all(c)
            .map_err(|e| format!("write chunk: {e}"))?;
        stream
            .write_all(b"\r\n")
            .map_err(|e| format!("write chunk crlf: {e}"))?;
    }
    stream
        .write_all(b"0\r\n\r\n")
        .map_err(|e| format!("write chunk end: {e}"))?;
    stream.flush().map_err(|e| format!("flush: {e}"))?;
    read_http_response(stream, false)
}

fn write_tokens(path: &Path) -> (String, String, String) {
    let admin_raw = "lfs-admin-tok-0001".to_string();
    let writer_raw = "lfs-writer-tok-0002".to_string();
    let reader_raw = "lfs-reader-tok-0003".to_string();
    let records = json!([
        {
            "id": "tok-admin",
            "token_sha256": sha256_hex(admin_raw.as_bytes()),
            "principal": {"kind": "human", "login": "admin", "role": "admin"},
            "role": "admin",
            "repos": ["*"],
            "status": "active",
            "created_at": "2026-01-01T00:00:00Z"
        },
        {
            "id": "tok-writer",
            "token_sha256": sha256_hex(writer_raw.as_bytes()),
            "principal": {"kind": "human", "login": "writer", "role": "write"},
            "role": "write",
            "repos": ["acme/assets"],
            "status": "active",
            "created_at": "2026-01-01T00:00:00Z"
        },
        {
            "id": "tok-reader",
            "token_sha256": sha256_hex(reader_raw.as_bytes()),
            "principal": {"kind": "human", "login": "reader", "role": "read"},
            "role": "read",
            "repos": ["acme/assets"],
            "status": "active",
            "created_at": "2026-01-01T00:00:00Z"
        }
    ]);
    fs::write(path, serde_json::to_vec_pretty(&records).unwrap()).expect("write tokens");
    (admin_raw, writer_raw, reader_raw)
}

fn header_val<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn run_lfs_lifecycle_assertions(addr: SocketAddr, admin: &str, writer: &str, reader: &str) {
    let admin_auth = format!("Bearer {admin}");
    let writer_auth = format!("Bearer {writer}");
    let reader_auth = format!("Bearer {reader}");

    let repo_body = serde_json::to_vec(&json!({
        "owner": "acme",
        "name": "assets",
        "default_branch": "main",
        "mode": "primary"
    }))
    .unwrap();
    let (st, _, raw) = http_call(
        addr,
        "POST",
        "/api/v1/repos",
        &[("Content-Type", "application/json")],
        Some(&admin_auth),
        &repo_body,
    )
    .unwrap();
    assert_eq!(st, 201, "create repo: {}", String::from_utf8_lossy(&raw));

    let blob_a = vec![b'X'; 128 * 1024 + 7];
    let oid_a = sha256_hex(&blob_a);
    let batch_upload = serde_json::to_vec(&json!({
        "operation": "upload",
        "transfers": ["basic"],
        "objects": [{"oid": oid_a, "size": blob_a.len()}]
    }))
    .unwrap();

    // 1. Unauthenticated batch -> 401 with WWW-Authenticate.
    let (st, hdrs, _) = http_call(
        addr,
        "POST",
        "/acme/assets.git/info/lfs/objects/batch",
        &[("Content-Type", "application/vnd.git-lfs+json")],
        None,
        &batch_upload,
    )
    .unwrap();
    assert_eq!(st, 401);
    assert!(header_val(&hdrs, "WWW-Authenticate").is_some());

    // 2. Reader cannot upload -> 403.
    let (st, _, _) = http_call(
        addr,
        "POST",
        "/acme/assets.git/info/lfs/objects/batch",
        &[("Content-Type", "application/vnd.git-lfs+json")],
        Some(&reader_auth),
        &batch_upload,
    )
    .unwrap();
    assert_eq!(st, 403);

    // 3. Writer batch upload -> upload + verify actions.
    let (st, hdrs, raw) = http_call(
        addr,
        "POST",
        "/acme/assets.git/info/lfs/objects/batch",
        &[("Content-Type", "application/vnd.git-lfs+json")],
        Some(&writer_auth),
        &batch_upload,
    )
    .unwrap();
    assert_eq!(st, 200, "batch upload: {}", String::from_utf8_lossy(&raw));
    assert_eq!(
        header_val(&hdrs, "Content-Type"),
        Some("application/vnd.git-lfs+json")
    );
    let j: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(j["transfer"], "basic");
    let up_href = j["objects"][0]["actions"]["upload"]["href"]
        .as_str()
        .expect("upload href");
    assert_eq!(
        up_href,
        format!("http://{addr}/acme/assets.git/info/lfs/objects/{oid_a}"),
        "LFS action href must target the external CP/server origin"
    );
    assert_eq!(
        j["objects"][0]["actions"]["upload"]["header"]["Authorization"],
        writer_auth
    );

    // 3b. Security hardening: untrusted X-Forwarded-* and spoofed Host with '@'
    //     are ignored/rejected when trust_proxy is disabled.
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let spoof_head = format!(
        "POST /acme/assets.git/info/lfs/objects/batch HTTP/1.1\r\n\
         Host: good.com@evil.example\r\n\
         X-Forwarded-Proto: https\r\n\
         X-Forwarded-Host: evil.example\r\n\
         X-Forwarded-Prefix: /evil\r\n\
         Authorization: {writer_auth}\r\n\
         Content-Type: application/vnd.git-lfs+json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        batch_upload.len()
    );
    stream.write_all(spoof_head.as_bytes()).unwrap();
    stream.write_all(&batch_upload).unwrap();
    stream.flush().unwrap();
    let (st, _, raw) = read_http_response(stream, false).unwrap();
    assert_eq!(st, 200);
    let jsp: Value = serde_json::from_slice(&raw).unwrap();
    let sp_href = jsp["objects"][0]["actions"]["upload"]["href"]
        .as_str()
        .unwrap();
    assert!(
        !sp_href.contains("evil.example")
            && !sp_href.contains("/evil/")
            && sp_href.starts_with("http://127.0.0.1:"),
        "spoofed Host/X-Forwarded-* must not leak into href: {sp_href}"
    );

    // 3c. Security hardening: pre-auth oversized chunk-size line (>8 KiB) must
    //     be rejected with 413 before parsing/auth.
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let huge_chunk_hdr = format!(
        "POST /acme/assets.git/info/lfs/objects/batch HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n\
         1;{}\r\na\r\n0\r\n\r\n",
        "x".repeat(20_000)
    );
    let _ = stream.write_all(huge_chunk_hdr.as_bytes());
    let _ = stream.flush();
    let (st, _, _) = read_http_response(stream, false).unwrap();
    assert_eq!(
        st, 413,
        "oversized chunk framing line must be rejected with 413"
    );

    // 4. Corrupt digest upload -> 422.
    let obj_path = format!("/acme/assets.git/info/lfs/objects/{oid_a}");
    let (st, _, _) = http_call(
        addr,
        "PUT",
        &obj_path,
        &[],
        Some(&writer_auth),
        b"corrupt-bytes",
    )
    .unwrap();
    assert_eq!(st, 422);

    // 5. Real streaming upload -> 200 + verify -> 200.
    let (st, hdrs, _) =
        http_call(addr, "PUT", &obj_path, &[], Some(&writer_auth), &blob_a).unwrap();
    assert_eq!(st, 200);
    assert_eq!(
        header_val(&hdrs, "ETag"),
        Some(format!("\"{oid_a}\"").as_str())
    );

    let verify_body = serde_json::to_vec(&json!({"oid": oid_a, "size": blob_a.len()})).unwrap();
    let (st, _, _) = http_call(
        addr,
        "POST",
        "/acme/assets.git/info/lfs/verify",
        &[("Content-Type", "application/vnd.git-lfs+json")],
        Some(&writer_auth),
        &verify_body,
    )
    .unwrap();
    assert_eq!(st, 200);

    // 6. Dedup: second batch upload omits actions.
    let (st, _, raw) = http_call(
        addr,
        "POST",
        "/acme/assets.git/info/lfs/objects/batch",
        &[("Content-Type", "application/vnd.git-lfs+json")],
        Some(&writer_auth),
        &batch_upload,
    )
    .unwrap();
    assert_eq!(st, 200);
    let j2: Value = serde_json::from_slice(&raw).unwrap();
    assert!(j2["objects"][0]["actions"].is_null());

    // 7. Chunked upload for second object.
    let chunk1 = b"hello-lfs-chunk-1-";
    let chunk2 = b"and-chunk-2-payload";
    let mut blob_b = Vec::new();
    blob_b.extend_from_slice(chunk1);
    blob_b.extend_from_slice(chunk2);
    let oid_b = sha256_hex(&blob_b);
    let (st, _, _) = http_put_chunked(
        addr,
        &format!("/acme/assets/info/lfs/objects/{oid_b}"),
        &writer_auth,
        &[chunk1, chunk2],
    )
    .unwrap();
    assert_eq!(st, 200);

    // 8. Reader batch download (1 existing + 1 missing) + GET + HEAD.
    let missing_oid = "f".repeat(64);
    let batch_dl = serde_json::to_vec(&json!({
        "operation": "download",
        "transfers": ["basic"],
        "objects": [
            {"oid": oid_a, "size": blob_a.len()},
            {"oid": oid_b, "size": blob_b.len()},
            {"oid": missing_oid, "size": 42}
        ]
    }))
    .unwrap();
    let (st, _, raw) = http_call(
        addr,
        "POST",
        "/acme/assets.git/info/lfs/objects/batch",
        &[("Content-Type", "application/vnd.git-lfs+json")],
        Some(&reader_auth),
        &batch_dl,
    )
    .unwrap();
    assert_eq!(st, 200);
    let jdl: Value = serde_json::from_slice(&raw).unwrap();
    assert!(jdl["objects"][0]["actions"]["download"]["href"].is_string());
    assert!(jdl["objects"][1]["actions"]["download"]["href"].is_string());
    assert_eq!(jdl["objects"][2]["error"]["code"], 404);

    let (st, hdrs, got_a) =
        http_call(addr, "GET", &obj_path, &[], Some(&reader_auth), &[]).unwrap();
    assert_eq!(st, 200);
    assert_eq!(got_a, blob_a);
    assert_eq!(
        header_val(&hdrs, "ETag"),
        Some(format!("\"{oid_a}\"").as_str())
    );

    let (st, hdrs, got_head) =
        http_call(addr, "HEAD", &obj_path, &[], Some(&reader_auth), &[]).unwrap();
    assert_eq!(st, 200);
    assert!(got_head.is_empty());
    assert_eq!(
        header_val(&hdrs, "Content-Length"),
        Some(blob_a.len().to_string().as_str())
    );
}

#[test]
fn git_lfs_batch_upload_download_verify_all_in_one_and_split() {
    // (a) all-in-one role
    let scratch_aio = ScratchDir::new("aio");
    let tokens_aio = scratch_aio.path().join("tokens.json");
    let (admin, writer, reader) = write_tokens(&tokens_aio);
    let aio_addr = free_addr();
    let aio_listen = aio_addr.to_string();
    let aio_data = scratch_aio.path().join("data");
    let _aio = DaemonGuard::spawn(
        &[
            "--role",
            "all-in-one",
            "--listen",
            &aio_listen,
            "--data-dir",
            aio_data.to_str().unwrap(),
            "--auth-mode",
            "strict",
            "--internal-token",
            "aio-lfs-internal-tok",
            "--tokens-file",
            tokens_aio.to_str().unwrap(),
            "--shadow-interval",
            "0",
            "--maintenance-interval",
            "0",
        ],
        &[],
        aio_addr,
        &scratch_aio.path().join("aio.log"),
    );
    run_lfs_lifecycle_assertions(aio_addr, &admin, &writer, &reader);

    // (b) split control-plane + data-plane role (CP transparently streams LFS to DP)
    let scratch_split = ScratchDir::new("split");
    let tokens_split = scratch_split.path().join("tokens.json");
    let (s_admin, s_writer, s_reader) = write_tokens(&tokens_split);
    let cp_addr = free_addr();
    let dp_addr = free_addr();
    let cp_url = format!("http://{cp_addr}");
    let dp_url = format!("http://{dp_addr}");
    let internal = "split-lfs-internal-tok";
    let cp_data = scratch_split.path().join("cp");
    let dp_data = scratch_split.path().join("dp");
    let cp_listen = cp_addr.to_string();
    let dp_listen = dp_addr.to_string();

    let _dp = DaemonGuard::spawn(
        &[
            "--role",
            "data-plane",
            "--listen",
            &dp_listen,
            "--data-dir",
            dp_data.to_str().unwrap(),
            "--cp-url",
            &cp_url,
            "--internal-token",
            internal,
        ],
        &[],
        dp_addr,
        &scratch_split.path().join("dp.log"),
    );
    let _cp = DaemonGuard::spawn(
        &[
            "--role",
            "control-plane",
            "--listen",
            &cp_listen,
            "--data-dir",
            cp_data.to_str().unwrap(),
            "--dp-url",
            &dp_url,
            "--internal-token",
            internal,
            "--auth-mode",
            "strict",
            "--tokens-file",
            tokens_split.to_str().unwrap(),
            "--shadow-interval",
            "0",
            "--maintenance-interval",
            "0",
        ],
        &[],
        cp_addr,
        &scratch_split.path().join("cp.log"),
    );
    run_lfs_lifecycle_assertions(cp_addr, &s_admin, &s_writer, &s_reader);
}
