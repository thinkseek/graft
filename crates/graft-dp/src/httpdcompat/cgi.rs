//! Execution of the Git test-suite fixture CGI scripts (fault injection and
//! custom auth), including parsed-CGI header handling and No-Parsed-Headers
//! (NPH) raw passthrough. Ports runRawCGI in httpdcompat.go.

use std::path::Path;
use std::process::{Command, Stdio};

use crate::httpmod::Request;
use crate::reply::{Reply, h};

pub fn run_raw_cgi(
    req: &Request,
    root_dir: &Path,
    script_name: &str,
    path_info: &str,
    is_nph: bool,
) -> Reply {
    let script_path = root_dir.join(script_name);
    if !script_path.exists() {
        return Reply::buf(
            404,
            vec![
                h("Content-Type", "text/plain; charset=utf-8"),
                h("X-Content-Type-Options", "nosniff"),
            ],
            b"404 page not found\n".to_vec(),
        );
    }

    let request_uri = if req.raw_query.is_empty() {
        req.path.clone()
    } else {
        format!("{}?{}", req.path, req.raw_query)
    };

    let mut cmd = Command::new(&script_path);
    cmd.current_dir(root_dir);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::inherit());

    // CGI meta-variables (the child inherits the full server environment,
    // including GIT_EXEC_PATH / PATH).
    cmd.env("REQUEST_METHOD", &req.method);
    cmd.env("QUERY_STRING", &req.raw_query);
    cmd.env("PATH_INFO", path_info);
    cmd.env("REQUEST_URI", &request_uri);
    cmd.env("SCRIPT_NAME", format!("/{script_name}"));
    cmd.env("SERVER_PROTOCOL", &req.proto);
    cmd.env("DOCUMENT_ROOT", root_dir.join("www"));
    cmd.env("GIT_PROJECT_ROOT", root_dir.join("www"));
    cmd.env("GIT_HTTP_EXPORT_ALL", "1");
    cmd.env("CONTENT_LENGTH", req.body.len().to_string());
    cmd.env("REMOTE_ADDR", "127.0.0.1");
    if let Some(ct) = req.header("Content-Type") {
        cmd.env("CONTENT_TYPE", ct);
    }

    // HTTP_* headers, grouped case-insensitively and comma-joined like Go.
    let mut seen: Vec<String> = Vec::new();
    for (k, _) in &req.headers {
        let key = k.to_ascii_uppercase().replace('-', "_");
        if seen.iter().any(|s: &String| s == &key) {
            continue;
        }
        seen.push(key.clone());
        if let Some(val) = req.header_joined(k) {
            cmd.env(format!("HTTP_{key}"), val);
        }
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return Reply::buf(
                500,
                vec![h("Content-Type", "text/plain")],
                e.to_string().into_bytes(),
            );
        }
    };
    let output = std::thread::scope(|s| {
        let writer = child.stdin.take().map(|mut sin| {
            let body = &req.body;
            s.spawn(move || {
                use std::io::Write;
                let _ = sin.write_all(body);
            })
        });
        let out = child.wait_with_output();
        if let Some(h) = writer {
            let _ = h.join();
        }
        out
    });
    let output = match output {
        Ok(o) => o,
        Err(e) => {
            return Reply::buf(
                500,
                vec![h("Content-Type", "text/plain")],
                e.to_string().into_bytes(),
            );
        }
    };
    let out = output.stdout;

    if is_nph {
        // NPH scripts emit a complete raw HTTP/1.1 response.
        return Reply::raw_cgi(out);
    }

    // Split headers/body on CRLFCRLF then LFLF.
    let (hdr_raw, body, sep_len) = match find_separator(&out) {
        Some((idx, sep)) => (&out[..idx], out[idx + sep..].to_vec(), sep),
        None => {
            return Reply::buf(500, vec![], out);
        }
    };
    let _ = sep_len;

    let hdr_text = String::from_utf8_lossy(hdr_raw).replace("\r\n", "\n");
    let mut status_line = "200 OK".to_string();
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in hdr_text.split('\n') {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let k = k.trim().to_string();
        let v = v.trim().to_string();
        if k.eq_ignore_ascii_case("Status") {
            status_line = v;
        } else {
            headers.push((k, v));
        }
    }

    let has_len = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Content-Length"));

    let mut raw: Vec<u8> = Vec::with_capacity(body.len() + 256);
    raw.extend_from_slice(format!("HTTP/1.1 {status_line}\r\n").as_bytes());
    for (k, v) in &headers {
        raw.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if !has_len {
        raw.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    raw.extend_from_slice(b"Connection: close\r\n\r\n");
    raw.extend_from_slice(&body);
    Reply::raw_cgi(raw)
}

/// Locate the header/body separator; returns `(index, separator_len)`.
fn find_separator(out: &[u8]) -> Option<(usize, usize)> {
    if let Some(idx) = find_subslice(out, b"\r\n\r\n") {
        return Some((idx, 4));
    }
    if let Some(idx) = find_subslice(out, b"\n\n") {
        return Some((idx, 2));
    }
    None
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}
