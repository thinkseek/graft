//! Static file serving matching Go's `http.ServeFile`/`ServeContent` for the
//! non-smart `/dumb/` and generic document-root routes.

use std::path::Path;

use crate::httpdcompat::dispatch::{encode_location, html_escape};
use crate::httpmod::{Request, http_date};
use crate::reply::{Reply, h};

fn mime_for(path: &Path, head: &[u8]) -> String {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    let known: Option<&str> = match ext.as_str() {
        "html" | "htm" => Some("text/html; charset=utf-8"),
        "txt" => Some("text/plain; charset=utf-8"),
        "css" => Some("text/css; charset=utf-8"),
        "js" | "mjs" => Some("text/javascript; charset=utf-8"),
        "json" => Some("application/json"),
        "xml" => Some("text/xml; charset=utf-8"),
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "svg" => Some("image/svg+xml"),
        "ico" => Some("image/x-icon"),
        "pdf" => Some("application/pdf"),
        "zip" => Some("application/zip"),
        "gz" => Some("application/gzip"),
        "pack" => Some("application/x-git-packed-objects"),
        "idx" => Some("application/x-git-packed-objects-toc"),
        "sh" => Some("text/x-sh"),
        "c" | "h" => Some("text/x-c"),
        "md" => Some("text/markdown; charset=utf-8"),
        _ => None,
    };
    if let Some(ct) = known {
        return ct.to_string();
    }
    // Content sniffing (Go DetectContentType subset).
    if head.starts_with(b"\x1f\x8b") {
        return "application/x-gzip".to_string();
    }
    if head.starts_with(b"PK\x03\x04") {
        return "application/zip".to_string();
    }
    if head.starts_with(b"%PDF") {
        return "application/pdf".to_string();
    }
    // Text if valid UTF-8 without NUL and mostly textual bytes.
    if std::str::from_utf8(head).is_ok() && !head.is_empty() {
        let has_nul = head.contains(&0);
        let textual = head
            .iter()
            .filter(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
            .count();
        if !has_nul && textual * 100 >= head.len() * 85 {
            return "text/plain; charset=utf-8".to_string();
        }
    }
    "application/octet-stream".to_string()
}

/// Serve a file or directory with ServeFile semantics.
pub fn serve_file(req: &Request, file_path: &Path, url_path: &str) -> Reply {
    let meta = match std::fs::metadata(file_path) {
        Ok(m) => m,
        Err(_) => {
            return Reply::buf(
                404,
                vec![
                    h("Content-Type", "text/plain; charset=utf-8"),
                    h("X-Content-Type-Options", "nosniff"),
                ],
                b"404 page not found\n".to_vec(),
            );
        }
    };

    if meta.is_dir() {
        // ServeFile redirects directory requests lacking a trailing slash.
        if !url_path.ends_with('/') {
            let loc = format!("{url_path}/");
            let body = format!(
                "<a href=\"{}\">Moved Permanently</a>.\n\n",
                html_escape(&loc)
            );
            return Reply::buf_reason(
                301,
                "Moved Permanently",
                vec![
                    h("Content-Type", "text/html; charset=utf-8"),
                    h("Location", encode_location(&loc)),
                ],
                body.into_bytes(),
            );
        }
        // Directory with trailing slash but no index: Go ServeFile would try
        // index.html and 404 if absent.
        let index = file_path.join("index.html");
        if index.exists() {
            return serve_file(req, &index, &format!("{url_path}index.html"));
        }
        return Reply::buf(
            404,
            vec![
                h("Content-Type", "text/plain; charset=utf-8"),
                h("X-Content-Type-Options", "nosniff"),
            ],
            b"404 page not found\n".to_vec(),
        );
    }

    if !req.method.eq_ignore_ascii_case("GET") && !req.method.eq_ignore_ascii_case("HEAD") {
        return Reply::buf(
            405,
            vec![
                h("Allow", "GET, HEAD"),
                h("Content-Type", "text/plain; charset=utf-8"),
            ],
            b"Method Not Allowed\n".to_vec(),
        );
    }

    let data = match std::fs::read(file_path) {
        Ok(d) => d,
        Err(_) => {
            return Reply::buf(404, vec![], b"404 page not found\n".to_vec());
        }
    };
    let len = data.len() as u64;
    let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
    let head: Vec<u8> = data.iter().take(512).copied().collect();
    let ct = mime_for(file_path, &head);

    let mut headers = vec![
        h("Content-Type", ct),
        h("Last-Modified", http_date(mtime)),
        h("Accept-Ranges", "bytes"),
    ];

    // If-Modified-Since.
    if let Some(ims) = req.header("If-Modified-Since")
        && let Some(t) = crate::httpdcompat::smart::parse_http_date(ims)
    {
        use std::time::UNIX_EPOCH;
        let mt = mtime
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let it = t
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if mt <= it {
            return Reply::buf(304, headers, Vec::new());
        }
    }

    // Range.
    if let Some(range) = req.header("Range")
        && let Some((start, end)) = crate::httpdcompat::smart::parse_range(range, len)
    {
        let slice = data[start as usize..=end as usize].to_vec();
        headers.push(h("Content-Range", format!("bytes {start}-{end}/{len}")));
        headers.push(h("Content-Length", slice.len().to_string()));
        let body = if req.method.eq_ignore_ascii_case("HEAD") {
            Vec::new()
        } else {
            slice
        };
        return Reply::buf(206, headers, body);
    }

    headers.push(h("Content-Length", len.to_string()));
    let body = if req.method.eq_ignore_ascii_case("HEAD") {
        Vec::new()
    } else {
        data
    };
    Reply::buf(200, headers, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reply::Kind;

    #[test]
    fn directory_redirect_escapes_quotes_and_single_quotes() {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "graft-staticfile-xss-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let target = dir.join("dir'\"x");
        std::fs::create_dir_all(&target).unwrap();
        let req = Request {
            method: "GET".to_string(),
            target: "/dir'\"x".to_string(),
            raw_path: "/dir'\"x".to_string(),
            path: "/dir'\"x".to_string(),
            raw_query: String::new(),
            proto: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
            remote: "127.0.0.1:1".to_string(),
            body_budget: None,
        };
        let reply = serve_file(&req, &target, "/dir'\"x");
        assert_eq!(reply.log_status, 301);
        match reply.kind {
            Kind::Buf(buf) => {
                let loc = buf
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("Location"))
                    .map(|(_, v)| v.clone())
                    .expect("Location header");
                assert_eq!(loc, "/dir'%22x/");
                let body = String::from_utf8(buf.body).unwrap();
                assert!(
                    body.contains("&quot;") && body.contains("&#39;"),
                    "redirect body must HTML-escape quotes: {body}"
                );
                assert!(
                    !body.contains("\"x/"),
                    "raw quote must not break href attribute: {body}"
                );
            }
            Kind::Raw(_) => panic!("expected structured 301 reply"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
