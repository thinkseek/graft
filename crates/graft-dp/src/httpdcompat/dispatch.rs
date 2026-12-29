//! Request routing: redirect rules, auth zones, fixture CGI scripts, dumb
//! HTTP/WebDAV, smart HTTP and static fallback. A line-by-line structural port
//! of compatHandler.dispatch / serveSmartPath / serveDumbOrDAV.

use std::path::{Path, PathBuf};

use crate::httpdcompat::cgi::run_raw_cgi;
use crate::httpdcompat::dav::propfind;
use crate::httpdcompat::smart::{
    self, SmartFlags, SmartGitOptions, resolve_git_dir, serve_dumb_file, serve_dumb_head,
    serve_info_refs, serve_rpc,
};
use crate::httpdcompat::state::{CompatFeature, State};
use crate::httpdcompat::staticfile::serve_file;
use crate::httpmod::Request;
use crate::reply::{Reply, h};

/// Bad-request / error helper matching http.Error.
fn http_error(status: u16, message: &str) -> Reply {
    let headers = vec![
        h("Content-Type", "text/plain; charset=utf-8"),
        h("X-Content-Type-Options", "nosniff"),
    ];
    let body = format!("{message}\n");
    Reply::buf_reason(status, reason_for(status), headers, body.into_bytes())
}

fn reason_for(code: u16) -> &'static str {
    crate::httpmod::reason_phrase(code)
}

/// Percent-encode bytes that are unsafe in an HTTP `Location` header value
/// (controls, whitespace, non-ASCII, and header/HTML delimiters).
pub(crate) fn encode_location(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        let keep = (0x21..=0x7e).contains(&b)
            && !matches!(
                b,
                b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
            );
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(crate) fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn redirect(target: String, code: u16) -> Reply {
    let reason = reason_for(code).to_string();
    let href = html_escape(&target);
    let body = format!("<a href=\"{href}\">{}</a>.\n\n", html_escape(&reason));
    Reply::buf_reason(
        code,
        reason,
        vec![
            h("Content-Type", "text/html; charset=utf-8"),
            h("Location", encode_location(&target)),
        ],
        body.into_bytes(),
    )
}

fn redirect_with_query(req: &Request, mut target: String, code: u16) -> Reply {
    if !req.raw_query.is_empty() {
        target.push('?');
        target.push_str(&req.raw_query);
    }
    redirect(target, code)
}

/// Basic auth for the git-auth zones. Returns Some(user) on success, or a
/// Reply to return directly on failure.
fn check_basic_auth(req: &Request) -> Result<String, Reply> {
    let Some((user, pass)) = req.basic_auth() else {
        return Err(unauthorized());
    };
    let valid = pass == "pass@host" && (user == "user@host" || user == "forbidden-user@host")
        || (user == "user" && pass == "pass");
    if !valid {
        return Err(unauthorized());
    }
    Ok(user)
}

fn unauthorized() -> Reply {
    Reply::buf_reason(
        401,
        "Unauthorized",
        vec![
            h("Content-Type", "text/plain; charset=utf-8"),
            h("Www-Authenticate", r#"Basic realm="git-auth""#),
            h("X-Content-Type-Options", "nosniff"),
        ],
        b"Unauthorized\n".to_vec(),
    )
}

/// Proxy Basic auth (t5564).
pub fn check_proxy_auth(req: &Request) -> bool {
    match req.proxy_basic_auth() {
        Some((u, p)) => u == "proxuser" && p == "proxpass",
        None => false,
    }
}

pub(crate) fn proxy_auth_required() -> Reply {
    Reply::buf_reason(
        407,
        "Proxy Authentication Required",
        vec![
            h("Content-Type", "text/plain; charset=utf-8"),
            h("Proxy-Authenticate", r#"Basic realm="proxy-auth""#),
            h("X-Content-Type-Options", "nosniff"),
        ],
        b"Proxy Authentication Required\n".to_vec(),
    )
}

pub fn is_absolute_form(req: &Request) -> bool {
    let b = req.target.as_bytes();
    (b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"http://"))
        || (b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"https://"))
}

pub fn dispatch(state: &State, req: &Request) -> Reply {
    // Forward HTTP proxy mode (-DPROXY, t5564). CONNECT is handled by the
    // connection layer because it needs a raw tunnel.
    if state.has(CompatFeature::Proxy)
        && (is_absolute_form(req)
            || req.target.starts_with("http://")
            || req.target.starts_with("https://"))
        && !check_proxy_auth(req)
    {
        return proxy_auth_required();
    }
    // Absolute-form requests are rewritten to origin form by split_target.

    let mut p = req.path.clone();
    if crate::httpmod::has_unsafe_path_segments(&p) {
        return http_error(400, "Bad Request");
    }

    // Redirect rules from t/lib-httpd/apache.conf.
    if let Some(rest) = p.strip_prefix("/dumb-redir/") {
        return redirect_with_query(req, format!("/dumb/{rest}"), 301);
    }
    if let Some(rest) = p.strip_prefix("/smart-redir-perm/") {
        return redirect_with_query(req, format!("/smart/{rest}"), 301);
    }
    if let Some(rest) = p.strip_prefix("/smart-redir-temp/") {
        return redirect_with_query(req, format!("/smart/{rest}"), 302);
    }
    if let Some(rest) = p.strip_prefix("/smart-redir-auth/") {
        return redirect_with_query(req, format!("/auth/smart/{rest}"), 301);
    }
    if let Some(rest) = p.strip_prefix("/smart-redir-limited/")
        && p.ends_with("/info/refs")
    {
        return redirect_with_query(req, format!("/smart/{rest}"), 301);
    }
    if let Some(rest) = p.strip_prefix("/ftp-redir/") {
        return redirect_with_query(req, format!("ftp://localhost:1000/{rest}"), 302);
    }
    if let Some(rest) = p.strip_prefix("/insane-redir/") {
        return redirect_with_query(req, format!("/intern-redir/{rest}/foo"), 301);
    }
    if p.starts_with("/intern-redir/") && p.ends_with("/foo") {
        let inner = p
            .strip_prefix("/intern-redir/")
            .unwrap_or("")
            .strip_suffix("/foo")
            .unwrap_or("");
        p = format!("/smart/{inner}");
    }
    if let Some(rest) = p.strip_prefix("/redir-to/") {
        if rest.starts_with("502/") {
            return http_error(502, "Bad Gateway");
        }
        return redirect_with_query(req, format!("/{rest}"), 302);
    }
    if let Some(rest) = p.strip_prefix("/redir-objects/") {
        if rest.contains("/objects/") {
            return redirect_with_query(req, format!("/dumb/{rest}"), 301);
        }
        p = format!("/dumb/{rest}");
    }

    // Auth rules.
    let mut authed = false;
    if let Some(rest) = p.strip_prefix("/auth/") {
        let user = match check_basic_auth(req) {
            Ok(u) => u,
            Err(r) => return r,
        };
        if user == "forbidden-user@host" {
            return http_error(403, "Forbidden");
        }
        authed = true;
        if p.starts_with("/auth/dumb/") {
            // Alias /auth/dumb/ -> www/auth/dumb/ (preserve /auth/dumb/ path).
            let rel = p.trim_start_matches('/');
            let Some(file_path) = crate::httpmod::resolve_under_dir(&state.www_dir, rel) else {
                return http_error(400, "Bad Request");
            };
            return serve_dumb_or_dav(state, req, &file_path);
        }
        p = format!("/{rest}");
    } else if let Some(rest) = p.strip_prefix("/auth-push/") {
        if p.ends_with("/git-receive-pack") {
            if check_basic_auth(req).is_err() {
                return unauthorized();
            }
            authed = true;
        }
        p = format!("/{rest}");
    } else if let Some(rest) = p.strip_prefix("/auth-fetch/") {
        if p.ends_with("/git-upload-pack") {
            if check_basic_auth(req).is_err() {
                return unauthorized();
            }
            authed = true;
        }
        p = format!("/{rest}");
    } else if let Some(rest) = p.strip_prefix("/half-auth-complete/") {
        let service_rp = req.raw_query.split('&').any(|kv| {
            let it = kv.split_once('=');
            matches!(it, Some(("service", "git-receive-pack")))
        });
        if service_rp || p.ends_with("/git-receive-pack") {
            if check_basic_auth(req).is_err() {
                return unauthorized();
            }
            authed = true;
        }
        p = format!("/{rest}");
    }

    // Fixture CGI scripts.
    if p == "/smart/incomplete_length/git-upload-pack" {
        return run_raw_cgi(
            req,
            &state.root_dir,
            "incomplete-length-upload-pack-v2-http.sh",
            "",
            false,
        );
    }
    if p == "/smart/incomplete_body/git-upload-pack" {
        return run_raw_cgi(
            req,
            &state.root_dir,
            "incomplete-body-upload-pack-v2-http.sh",
            "",
            false,
        );
    }
    if p == "/smart/no_report/git-receive-pack" {
        return run_raw_cgi(req, &state.root_dir, "error-no-report.sh", "", false);
    }
    if p.starts_with("/error_git_upload_pack/") && p.ends_with("/git-upload-pack") {
        return run_raw_cgi(req, &state.root_dir, "error.sh", "", false);
    }
    if let Some(rest) = p.strip_prefix("/error_git_upload_pack/") {
        p = format!("/{rest}");
    }
    if let Some(rest) = p.strip_prefix("/broken_smart") {
        return run_raw_cgi(req, &state.root_dir, "broken-smart-http.sh", rest, false);
    }
    if let Some(rest) = p.strip_prefix("/error_smart") {
        return run_raw_cgi(req, &state.root_dir, "error-smart-http.sh", rest, false);
    }
    if let Some(rest) = p.strip_prefix("/error") {
        return run_raw_cgi(req, &state.root_dir, "error.sh", rest, false);
    }
    if let Some(rest) = p.strip_prefix("/one_time_script") {
        return run_raw_cgi(
            req,
            &state.root_dir,
            "apply-one-time-script.sh",
            rest,
            false,
        );
    }
    if let Some(rest) = p.strip_prefix("/http_429") {
        return run_raw_cgi(req, &state.root_dir, "http-429.sh", rest, false);
    }
    if let Some(rest) = p.strip_prefix("/custom_auth") {
        return run_raw_cgi(req, &state.root_dir, "nph-custom-auth.sh", rest, true);
    }

    if let Some(rest) = p.strip_prefix("/dumb/") {
        let Some(file_path) = crate::httpmod::resolve_under_dir(&state.www_dir, rest) else {
            return http_error(400, "Bad Request");
        };
        return serve_dumb_or_dav(state, req, &file_path);
    }

    if p.starts_with("/smart") {
        // Split "/smart<variant>/<rest...>" into prefix and rest.
        let after = &p[1..]; // strip leading '/'
        let Some(slash) = after.find('/') else {
            return http_error(404, "404 page not found");
        };
        let prefix = &p[..slash + 1]; // e.g. "/smart" or "/smart_noexport"
        let rest = &p[slash + 2..];

        let mut flags = SmartFlags::default()
            .with(SmartFlags::SHOW_ALL)
            .with(SmartFlags::ALLOW_DUMB)
            .with(SmartFlags::SET_DEFAULT_COMMITTER)
            .with(SmartFlags::ORDERED_HEADERS);
        if !authed {
            flags = flags.with(SmartFlags::ENFORCE_REC_PACK);
        }
        let mut opts = SmartGitOptions {
            flags,
            ..Default::default()
        };
        match prefix {
            "/smart_noexport" => opts.flags = opts.flags.with(SmartFlags::ENFORCE_EXPORT_OK),
            "/smart_namespace" => opts.namespace = "ns".to_string(),
            "/smart_custom_env" => {
                opts.extra_env = vec![
                    ("GIT_COMMITTER_NAME".to_string(), "Custom User".to_string()),
                    (
                        "GIT_COMMITTER_EMAIL".to_string(),
                        "custom@example.com".to_string(),
                    ),
                ];
            }
            "/smart_cookies" => {
                opts.cookies.push("name=value".to_string());
            }
            "/smart_headers"
                if (req.header("x-magic-one") != Some("abra")
                    || req.header("x-magic-two") != Some("cadabra")) =>
            {
                return http_error(403, "Forbidden");
            }
            "/smart_v0" => opts.flags = opts.flags.with(SmartFlags::FORCE_V0),
            _ => {}
        }

        return serve_smart_path(state, req, rest, &opts);
    }

    // Generic static file under www/.
    let rel = p.trim_start_matches('/');
    let Some(file_path) = crate::httpmod::resolve_under_dir(&state.www_dir, rel) else {
        return http_error(400, "Bad Request");
    };
    serve_file(req, &file_path, &p)
}

fn serve_smart_path(state: &State, req: &Request, rel: &str, opts: &SmartGitOptions) -> Reply {
    let resolve_repo = |repo: &str| -> Result<PathBuf, Reply> {
        resolve_git_dir(&state.www_dir, repo).ok_or_else(|| http_error(400, "Bad Request"))
    };
    if let Some(repo) = rel.strip_suffix("/info/refs") {
        let git_dir = match resolve_repo(repo) {
            Ok(p) => p,
            Err(r) => return r,
        };
        return serve_info_refs(req, &git_dir, opts);
    }
    if let Some(repo) = rel.strip_suffix("/git-upload-pack") {
        let git_dir = match resolve_repo(repo) {
            Ok(p) => p,
            Err(r) => return r,
        };
        return serve_rpc(req, &git_dir, "git-upload-pack", opts);
    }
    if let Some(repo) = rel.strip_suffix("/git-receive-pack") {
        let git_dir = match resolve_repo(repo) {
            Ok(p) => p,
            Err(r) => return r,
        };
        return serve_rpc(req, &git_dir, "git-receive-pack", opts);
    }
    if let Some(repo) = rel.strip_suffix("/git-upload-archive") {
        let git_dir = match resolve_repo(repo) {
            Ok(p) => p,
            Err(r) => return r,
        };
        return serve_rpc(req, &git_dir, "git-upload-archive", opts);
    }
    if let Some(repo) = rel.strip_suffix("/HEAD") {
        let git_dir = match resolve_repo(repo) {
            Ok(p) => p,
            Err(r) => return r,
        };
        return serve_dumb_head(req, &git_dir, opts);
    }
    if let Some(idx) = rel.find("/objects/") {
        let repo = &rel[..idx];
        let git_dir = match resolve_repo(repo) {
            Ok(p) => p,
            Err(r) => return r,
        };
        if !smart::repo_accessible(&git_dir, opts.flags.has(SmartFlags::ENFORCE_EXPORT_OK)) {
            return Reply::buf(404, smart::no_cache_headers(), Vec::new());
        }
        if !smart::get_any_file_enabled(&git_dir) {
            return Reply::buf(403, smart::no_cache_headers(), Vec::new());
        }
        let sub = &rel[idx + 1..]; // "objects/..."
        let mut ct = "application/x-git-loose-object";
        let mut cache = true;
        if sub.ends_with(".pack") {
            ct = "application/x-git-packed-objects";
        } else if sub.ends_with(".idx") {
            ct = "application/x-git-packed-objects-toc";
        } else if sub.ends_with("/packs") || sub.ends_with("alternates") {
            ct = "text/plain";
            cache = false;
        }
        let Some(file_path) = crate::httpmod::resolve_under_dir(&git_dir, sub) else {
            return http_error(400, "Bad Request");
        };
        return serve_dumb_file(req, &file_path, ct, cache);
    }

    Reply::buf(404, smart::no_cache_headers(), Vec::new())
}

/// `/dumb/...` (and `/auth/dumb/...`): static unless WebDAV is enabled and the
/// method is not GET/HEAD, in which case handle RFC 4918 methods.
fn serve_dumb_or_dav(state: &State, req: &Request, file_path: &Path) -> Reply {
    if !state.has(CompatFeature::Dav)
        || req.method.eq_ignore_ascii_case("GET")
        || req.method.eq_ignore_ascii_case("HEAD")
    {
        // ServeFile needs the URL path for directory redirects; reconstruct.
        return serve_file(req, file_path, &req.path);
    }

    match req.method.to_uppercase().as_str() {
        "OPTIONS" => Reply::buf(
            200,
            vec![
                h("DAV", "1,2"),
                h(
                    "Allow",
                    "OPTIONS,GET,HEAD,PUT,DELETE,MKCOL,MOVE,PROPFIND,LOCK,UNLOCK",
                ),
            ],
            Vec::new(),
        ),
        "PROPFIND" => propfind(req, file_path),
        "MKCOL" => {
            if file_path.exists() {
                return Reply::buf(405, vec![], Vec::new());
            }
            match std::fs::create_dir(file_path) {
                Ok(()) => Reply::buf(201, vec![], Vec::new()),
                Err(_) => Reply::buf(409, vec![], Vec::new()),
            }
        }
        "PUT" => {
            let parent = file_path.parent().unwrap_or_else(|| Path::new("."));
            if !parent.exists() {
                return Reply::buf(409, vec![], Vec::new());
            }
            let existed = file_path.exists();
            if std::fs::write(file_path, &req.body).is_err() {
                return Reply::buf(500, vec![], Vec::new());
            }
            if existed {
                Reply::buf(204, vec![], Vec::new())
            } else {
                Reply::buf(201, vec![], Vec::new())
            }
        }
        "MOVE" => {
            let Some(dest_header) = req.header("Destination") else {
                return Reply::buf(400, vec![], Vec::new());
            };
            let Some(dst_path) = map_dumb_destination(state, dest_header) else {
                return Reply::buf(403, vec![], Vec::new());
            };
            let existed = dst_path.exists();
            if std::fs::rename(file_path, &dst_path).is_err() {
                return Reply::buf(409, vec![], Vec::new());
            }
            if existed {
                Reply::buf(204, vec![], Vec::new())
            } else {
                Reply::buf(201, vec![], Vec::new())
            }
        }
        "DELETE" => {
            if std::fs::remove_file(file_path).is_ok() {
                Reply::buf(204, vec![], Vec::new())
            } else {
                Reply::buf(404, vec![], Vec::new())
            }
        }
        "LOCK" => {
            let tok = format!("opaquelocktoken:{}", state.next_lock_token());
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?><D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>\
<D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope>\
<D:depth>0</D:depth><D:owner><D:href>mailto:graft@localhost</D:href></D:owner>\
<D:timeout>Second-600</D:timeout><D:locktoken><D:href>{tok}</D:href></D:locktoken>\
</D:activelock></D:lockdiscovery></D:prop>"#
            );
            Reply::buf(
                200,
                vec![
                    h("Content-Type", r#"text/xml; charset="utf-8""#),
                    h("Lock-Token", format!("<{tok}>")),
                ],
                xml.into_bytes(),
            )
        }
        "UNLOCK" => Reply::buf(204, vec![], Vec::new()),
        _ => Reply::buf(405, vec![], Vec::new()),
    }
}

/// Map a WebDAV Destination header (absolute URI) to a filesystem path under
/// www for /dumb/ or /auth/dumb/.
fn map_dumb_destination(state: &State, dest_raw: &str) -> Option<PathBuf> {
    // Parse the path component from an absolute URI (or accept a path).
    let path = if let Some(idx) = dest_raw.find("://") {
        let rest = &dest_raw[idx + 3..];
        match rest.find('/') {
            Some(i) => &rest[i..],
            None => "/",
        }
    } else {
        dest_raw
    };
    let path_only = path.split('?').next().unwrap_or(path);
    let decoded = crate::httpmod::percent_decode(path_only);
    if crate::httpmod::has_unsafe_path_segments(&decoded) {
        return None;
    }
    if let Some(rest) = decoded.strip_prefix("/auth/dumb/") {
        crate::httpmod::resolve_under_dir(&state.www_dir, &format!("auth/dumb/{rest}"))
    } else {
        decoded
            .strip_prefix("/dumb/")
            .and_then(|rest| crate::httpmod::resolve_under_dir(&state.www_dir, rest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::httpdcompat::state::{CompatFeature, State};
    use crate::httpmod::{Request, percent_decode, split_target};
    use crate::reply::Kind;

    fn temp_root(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "graft-httpd-p01-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(root.join("www")).unwrap();
        root
    }

    fn make_request(
        method: &str,
        target: &str,
        headers: Vec<(String, String)>,
        body: &[u8],
    ) -> Request {
        let (raw_path, raw_query) = split_target(target);
        Request {
            method: method.to_string(),
            target: target.to_string(),
            path: percent_decode(&raw_path),
            raw_path,
            raw_query,
            proto: "HTTP/1.1".to_string(),
            headers,
            body: body.to_vec(),
            remote: "127.0.0.1:0".to_string(),
            body_budget: None,
        }
    }

    fn reply_status_body(reply: &Reply) -> (u16, Vec<u8>) {
        match &reply.kind {
            Kind::Buf(b) => (b.status, b.body.clone()),
            Kind::Raw(bytes) => (0, bytes.clone()),
        }
    }

    #[test]
    fn get_path_traversal_rejected_and_normal_file_served() {
        let root = temp_root("get");
        let www = root.join("www");
        std::fs::write(www.join("secret.txt"), "safe-content").unwrap();
        let state = State::new(root.clone(), std::collections::BTreeSet::new());

        for path in [
            "/dumb/../../../../etc/passwd",
            "/../../etc/passwd",
            "/dumb/%2e%2e/%2e%2e/etc/passwd",
            "/../secret.txt",
            "/dumb/..%2fsecret.txt",
            "/dumb/%5c..%5csecret.txt",
        ] {
            let req = make_request("GET", path, Vec::new(), b"");
            let reply = dispatch(&state, &req);
            let (status, body) = reply_status_body(&reply);
            assert_eq!(status, 400, "traversal path {path} must be rejected");
            let text = String::from_utf8_lossy(&body);
            assert!(!text.contains("root:"), "leaked /etc/passwd for {path}");
            assert!(!text.contains("safe-content"), "escaped www for {path}");
        }

        let req = make_request("GET", "/dumb/secret.txt", Vec::new(), b"");
        let reply = dispatch(&state, &req);
        let (status, body) = reply_status_body(&reply);
        assert_eq!(status, 200);
        assert_eq!(body, b"safe-content");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn dav_put_and_move_with_traversal_destination_rejected() {
        let root = temp_root("dav");
        let www = root.join("www");
        std::fs::write(www.join("src.txt"), "source").unwrap();
        let mut features = std::collections::BTreeSet::new();
        features.insert(CompatFeature::Dav);
        let state = State::new(root.clone(), features);

        // PUT traversal path must never create a file outside www/.
        for path in ["/dumb/../escaped.txt", "/dumb/%2e%2e/escaped.txt"] {
            let req = make_request("PUT", path, Vec::new(), b"pwned");
            let (status, _) = reply_status_body(&dispatch(&state, &req));
            assert_eq!(status, 400, "PUT traversal {path} must be rejected");
            assert!(!root.join("escaped.txt").exists());
            assert!(!www.join("escaped.txt").exists());
        }

        // MOVE traversal Destination must be rejected and leave source intact.
        for dest in [
            "http://localhost/dumb/../escaped.txt",
            "http://localhost/dumb/%2e%2e/escaped.txt",
            "http://localhost/auth/dumb/../../escaped.txt",
        ] {
            let req = make_request(
                "MOVE",
                "/dumb/src.txt",
                vec![("Destination".to_string(), dest.to_string())],
                b"",
            );
            let (status, _) = reply_status_body(&dispatch(&state, &req));
            assert!(
                status == 400 || status == 403,
                "MOVE traversal Destination {dest} must be rejected, got {status}"
            );
            assert!(!root.join("escaped.txt").exists());
            assert_eq!(
                std::fs::read_to_string(www.join("src.txt")).unwrap(),
                "source"
            );
        }

        // A legitimate MOVE inside www still works.
        let req = make_request(
            "MOVE",
            "/dumb/src.txt",
            vec![(
                "Destination".to_string(),
                "http://localhost/dumb/moved.txt".to_string(),
            )],
            b"",
        );
        let (status, _) = reply_status_body(&dispatch(&state, &req));
        assert_eq!(status, 201);
        assert!(www.join("moved.txt").is_file());
        assert!(!www.join("src.txt").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn redirect_escapes_location_and_html_body_and_rejects_control_paths() {
        let root = temp_root("redir");
        let state = State::new(root.clone(), std::collections::BTreeSet::new());
        // Raw control characters in the decoded path are rejected as 400.
        let ctl = make_request("GET", "/redir-to/%0d%0aX-Evil%3A1", Vec::new(), b"");
        let reply = dispatch(&state, &ctl);
        let (status, _) = reply_status_body(&reply);
        assert_eq!(status, 400);

        // HTML markup in the redirect target is percent-encoded in Location
        // and HTML-escaped in the anchor body.
        let req = make_request(
            "GET",
            "/redir-to/%3Cscript%3Ealert(1)%3C%2Fscript%3E?q=%22onload%3D1",
            Vec::new(),
            b"",
        );
        let reply = dispatch(&state, &req);
        let (status, body) = reply_status_body(&reply);
        assert_eq!(status, 302);
        let Kind::Buf(b) = reply.kind else {
            panic!("expected buffered redirect");
        };
        let location = b
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.as_str())
            .expect("Location header");
        assert!(!location.contains('<') && !location.contains('>'));
        assert!(!location.contains('\r') && !location.contains('\n'));
        let text = String::from_utf8_lossy(&body);
        assert!(!text.contains("<script>"));
        assert!(text.contains("&lt;script&gt;"), "{text}");
    }
}
