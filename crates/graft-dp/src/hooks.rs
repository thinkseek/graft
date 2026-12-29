//! Rust port of `internal/dataplane/hooks.go`.
//!
//! The hook binary runs inside `git-receive-pack`, forwards the ref-update
//! stream (and the Git `proc-receive` pkt-line v1 protocol) to the Data Plane
//! hook bridge, and renders the policy verdict back as pkt-lines.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use graft_core::model::{Principal, PrincipalKind, Role};
use graft_core::wire::{HookRefUpdate, HookRequest, HookResponse, INTERNAL_TOKEN_HEADER};

use crate::httpc;

const HOOK_BRIDGE_SUFFIX: &str = "/internal/dp/hook-bridge";
const HOOK_TOKEN_HEADER: &str = "X-Graft-Hook-Token";

/// Parsed hook CLI. All fields are scalars/strings; there is no bool Cartesian
/// product (the hook kind is a closed enum-like string).
#[derive(Debug, Default)]
struct HookOpts {
    kind: Option<String>,
    dp_url: String,
    token: String,
    owner: String,
    repo: String,
    actor: String,
}

fn parse_hook_args(args: &[String]) -> HookOpts {
    let mut opts = HookOpts::default();
    let mut positionals: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let (flag, inline) = match a.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (a.clone(), None),
        };
        let value = |i: &mut usize, inline: Option<String>| -> String {
            if let Some(v) = inline {
                return v;
            }
            *i += 1;
            args.get(*i).cloned().unwrap_or_default()
        };
        match flag.as_str() {
            "--dp-url" | "--url" => opts.dp_url = value(&mut i, inline),
            "--hook-token" | "--token" => opts.token = value(&mut i, inline),
            "--owner" => opts.owner = value(&mut i, inline),
            "--repo" | "--repository" => opts.repo = value(&mut i, inline),
            "--actor" => opts.actor = value(&mut i, inline),
            _ => {
                if !a.starts_with('-') {
                    positionals.push(a.clone());
                }
            }
        }
        i += 1;
    }
    if let Some(k) = positionals
        .into_iter()
        .find(|p| matches!(p.as_str(), "pre-receive" | "proc-receive" | "post-receive"))
    {
        opts.kind = Some(k);
    }
    opts
}

fn env_or(key: &str, fallback: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| fallback.to_string())
}

/// Normalize a `--dp-url`/`GRAFT_HOOK_URL` value to the full bridge endpoint.
///
/// A value already naming either the Data Plane hook bridge
/// (`/internal/dp/hook-bridge`) or the Control Plane internal hook endpoint
/// (`/internal/cp/hook[s]`) is used verbatim; a bare base URL gets the Data
/// Plane bridge suffix appended (Smart HTTP / installed-hook behaviour).
fn resolve_bridge_url(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.contains("/internal/dp/hook-bridge")
        || trimmed.ends_with("/internal/cp/hook")
        || trimmed.ends_with("/internal/cp/hooks")
    {
        trimmed.to_string()
    } else {
        format!("{trimmed}{HOOK_BRIDGE_SUFFIX}")
    }
}

/// Resolve the `owner/name` repository identifier from flags + environment.
fn resolve_repo_id(opts: &HookOpts) -> String {
    let repo_flag = opts.repo.clone();
    let repo_env = env_or("GRAFT_REPO", "");
    let raw_repo = if !repo_flag.is_empty() {
        repo_flag
    } else {
        repo_env
    };
    if raw_repo.contains('/') {
        return raw_repo;
    }
    let owner = if !opts.owner.is_empty() {
        opts.owner.clone()
    } else {
        env_or("GRAFT_OWNER", "")
    };
    if owner.is_empty() {
        raw_repo
    } else {
        format!("{owner}/{raw_repo}")
    }
}

/// Entry point invoked by the `graftd hook ...` subcommand.
pub fn run_hook(args: &[String]) -> i32 {
    let mut normalized: Vec<String> = args.to_vec();
    if normalized.first().map(String::as_str) == Some("hook") {
        normalized.remove(0);
    }
    let opts = parse_hook_args(&normalized);
    let kind = opts.kind.clone().unwrap_or_default();

    // The Data Plane injects the current bridge URL/token per git invocation;
    // those take precedence over the install-time baked flags (which still
    // support standalone `graftd hook --dp-url ...` use).
    let env_url = env_or("GRAFT_HOOK_URL", "");
    let dp_url_raw = if !env_url.is_empty() {
        env_url
    } else {
        opts.dp_url.clone()
    };
    let repo = resolve_repo_id(&opts);
    // Go no-ops (exit 0) when the bridge URL or repo is not configured.
    if dp_url_raw.is_empty() || repo.is_empty() {
        return 0;
    }
    let bridge_url = resolve_bridge_url(&dp_url_raw);
    let env_token = env_or("GRAFT_HOOK_TOKEN", "");
    let token = if !env_token.is_empty() {
        env_token
    } else {
        opts.token.clone()
    };
    let actor = if !opts.actor.is_empty() {
        opts.actor.clone()
    } else {
        env_or("GRAFT_ACTOR", "")
    };

    match kind.as_str() {
        "pre-receive" | "post-receive" => run_line_hook(&kind, &bridge_url, &token, &repo, &actor),
        "proc-receive" => run_proc_receive_hook(&bridge_url, &token, &repo, &actor),
        other => {
            eprintln!("[graft] unknown hook kind: {other}");
            2
        }
    }
}

/// Build the server-bound [`Principal`] from the environment injected by the
/// Data Plane (`GRAFT_ACTOR*`). These values originate from the CP-verified
/// `AuthorizeGitResponse.principal`, never from the Git client.
fn principal_from_env(actor: &str) -> Principal {
    let kind = match env_or("GRAFT_ACTOR_KIND", "human").as_str() {
        "agent" => PrincipalKind::Agent,
        _ => PrincipalKind::Human,
    };
    let role = Role::parse(&env_or("GRAFT_ACTOR_ROLE", "write"));
    Principal {
        kind,
        login: actor.to_string(),
        agent_id: env_or("GRAFT_ACTOR_AGENT_ID", ""),
        machine_id: env_or("GRAFT_ACTOR_MACHINE_ID", ""),
        session_id: env_or("GRAFT_ACTOR_SESSION_ID", ""),
        role,
    }
}

fn read_env_push_options() -> Vec<String> {
    let n: i32 = std::env::var("GIT_PUSH_OPTION_COUNT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if n <= 0 {
        return Vec::new();
    }
    (0..n)
        .filter_map(|i| std::env::var(format!("GIT_PUSH_OPTION_{i}")).ok())
        .collect()
}

fn collect_git_quarantine_env() -> Vec<String> {
    let mut env = Vec::new();
    for k in [
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_QUARANTINE_PATH",
    ] {
        if let Ok(v) = std::env::var(k)
            && !v.is_empty()
        {
            env.push(format!("{k}={v}"));
        }
    }
    env
}

fn post_hook(bridge_url: &str, token: &str, payload: &HookRequest) -> Result<HookResponse, String> {
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let headers = vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        // Data Plane bridge authenticates on the hook token.
        (HOOK_TOKEN_HEADER.to_string(), token.to_string()),
        // Control Plane `/internal/cp/hook` authenticates on the shared
        // internal token. Sending both keeps one hook binary working against
        // either bridge (the recipient ignores the header it does not use).
        (INTERNAL_TOKEN_HEADER.to_string(), token.to_string()),
    ];
    let resp = httpc::request("POST", bridge_url, &headers, Some(&body), 60)?;
    if resp.status != 200 {
        let raw = String::from_utf8_lossy(&resp.body);
        return Err(format!("HTTP {}: {}", resp.status, raw.trim()));
    }
    serde_json::from_slice(&resp.body).map_err(|e| e.to_string())
}

fn parse_hook_ref_update(line: &str) -> Result<Option<HookRefUpdate>, String> {
    let trimmed = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line);
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut parts = trimmed.splitn(3, ' ');
    let (Some(old_oid), Some(new_oid), Some(ref_name)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(format!("malformed hook ref update line: {trimmed:?}"));
    };
    let valid_oid =
        |s: &str| (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit());
    let bad_ref = ref_name.is_empty()
        || ref_name.contains(' ')
        || ref_name.contains("..")
        || ref_name.ends_with(".lock")
        || ref_name.bytes().any(|b| b < 0x20 || b == 0x7f);
    if !valid_oid(old_oid) || !valid_oid(new_oid) || old_oid.len() != new_oid.len() || bad_ref {
        return Err(format!("invalid hook ref update fields: {trimmed:?}"));
    }
    Ok(Some(HookRefUpdate {
        old_oid: old_oid.to_string(),
        new_oid: new_oid.to_string(),
        ref_name: ref_name.to_string(),
    }))
}

fn run_line_hook(kind: &str, bridge_url: &str, token: &str, repo: &str, actor: &str) -> i32 {
    let stdin = std::io::stdin();
    let mut updates = Vec::new();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(e) => {
                eprintln!("[graft] hook stdin read failed: {e}");
                return 1;
            }
        };
        match parse_hook_ref_update(&line) {
            Ok(Some(u)) => updates.push(u),
            Ok(None) => {}
            Err(e) => {
                eprintln!("[graft] {e}");
                return 1;
            }
        }
    }
    let principal = principal_from_env(actor);
    let req = HookRequest {
        kind: kind.to_string(),
        repo: repo.to_string(),
        actor: actor.to_string(),
        updates,
        push_options: read_env_push_options(),
        git_env: collect_git_quarantine_env(),
        principal: Some(principal),
    };
    match post_hook(bridge_url, token, &req) {
        Ok(resp) => {
            for m in &resp.messages {
                eprintln!("{m}");
            }
            if resp.allowed { 0 } else { 1 }
        }
        Err(e) => {
            eprintln!("[graft] hook error: {e}");
            1
        }
    }
}

/// Read a pkt-line section (sequence of length-prefixed lines ending in `0000`).
pub fn read_pkt_section<R: Read>(reader: &mut BufReader<R>) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    loop {
        let mut len_buf = [0u8; 4];
        reader
            .read_exact(&mut len_buf)
            .map_err(|e| format!("pkt header: {e}"))?;
        let header = std::str::from_utf8(&len_buf).map_err(|e| e.to_string())?;
        let n = u32::from_str_radix(header, 16)
            .map_err(|e| format!("invalid pkt-line header {header:?}: {e}"))?;
        if n == 0 {
            return Ok(lines);
        }
        if n < 4 {
            return Err(format!("invalid pkt-line length {n}"));
        }
        let mut payload = vec![0u8; n as usize - 4];
        reader
            .read_exact(&mut payload)
            .map_err(|e| format!("pkt payload: {e}"))?;
        lines.push(String::from_utf8_lossy(&payload).into_owned());
    }
}

/// Write one pkt-line (`%04x` length prefix + payload).
pub fn write_pkt_line<W: Write>(writer: &mut W, s: &str) -> std::io::Result<()> {
    write!(writer, "{:04x}{}", s.len() + 4, s)
}

fn run_proc_receive_hook(bridge_url: &str, token: &str, repo: &str, actor: &str) -> i32 {
    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    let version_lines = match read_pkt_section(&mut reader) {
        Ok(v) if !v.is_empty() => v,
        Ok(_) => {
            eprintln!("[graft] proc-receive version read failed: empty");
            return 1;
        }
        Err(e) => {
            eprintln!("[graft] proc-receive version read failed: {e}");
            return 1;
        }
    };
    let want_push_opts = version_lines
        .first()
        .is_some_and(|l| l.contains("push-options"));
    if want_push_opts {
        let _ = write_pkt_line(&mut out, "version=1\x00push-options\n");
    } else {
        let _ = write_pkt_line(&mut out, "version=1\n");
    }
    let _ = out.write_all(b"0000");
    // The version section terminator has no trailing newline, so stdout's
    // line buffering would otherwise hold it back and deadlock git, which waits
    // for the flush before sending the command section.
    let _ = out.flush();

    let cmd_lines = match read_pkt_section(&mut reader) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[graft] proc-receive command read failed: {e}");
            return 1;
        }
    };
    let mut updates = Vec::new();
    for line in &cmd_lines {
        match parse_hook_ref_update(line) {
            Ok(Some(u)) => updates.push(u),
            Ok(None) => {}
            Err(e) => {
                eprintln!("[graft] {e}");
                return 1;
            }
        }
    }
    let mut push_opts = Vec::new();
    if want_push_opts && let Ok(raw_opts) = read_pkt_section(&mut reader) {
        for o in raw_opts {
            push_opts.push(o.trim_end_matches(['\r', '\n']).to_string());
        }
    }

    let principal = principal_from_env(actor);
    let req = HookRequest {
        kind: "proc-receive".to_string(),
        repo: repo.to_string(),
        actor: actor.to_string(),
        updates,
        push_options: push_opts,
        git_env: collect_git_quarantine_env(),
        principal: Some(principal),
    };
    match post_hook(bridge_url, token, &req) {
        Ok(resp) => {
            for m in &resp.messages {
                eprintln!("{m}");
            }
            for r in &resp.results {
                if r.ok {
                    let _ = write_pkt_line(&mut out, &format!("ok {}\n", r.ref_name));
                    if !r.actual_ref.is_empty() {
                        let _ =
                            write_pkt_line(&mut out, &format!("option refname {}\n", r.actual_ref));
                    }
                    if !r.new_oid.is_empty() {
                        let _ =
                            write_pkt_line(&mut out, &format!("option new-oid {}\n", r.new_oid));
                    }
                } else {
                    let reason = if r.reason.is_empty() {
                        "rejected by graft policy"
                    } else {
                        &r.reason
                    };
                    let _ = write_pkt_line(&mut out, &format!("ng {} {reason}\n", r.ref_name));
                }
            }
            let _ = out.write_all(b"0000");
            let _ = out.flush();
            0
        }
        Err(e) => {
            eprintln!("[graft] proc-receive error: {e}");
            for u in &req.updates {
                let _ = write_pkt_line(
                    &mut out,
                    &format!("ng {} internal hook error\n", u.ref_name),
                );
            }
            let _ = out.write_all(b"0000");
            let _ = out.flush();
            0
        }
    }
}

/// Write thin POSIX wrapper scripts for pre-receive/proc-receive/post-receive.
pub fn install_hooks(
    hooks_dir: &Path,
    hook_binary: &Path,
    owner: &str,
    name: &str,
    dp_url: &str,
) -> Result<(), String> {
    std::fs::create_dir_all(hooks_dir).map_err(|e| format!("mkdir hooks: {e}"))?;
    let bin = crate::gitexec::shell_quote(hook_binary.as_os_str());
    let owner_q = crate::gitexec::shell_quote(owner.as_ref());
    let name_q = crate::gitexec::shell_quote(name.as_ref());
    let url_q = crate::gitexec::shell_quote(dp_url.as_ref());
    for kind in ["pre-receive", "proc-receive", "post-receive"] {
        let mut script =
            format!("#!/bin/sh\nexec {bin} hook {kind} --owner {owner_q} --repo {name_q}");
        if !dp_url.is_empty() {
            script.push_str(&format!(" --dp-url {url_q}"));
        }
        script.push_str(" \"$@\"\n");
        let path = hooks_dir.join(kind);
        std::fs::write(&path, script).map_err(|e| format!("write hook {kind}: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path)
                .map_err(|e| e.to_string())?
                .permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Default hook binary: the current executable (the single `graftd` daemon).
#[must_use]
pub fn default_hook_binary() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("graftd"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkt_section_roundtrip() {
        // Build a valid section with one line plus the flush packet.
        let mut framed = Vec::new();
        write_pkt_line(&mut framed, "version=1\n").unwrap();
        framed.extend_from_slice(b"0000");
        let mut r = BufReader::new(&framed[..]);
        let sec = read_pkt_section(&mut r).unwrap();
        assert_eq!(sec, vec!["version=1\n".to_string()]);

        let mut out = Vec::new();
        write_pkt_line(&mut out, "ok refs/heads/main\n").unwrap();
        // Header length = payload bytes + 4.
        let payload_len = "ok refs/heads/main\n".len();
        assert_eq!(
            out,
            format!("{:04x}ok refs/heads/main\n", payload_len + 4).into_bytes()
        );
    }

    #[test]
    fn parse_hook_flags_and_repo() {
        let args = [
            "hook".to_string(),
            "proc-receive".to_string(),
            "--dp-url".to_string(),
            "http://127.0.0.1:9999".to_string(),
            "--owner".to_string(),
            "acme".to_string(),
            "--repo".to_string(),
            "widgets".to_string(),
        ];
        let normalized: Vec<String> = args[1..].to_vec();
        let opts = parse_hook_args(&normalized);
        assert_eq!(opts.kind.as_deref(), Some("proc-receive"));
        assert_eq!(opts.dp_url, "http://127.0.0.1:9999");
        assert_eq!(resolve_repo_id(&opts), "acme/widgets");
        assert_eq!(
            resolve_bridge_url("http://127.0.0.1:9999"),
            "http://127.0.0.1:9999/internal/dp/hook-bridge"
        );
    }

    #[test]
    fn bridge_url_accepts_full_endpoint() {
        let full = "http://h:1/internal/dp/hook-bridge/";
        assert_eq!(
            resolve_bridge_url(full),
            "http://h:1/internal/dp/hook-bridge"
        );
    }

    #[test]
    fn parse_hook_ref_update_preserves_nbsp_and_rejects_malformed_lines() {
        let oid = "0".repeat(40);
        let nbsp_ref = "refs/heads/feat\u{00a0}v1";
        let u = parse_hook_ref_update(&format!("{oid} {oid} {nbsp_ref}\n"))
            .expect("valid NBSP ref")
            .expect("non-empty update");
        assert_eq!(u.ref_name, nbsp_ref);
        assert!(parse_hook_ref_update("").unwrap().is_none());
        assert!(parse_hook_ref_update(&format!("{oid} {oid}")).is_err());
        assert!(parse_hook_ref_update("nothex 1234 refs/heads/main").is_err());
        assert!(parse_hook_ref_update(&format!("{oid} {oid} refs/heads/a b")).is_err());
        assert!(parse_hook_ref_update("deadbeef deadbeef refs/heads/main").is_err());
        assert!(
            parse_hook_ref_update(&format!("{oid} {} refs/heads/main", "1".repeat(64))).is_err()
        );
        assert!(parse_hook_ref_update(&format!("{oid} {oid} refs/heads/a..b")).is_err());
        assert!(parse_hook_ref_update(&format!("{oid} {oid} refs/heads/main.lock")).is_err());
        assert!(parse_hook_ref_update(&format!("{oid} {oid} refs/heads/bad\tref")).is_err());
    }
}
