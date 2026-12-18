//! graft-git: drop-in Git CLI wrapper compatible with GIT_TEST_INSTALLED.
//!
//! Standard Git invocations exec the underlying git binary with zero behavioral
//! drift; `git graft ...` dispatches to the Graft AI-native CLI, and pushes with
//! GRAFT_LEASE_ID automatically attach `-o graft.lease=<id>` for fencing.
//!
//! This is a line-by-line Rust port of cmd/graft-git/main.go.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let argv: Vec<OsString> = std::env::args_os().collect();

    // `git graft ...` -> dispatch to the Graft CLI.
    if argv.len() >= 2 && argv[1] == "graft" {
        let graft_bin = match resolve_graft_cli() {
            Ok(p) => p,
            Err(err) => {
                eprintln!("graft-git: {err}");
                std::process::exit(1);
            }
        };
        let mut cmd = Command::new(&graft_bin);
        // Preserve argv[0] as "graft" exactly like the Go syscall.Exec.
        cmd.arg0("graft");
        cmd.args(argv.iter().skip(2));
        let err = cmd.exec();
        eprintln!("graft-git: exec graft: {err}");
        std::process::exit(1);
    }

    let real_git = match resolve_real_git() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("graft-git: {err}");
            std::process::exit(127);
        }
    };

    let mut argv_out: Vec<OsString> = argv.clone();
    if std::env::var_os("GRAFT_SERVER").is_some() && std::env::var_os("GRAFT_LEASE_ID").is_some() {
        let lease = std::env::var("GRAFT_LEASE_ID").unwrap_or_default();
        argv_out = maybe_inject_lease_push_option(argv_out, &lease);
    }

    let argv0 = argv_out
        .first()
        .cloned()
        .unwrap_or_else(|| OsString::from("git"));
    let mut cmd = Command::new(&real_git);
    cmd.arg0(argv0);
    cmd.args(argv_out.iter().skip(1));
    let err = cmd.exec();
    eprintln!("graft-git: exec git: {err}");
    std::process::exit(127);
}

fn resolve_graft_cli() -> Result<PathBuf, String> {
    if let Some(p) = std::env::var_os("GRAFT_BIN") {
        return Ok(PathBuf::from(p));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let cand = dir.join("graft");
        if let Ok(fi) = std::fs::metadata(&cand)
            && !fi.is_dir()
        {
            return Ok(cand);
        }
    }
    // PATH lookup for "graft".
    if let Some(p) = which("graft") {
        return Ok(p);
    }
    Err("graft CLI not found (set GRAFT_BIN or PATH)".to_string())
}

fn resolve_real_git() -> Result<PathBuf, String> {
    if let Some(p) = std::env::var_os("GRAFT_REAL_GIT") {
        return Ok(PathBuf::from(p));
    }

    let self_exe = std::env::current_exe().ok();
    let self_meta = self_exe.as_ref().and_then(|p| std::fs::metadata(p).ok());

    let path_var = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let cand: PathBuf = dir.join("git");
        let Ok(fi) = std::fs::metadata(&cand) else {
            continue;
        };
        if fi.is_dir() {
            continue;
        }
        use std::os::unix::fs::PermissionsExt;
        if fi.permissions().mode() & 0o111 == 0 {
            continue;
        }
        if let (Some(self_m), Some(cand_m)) = (&self_meta, std::fs::metadata(&cand).ok()) {
            use std::os::unix::fs::MetadataExt;
            if self_m.dev() == cand_m.dev() && self_m.ino() == cand_m.ino() {
                continue;
            }
        }
        return Ok(cand);
    }
    Err("real git binary not found (set GRAFT_REAL_GIT or PATH)".to_string())
}

fn which(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if let Ok(fi) = std::fs::metadata(&cand)
            && !fi.is_dir()
        {
            use std::os::unix::fs::PermissionsExt;
            if fi.permissions().mode() & 0o111 != 0 {
                return Some(cand);
            }
        }
    }
    None
}

/// Inject `-o graft.lease=<id>` right after the `push` subcommand unless the
/// caller already supplied a graft.lease push option or `--`.
fn maybe_inject_lease_push_option(argv: Vec<OsString>, lease_id: &str) -> Vec<OsString> {
    let idx = match find_git_subcommand_index(&argv) {
        Some(i) => i,
        None => return argv,
    };
    if argv[idx] != "push" {
        return argv;
    }

    for i in (idx + 1)..argv.len() {
        let a = argv[i].to_string_lossy();
        if a == "--" {
            break;
        }
        if a.starts_with("--push-option=graft.lease=") || a.starts_with("-ograft.lease=") {
            return argv;
        }
        if (a == "-o" || a == "--push-option")
            && i + 1 < argv.len()
            && argv[i + 1].to_string_lossy().starts_with("graft.lease=")
        {
            return argv;
        }
    }

    let mut out: Vec<OsString> = Vec::with_capacity(argv.len() + 2);
    out.extend_from_slice(&argv[..=idx]);
    out.push(OsString::from("-o"));
    out.push(OsString::from(format!("graft.lease={lease_id}")));
    out.extend_from_slice(&argv[idx + 1..]);
    out
}

fn find_git_subcommand_index(argv: &[OsString]) -> Option<usize> {
    let value_flags = [
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--super-prefix",
        "--config-env",
    ];
    let mut i = 1;
    while i < argv.len() {
        let a = argv[i].to_string_lossy();
        if a == "--" {
            return None;
        }
        if !a.starts_with('-') {
            return Some(i);
        }
        if value_flags.contains(&a.as_ref()) {
            i += 1;
        }
        i += 1;
    }
    None
}
