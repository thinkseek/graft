//! graft-git: drop-in Git CLI wrapper compatible with GIT_TEST_INSTALLED.
//!
//! Standard Git invocations exec the underlying git binary with zero behavioral
//! drift; `git graft ...` (including global options such as `-C`, `-c` or
//! `--git-dir` preceding the subcommand) dispatches to the Graft AI-native
//! CLI. Pushes targeting a Graft server attach canonical [`graft_core::wire::PushOption`]
//! values (`lease=`, `agent=`, `session=`) for fencing/identity (#13).
//!
//! This is a line-by-line Rust port of cmd/graft-git/main.go plus the
//! ADR-015 Link 1 canonical-option alignment.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use graft_core::wire::PushOption;

fn main() {
    let argv: Vec<OsString> = std::env::args_os().collect();

    // graft-git-only introspection flag. Real git never defines this, so it
    // must never be forwarded (and `git --version` stays a pure passthrough).
    if argv.len() >= 2 && argv[1] == "--graft-version" {
        let resolved = resolve_real_git();
        let line = graft_version_line(
            resolved
                .as_ref()
                .map(PathBuf::as_path)
                .map_err(String::as_str),
        );
        println!("{line}");
        return;
    }

    // `[git global options...] graft ...` -> dispatch to the Graft CLI.
    if let Some(idx) = find_git_subcommand_index(&argv)
        && argv[idx] == "graft"
    {
        dispatch_graft(&argv, idx);
    }

    let real_git = match resolve_real_git() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("graft-git: {err}");
            std::process::exit(127);
        }
    };

    let mut argv_out: Vec<OsString> = argv.clone();
    if std::env::var_os("GRAFT_SERVER").is_some() {
        let extras = env_push_options();
        if !extras.is_empty() {
            argv_out = inject_push_options(argv_out, &extras);
        }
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

/// Build the canonical push options implied by the Graft environment.
fn env_push_options() -> Vec<PushOption> {
    let mut out = Vec::new();
    if let Some(lease) = env_nonempty("GRAFT_LEASE_ID") {
        out.push(PushOption::Lease(lease));
    }
    if let Some(agent) = env_nonempty("GRAFT_AGENT_ID") {
        out.push(PushOption::Agent(agent));
    }
    if let Some(session) = env_nonempty("GRAFT_SESSION_ID") {
        out.push(PushOption::Session(session));
    }
    out
}

fn env_nonempty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty())
}

fn graft_version_line(git: Result<&Path, &str>) -> String {
    let version = graft_core::BUILD_VERSION;
    let sha = graft_core::BUILD_GIT_SHA;
    match git {
        Ok(path) => format!(
            "graft-git {version} ({sha}) (underlying git: {})",
            path.display()
        ),
        Err(err) => format!("graft-git {version} ({sha}) (underlying git unresolved: {err})"),
    }
}

/// Resolve the Graft CLI and exec it with the args after the `graft`
/// subcommand, applying any leading `-C <dir>` as the child working directory.
fn dispatch_graft(argv: &[OsString], idx: usize) -> ! {
    let graft_bin = match resolve_graft_cli() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("graft-git: {err}");
            std::process::exit(1);
        }
    };
    let plan = plan_graft_dispatch(argv, idx);
    let mut cmd = Command::new(&graft_bin);
    // Preserve argv[0] as "graft" exactly like the Go syscall.Exec.
    cmd.arg0("graft");
    cmd.args(plan.graft_args);
    if let Some(dir) = plan.cwd {
        cmd.current_dir(dir);
    }
    let err = cmd.exec();
    eprintln!("graft-git: exec graft: {err}");
    std::process::exit(1);
}

/// Pure planning result for a `git [globals] graft ...` invocation.
struct GraftDispatchPlan {
    cwd: Option<PathBuf>,
    graft_args: Vec<OsString>,
}

/// Extract the `-C <dir>` global working-directory override preceding the
/// `graft` subcommand and the arguments that should reach the Graft CLI.
fn plan_graft_dispatch(argv: &[OsString], idx: usize) -> GraftDispatchPlan {
    let mut cwd = None;
    let mut i = 1;
    while i < idx {
        let a = argv[i].to_string_lossy();
        if a == "-C" && i + 1 < idx {
            cwd = Some(PathBuf::from(&argv[i + 1]));
            i += 2;
            continue;
        }
        if let Some(rest) = a.strip_prefix("-C") {
            let value = rest.strip_prefix('=').unwrap_or(rest);
            if !value.is_empty() {
                cwd = Some(PathBuf::from(value));
            }
        }
        i += 1;
    }
    GraftDispatchPlan {
        cwd,
        graft_args: argv.iter().skip(idx + 1).cloned().collect(),
    }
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
    let env_real_git = std::env::var_os("GRAFT_REAL_GIT");
    let argv0 = std::env::args_os().next();
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let self_exe = std::env::current_exe().ok();
    resolve_real_git_with(env_real_git, argv0, path_var, self_exe)
}

/// Injectable core of [`resolve_real_git`]. Every input is explicit so the
/// precedence rules can be unit-tested without mutating process environment
/// (which edition 2024 makes unsafe and would race parallel tests).
fn resolve_real_git_with(
    env_real_git: Option<OsString>,
    argv0: Option<OsString>,
    path_var: OsString,
    self_exe: Option<PathBuf>,
) -> Result<PathBuf, String> {
    // Explicit operator override always wins over every discovery mechanism.
    if let Some(p) = env_real_git {
        return Ok(PathBuf::from(p));
    }

    let self_meta = self_exe.as_ref().and_then(|p| std::fs::metadata(p).ok());
    let path_dirs: Vec<PathBuf> = std::env::split_paths(&path_var).collect();

    // A `graft-real-git` sibling is the pinned original Git target and must
    // beat a PATH scan that could otherwise land on an ancient system git
    // after the `~/.local/bin/git` shim replaced the original symlink.
    if let Some(sibling) = resolve_sibling_real_git(
        argv0.as_ref().map(Path::new),
        &path_dirs,
        self_exe.as_deref(),
    ) {
        return Ok(sibling);
    }

    for dir in &path_dirs {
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

/// Find an executable `graft-real-git` sibling that pins the original Git
/// binary. Candidate directories, in priority order:
///
/// 1. the parent of `argv[0]` when it contains a path separator (e.g. an
///    absolute or `./` invocation of the `git` shim);
/// 2. the `$PATH` directory whose `git` entry is the same file as
///    `self_exe` by dev/ino — this covers a bare `git` lookup through
///    `~/.local/bin/git`, which is a symlink to this wrapper;
/// 3. the parent of the resolved current executable.
///
/// The candidate must be a non-directory, executable, and must not resolve to
/// the wrapper itself (dev/ino), so a `graft-real-git -> graft-git` loop is
/// rejected.
fn resolve_sibling_real_git(
    argv0: Option<&Path>,
    path_dirs: &[PathBuf],
    self_exe: Option<&Path>,
) -> Option<PathBuf> {
    let self_meta = self_exe.and_then(|p| std::fs::metadata(p).ok());
    let mut candidate_dirs: Vec<PathBuf> = Vec::new();

    if let Some(a0) = argv0
        && a0.as_os_str().as_encoded_bytes().contains(&b'/')
        && let Some(parent) = a0.parent()
    {
        candidate_dirs.push(parent.to_path_buf());
    }

    if let Some(self_m) = &self_meta {
        use std::os::unix::fs::MetadataExt;
        for dir in path_dirs {
            let git_entry = dir.join("git");
            if let Ok(m) = std::fs::metadata(&git_entry)
                && m.dev() == self_m.dev()
                && m.ino() == self_m.ino()
            {
                candidate_dirs.push(dir.clone());
            }
        }
    }

    if let Some(exe) = self_exe
        && let Some(parent) = exe.parent()
    {
        candidate_dirs.push(parent.to_path_buf());
    }

    for dir in candidate_dirs {
        let cand = dir.join("graft-real-git");
        if is_usable_real_git_sibling(&cand, self_meta.as_ref()) {
            return Some(cand);
        }
    }
    None
}

/// Validate a `graft-real-git` candidate: present, not a directory, executable
/// by anyone, and not the wrapper binary itself.
fn is_usable_real_git_sibling(cand: &Path, self_meta: Option<&std::fs::Metadata>) -> bool {
    let Ok(fi) = std::fs::metadata(cand) else {
        return false;
    };
    if fi.is_dir() {
        return false;
    }
    use std::os::unix::fs::PermissionsExt;
    if fi.permissions().mode() & 0o111 == 0 {
        return false;
    }
    if let Some(self_m) = self_meta {
        use std::os::unix::fs::MetadataExt;
        if fi.dev() == self_m.dev() && fi.ino() == self_m.ino() {
            return false;
        }
    }
    true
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

/// Insert canonical `-o key=value` push options immediately after the `push`
/// subcommand for every option whose canonical key the caller has not already
/// supplied before `--`. The scan stops at the `--` separator, after which
/// options are pathspecs.
fn inject_push_options(argv: Vec<OsString>, extras: &[PushOption]) -> Vec<OsString> {
    let idx = match find_git_subcommand_index(&argv) {
        Some(i) => i,
        None => return argv,
    };
    if argv[idx] != "push" {
        return argv;
    }

    let mut present: HashSet<&'static str> = HashSet::new();
    let mut i = idx + 1;
    while i < argv.len() {
        let a = argv[i].to_string_lossy();
        if a == "--" {
            break;
        }
        let raw_opt = match a.as_ref() {
            "-o" | "--push-option" => {
                i += 1;
                if i >= argv.len() {
                    break;
                }
                Some(argv[i].to_string_lossy().into_owned())
            }
            other if let Some(rest) = other.strip_prefix("--push-option=") => {
                Some(rest.to_string())
            }
            other if let Some(rest) = other.strip_prefix("-o") => Some(rest.to_string()),
            _ => None,
        };
        if let Some(raw) = raw_opt
            && let Some(opt) = PushOption::parse_wire(&raw)
        {
            present.insert(opt.key());
        }
        i += 1;
    }

    let mut pairs: Vec<OsString> = Vec::new();
    for opt in extras {
        if present.contains(opt.key()) {
            continue;
        }
        pairs.push(OsString::from("-o"));
        pairs.push(OsString::from(opt.to_wire()));
    }
    if pairs.is_empty() {
        return argv;
    }

    let mut out: Vec<OsString> = Vec::with_capacity(argv.len() + pairs.len());
    out.extend_from_slice(&argv[..=idx]);
    out.extend(pairs);
    out.extend_from_slice(&argv[idx + 1..]);
    out
}

/// Locate the first non-option argument — the Git subcommand — while skipping
/// global options that consume a separate value. Recognizes both the separate
/// (`-C dir`) and attached (`--git-dir=dir`, `-Cdir`) spellings.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn osargs(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn finds_plain_and_globally_prefixed_subcommand() {
        assert_eq!(
            find_git_subcommand_index(&osargs(&["git", "push"])),
            Some(1)
        );
        assert_eq!(
            find_git_subcommand_index(&osargs(&["git", "-C", "/repo", "graft"])),
            Some(3)
        );
        assert_eq!(
            find_git_subcommand_index(&osargs(&["git", "-c", "k=v", "push"])),
            Some(3)
        );
        assert_eq!(
            find_git_subcommand_index(&osargs(&["git", "--git-dir=/x", "graft"])),
            Some(2)
        );
        assert_eq!(
            find_git_subcommand_index(&osargs(&["git", "--git-dir", "/x", "push"])),
            Some(3)
        );
        assert_eq!(
            find_git_subcommand_index(&osargs(&["git", "-C/tmp/r", "graft"])),
            Some(2)
        );
        // Pure global flags / version never yield a subcommand.
        assert_eq!(
            find_git_subcommand_index(&osargs(&["git", "--version"])),
            None
        );
        assert_eq!(find_git_subcommand_index(&osargs(&["git", "-h"])), None);
    }

    #[test]
    fn plans_graft_dispatch_with_c_dir_and_tail_args() {
        let argv = osargs(&["git", "-C", "/work/repo", "graft", "--help"]);
        let idx = find_git_subcommand_index(&argv).unwrap();
        assert_eq!(idx, 3);
        let plan = plan_graft_dispatch(&argv, idx);
        assert_eq!(plan.cwd, Some(PathBuf::from("/work/repo")));
        assert_eq!(plan.graft_args, osargs(&["--help"]));

        let argv = osargs(&["git", "-c", "a=b", "graft", "status", "--short"]);
        let idx = find_git_subcommand_index(&argv).unwrap();
        let plan = plan_graft_dispatch(&argv, idx);
        assert_eq!(plan.cwd, None);
        assert_eq!(plan.graft_args, osargs(&["status", "--short"]));

        let argv = osargs(&["git", "-C/repo", "graft", "ls"]);
        let idx = find_git_subcommand_index(&argv).unwrap();
        let plan = plan_graft_dispatch(&argv, idx);
        assert_eq!(plan.cwd, Some(PathBuf::from("/repo")));
        assert_eq!(plan.graft_args, osargs(&["ls"]));
    }

    #[test]
    fn injects_canonical_lease_agent_session_after_push() {
        let argv = osargs(&["git", "push", "origin", "main"]);
        let extras = vec![
            PushOption::Lease("lease-7".into()),
            PushOption::Agent("agent-a".into()),
            PushOption::Session("s1".into()),
        ];
        let out = inject_push_options(argv, &extras);
        let expected = osargs(&[
            "git",
            "push",
            "-o",
            "lease=lease-7",
            "-o",
            "agent=agent-a",
            "-o",
            "session=s1",
            "origin",
            "main",
        ]);
        assert_eq!(out, expected);
    }

    #[test]
    fn injects_with_global_c_option_before_push() {
        let argv = osargs(&["git", "-C", "/repo", "push", "origin", "main"]);
        let out = inject_push_options(argv, &[PushOption::Lease("L".into())]);
        assert_eq!(
            out,
            osargs(&[
                "git", "-C", "/repo", "push", "-o", "lease=L", "origin", "main"
            ])
        );
    }

    #[test]
    fn dedupes_keys_supplied_in_every_push_option_form_and_at_dashdash() {
        // Separate `-o key=value`.
        let argv = osargs(&["git", "push", "-o", "lease=already", "origin"]);
        let out = inject_push_options(argv.clone(), &[PushOption::Lease("new".into())]);
        assert_eq!(out, argv, "separate -o lease must dedupe");

        // Attached `-okey=value`.
        let argv = osargs(&["git", "push", "-oagent=ago", "origin"]);
        let out = inject_push_options(argv.clone(), &[PushOption::Agent("new".into())]);
        assert_eq!(out, argv, "attached -o agent must dedupe");

        // Equals `--push-option=key=value`.
        let argv = osargs(&["git", "push", "--push-option=session=s9", "origin"]);
        let out = inject_push_options(argv.clone(), &[PushOption::Session("n".into())]);
        assert_eq!(out, argv, "--push-option=session must dedupe");

        // Values after `--` are pathspecs, not options: still inject.
        let argv = osargs(&["git", "push", "origin", "main", "--", "lease=x"]);
        let out = inject_push_options(argv, &[PushOption::Lease("L".into())]);
        assert!(out.iter().any(|a| a == "lease=L"));
        assert_eq!(out.last().unwrap(), "lease=x");
    }

    #[test]
    fn does_not_inject_for_non_push_subcommands() {
        let argv = osargs(&["git", "fetch", "origin"]);
        let out = inject_push_options(argv.clone(), &[PushOption::Lease("L".into())]);
        assert_eq!(out, argv);
    }

    #[test]
    fn version_line_names_wrapper_and_git() {
        let line = graft_version_line(Ok(Path::new("/usr/bin/git")));
        assert!(line.contains("graft-git "));
        assert!(line.contains("/usr/bin/git"));
        let line = graft_version_line(Err("boom"));
        assert!(line.contains("unresolved"));
        assert!(line.contains("boom"));
    }

    // --- sibling `graft-real-git` resolution (shim downgrade fix) ----------

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, Ordering::SeqCst);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let base = std::env::temp_dir().join(format!(
                "graft-git-sib-{tag}-{}-{nanos}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&base).unwrap();
            TempDir(base)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_executable(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn path_var_for(dirs: &[&Path]) -> OsString {
        std::env::join_paths(dirs.iter().map(|p| p.to_path_buf())).unwrap()
    }

    #[test]
    fn sibling_next_to_argv0_beats_lower_precedence_path_git() {
        let tmp = TempDir::new("argv0");
        let shim_dir = tmp.path().join("shim");
        let path_dir = tmp.path().join("pathbin");
        std::fs::create_dir_all(&shim_dir).unwrap();
        std::fs::create_dir_all(&path_dir).unwrap();
        let sibling = shim_dir.join("graft-real-git");
        write_executable(&sibling);
        // A PATH git exists but is lower precedence than the argv0 sibling.
        write_executable(&path_dir.join("git"));

        let argv0 = shim_dir.join("git").into_os_string();
        let path_var = path_var_for(&[path_dir.as_path()]);

        let found = resolve_sibling_real_git(
            Some(Path::new(&argv0)),
            &[shim_dir.clone(), path_dir.clone()],
            None,
        )
        .expect("argv0 sibling must resolve");
        assert_eq!(found, sibling);

        let resolved = resolve_real_git_with(None, Some(argv0), path_var, None)
            .expect("resolution must succeed");
        assert_eq!(resolved, sibling);
    }

    #[test]
    fn graft_real_git_env_overrides_sibling_and_path() {
        let tmp = TempDir::new("envoverride");
        let shim_dir = tmp.path().join("shim");
        let path_dir = tmp.path().join("pathbin");
        std::fs::create_dir_all(&shim_dir).unwrap();
        std::fs::create_dir_all(&path_dir).unwrap();
        write_executable(&shim_dir.join("graft-real-git"));
        write_executable(&path_dir.join("git"));
        let env_git = tmp.path().join("env-git");
        write_executable(&env_git);

        let argv0 = shim_dir.join("git").into_os_string();
        let path_var = path_var_for(&[path_dir.as_path()]);
        let resolved = resolve_real_git_with(
            Some(env_git.clone().into_os_string()),
            Some(argv0),
            path_var,
            None,
        )
        .expect("env override must resolve");
        assert_eq!(resolved, env_git);
    }

    #[test]
    fn bare_argv0_finds_path_dir_whose_git_matches_self_by_inode() {
        let tmp = TempDir::new("pathmatch");
        let local_bin = tmp.path().join("localbin");
        let graft_bin = tmp.path().join("graftbin");
        std::fs::create_dir_all(&local_bin).unwrap();
        std::fs::create_dir_all(&graft_bin).unwrap();
        let self_exe = graft_bin.join("graft-git");
        write_executable(&self_exe);
        // `~/.local/bin/git` symlinks to the graft-git binary: same dev/ino.
        std::os::unix::fs::symlink(&self_exe, local_bin.join("git")).unwrap();
        let sibling = local_bin.join("graft-real-git");
        write_executable(&sibling);

        let found = resolve_sibling_real_git(
            Some(Path::new("git")),
            std::slice::from_ref(&local_bin),
            Some(&self_exe),
        )
        .expect("PATH-matched sibling must resolve");
        assert_eq!(found, sibling);

        // End-to-end through the precedence core with a bare argv[0].
        let path_var = path_var_for(&[local_bin.as_path()]);
        let resolved =
            resolve_real_git_with(None, Some(OsString::from("git")), path_var, Some(self_exe))
                .expect("resolution must succeed");
        assert_eq!(resolved, sibling);
    }

    #[test]
    fn current_exe_parent_sibling_is_final_fallback() {
        let tmp = TempDir::new("exeparent");
        let graft_bin = tmp.path().join("graftbin");
        let other_bin = tmp.path().join("otherbin");
        std::fs::create_dir_all(&graft_bin).unwrap();
        std::fs::create_dir_all(&other_bin).unwrap();
        let self_exe = graft_bin.join("graft-git");
        write_executable(&self_exe);
        let sibling = graft_bin.join("graft-real-git");
        write_executable(&sibling);
        write_executable(&other_bin.join("git"));

        let found = resolve_sibling_real_git(
            Some(Path::new("git")),
            std::slice::from_ref(&other_bin),
            Some(&self_exe),
        )
        .expect("current_exe sibling must resolve");
        assert_eq!(found, sibling);
    }

    #[test]
    fn rejects_directory_self_loop_and_non_executable_siblings() {
        let tmp = TempDir::new("reject");

        // A directory named graft-real-git is not usable.
        let dir_case = tmp.path().join("dir-case");
        std::fs::create_dir_all(dir_case.join("graft-real-git")).unwrap();
        assert!(
            resolve_sibling_real_git(Some(dir_case.join("git").as_path()), &[], None).is_none()
        );

        // A sibling that is the wrapper itself (hard link, same dev/ino) is
        // rejected to avoid a graft-git -> graft-git resolution loop.
        let loop_case = tmp.path().join("loop-case");
        std::fs::create_dir_all(&loop_case).unwrap();
        let self_exe = loop_case.join("graft-git");
        write_executable(&self_exe);
        std::fs::hard_link(&self_exe, loop_case.join("graft-real-git")).unwrap();
        assert!(
            resolve_sibling_real_git(Some(loop_case.join("git").as_path()), &[], Some(&self_exe))
                .is_none()
        );

        // A non-executable regular file is rejected.
        let mode_case = tmp.path().join("mode-case");
        std::fs::create_dir_all(&mode_case).unwrap();
        std::fs::write(mode_case.join("graft-real-git"), b"not executable").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            mode_case.join("graft-real-git"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(
            resolve_sibling_real_git(Some(mode_case.join("git").as_path()), &[], None).is_none()
        );
    }
}
