#![forbid(unsafe_code)]

//! `graft` — AI-native Git-compatible code platform CLI (Rust cutover).
//!
//! Pure-stdlib HTTP/1.1 client against `graftd`; no new dependencies beyond
//! `graft-core`, `serde` and `serde_json`.

mod args;
mod commands;
mod httpclient;
mod render;

#[cfg(test)]
mod test_support;

use std::io::Write as _;
use std::process::ExitCode;

fn main() -> ExitCode {
    let raw_argv: Vec<String> = std::env::args().skip(1).collect();
    // Seamless AI-agent drop-in: inside a cloned repo, repo-scoped commands may
    // omit `--repo`; infer owner/name from `origin`. `--repo` and `GRAFT_REPO`
    // take precedence and suppress the git probe.
    let argv = infer_repo_from_origin(&raw_argv);
    let environment = args::Env::from_process();

    let command = match args::parse(&argv, environment) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("error: {error}");
            eprintln!();
            eprint!("{}", args::usage());
            return ExitCode::from(2);
        }
    };

    if matches!(command, args::Command::Help) {
        print!("{}", args::usage());
        return ExitCode::SUCCESS;
    }
    if matches!(command, args::Command::Version) {
        println!("{}", graft_core::version_banner("graft"));
        return ExitCode::SUCCESS;
    }

    let global = command
        .global()
        .expect("every non-help command carries global options");
    let api = match commands::Api::new(global) {
        Ok(api) => api,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };

    match api.execute(&command) {
        Ok(outcome) => {
            if let Some(bytes) = outcome.raw {
                let stdout = std::io::stdout();
                let mut handle = stdout.lock();
                if handle.write_all(&bytes).is_err() {
                    return ExitCode::from(1);
                }
                let _ = handle.flush();
            } else {
                print!("{}", outcome.text);
            }
            if outcome.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(1)
        }
    }
}

/// Repo-scoped command families that can benefit from `origin` inference.
fn is_repo_scoped_invocation(argv: &[String]) -> bool {
    // Locate the top-level command token (global flags may precede it).
    let heads = [
        "repo", "lease", "check", "artifact", "events", "shadow", "peer", "radar", "scan", "train",
        "changes", "pulls", "change", "review", "approval", "land", "maintain",
    ];
    let Some(idx) = argv.iter().position(|a| heads.contains(&a.as_str())) else {
        return false;
    };
    let head = argv[idx].as_str();
    let sub = argv.get(idx + 1).map(String::as_str);
    match head {
        "radar" | "scan" | "train" | "changes" | "pulls" | "change" | "land" | "maintain" => true,
        "review" => matches!(sub, Some("approve" | "request-changes" | "comment")),
        "approval" => matches!(sub, Some("create")),
        "repo" => matches!(sub, Some("create" | "update" | "delete")),
        "lease" => matches!(
            sub,
            Some("claim" | "acquire" | "list" | "renew" | "release")
        ),
        "check" => matches!(sub, Some("record" | "list")),
        "artifact" => matches!(sub, Some("put" | "list" | "get")),
        "events" => matches!(sub, Some("watch")),
        "shadow" => matches!(sub, Some("sync" | "status" | "report")),
        "peer" => matches!(sub, Some("status" | "sync")),
        _ => false,
    }
}

/// Append the `owner/name` inferred from the current git `origin` remote for
/// repo-scoped commands when the caller supplied neither `--repo` nor
/// `GRAFT_REPO`. An explicit positional ref (if any) wins because the parser
/// selects the first `owner/name` positional.
fn infer_repo_from_origin(argv: &[String]) -> Vec<String> {
    if !is_repo_scoped_invocation(argv) {
        return argv.to_vec();
    }
    if explicit_repo_flag(argv) || std::env::var("GRAFT_REPO").is_ok_and(|v| !v.trim().is_empty()) {
        return argv.to_vec();
    }
    let Some(repo) = origin_repo_ref() else {
        return argv.to_vec();
    };
    let mut out = argv.to_vec();
    out.push(repo);
    out
}

fn explicit_repo_flag(argv: &[String]) -> bool {
    let mut iter = argv.iter();
    while let Some(a) = iter.next() {
        if a == "--repo" || a == "-repo" {
            return iter.next().is_some();
        }
        if a.starts_with("--repo=") || a.starts_with("-repo=") {
            return a.split_once('=').is_some_and(|(_, v)| !v.is_empty());
        }
    }
    false
}

/// Read `git remote get-url origin` in the current working directory.
fn origin_repo_ref() -> Option<String> {
    let output = std::process::Command::new("git")
        .args(["remote", "get-url", "origin"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_origin_url(String::from_utf8_lossy(&output.stdout).trim())
}

/// Extract `owner/name` from an HTTPS/SSH/scp-like/local origin URL.
///
/// Both inferred segments must pass [`graft_core::model::valid_segment`] and
/// must never start with `-`, so a hostile `origin` cannot inject CLI flags
/// such as `--repo=victim/repo` into the argument vector.
fn parse_origin_url(url: &str) -> Option<String> {
    let cleaned = url.strip_suffix(".git").unwrap_or(url);
    let path = if let Some(rest) = cleaned.strip_prefix("ssh://") {
        rest.find('/').map(|i| &rest[i + 1..])?
    } else if cleaned.contains("://") {
        let after = cleaned.split("://").nth(1)?;
        after.find('/').map(|i| &after[i + 1..])?
    } else if let Some((_, tail)) = cleaned.split_once(':') {
        tail
    } else {
        let comps: Vec<&str> = cleaned.split('/').filter(|s| !s.is_empty()).collect();
        let name = comps.last()?;
        let owner = comps.get(comps.len().checked_sub(2)?)?;
        return origin_repo_pair(owner, name);
    };
    let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    origin_repo_pair(comps.first()?, comps.get(1)?)
}

fn origin_repo_pair(owner: &str, name: &str) -> Option<String> {
    let valid = |seg: &str| {
        graft_core::model::valid_segment(seg) && !seg.starts_with('-') && !seg.contains('=')
    };
    if !valid(owner) || !valid(name) {
        return None;
    }
    Some(format!("{owner}/{name}"))
}

#[cfg(test)]
mod inference_tests {
    use super::{is_repo_scoped_invocation, parse_origin_url};

    #[test]
    fn rejects_flag_injection_from_origin_segments() {
        for bad in [
            "https://example.invalid/--repo=victim/repo.git",
            "https://example.invalid/--upload-pack=sh/repo.git",
            "git@example.invalid:--repo=victim/repo.git",
            "ssh://git@example.invalid/-owner/repo.git",
            "https://example.invalid/owner/--flag=.git",
            "https://example.invalid/../repo.git",
            "https://example.invalid/owner/repo name.git",
        ] {
            assert_eq!(
                parse_origin_url(bad),
                None,
                "bad origin must be rejected: {bad}"
            );
        }
    }

    #[test]
    fn parses_common_origin_forms() {
        assert_eq!(
            parse_origin_url("https://github.com/nwverse/graft.git").as_deref(),
            Some("nwverse/graft")
        );
        assert_eq!(
            parse_origin_url("git@github.com:nwverse/graft").as_deref(),
            Some("nwverse/graft")
        );
        assert_eq!(
            parse_origin_url("ssh://git@github.com/nwverse/graft.git").as_deref(),
            Some("nwverse/graft")
        );
        assert_eq!(
            parse_origin_url("/data01/repos/ai/dropin.git").as_deref(),
            Some("ai/dropin")
        );
        assert_eq!(parse_origin_url("not-a-url"), None);
    }

    #[test]
    fn peer_subcommands_participate_in_origin_inference() {
        for cmd in [
            &["peer", "status"][..],
            &["peer", "sync"],
            &["review", "approve", "1"],
            &["review", "request-changes", "1"],
            &["review", "comment", "1"],
            &["approval", "create"],
        ] {
            let argv: Vec<String> = cmd.iter().map(|s| (*s).to_owned()).collect();
            assert!(is_repo_scoped_invocation(&argv), "{cmd:?}");
        }
    }
}
