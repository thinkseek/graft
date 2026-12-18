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

use std::process::ExitCode;

fn main() -> ExitCode {
    let raw_argv: Vec<String> = std::env::args().skip(1).collect();
    // Seamless AI-agent drop-in: inside a cloned repo, `graft radar` (and other
    // repo-scoped reads) may omit `--repo`; infer owner/name from `origin`.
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
            print!("{}", outcome.text);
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

/// Append the `owner/name` inferred from the current git `origin` remote for
/// repo-scoped commands when the caller supplied neither `--repo` nor a
/// positional ref. An explicit positional ref (if any) remains first and wins.
fn infer_repo_from_origin(argv: &[String]) -> Vec<String> {
    let needs_repo = argv.iter().any(|a| a == "radar");
    if !needs_repo || explicit_repo_flag(argv) {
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
        return Some(format!("{owner}/{name}"));
    };
    let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    Some(format!("{}/{}", comps.first()?, comps.get(1)?))
}

#[cfg(test)]
mod inference_tests {
    use super::parse_origin_url;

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
}
