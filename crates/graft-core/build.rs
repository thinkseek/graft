//! Build-time version + commit-SHA embedding for every Graft binary.
//!
//! The values are exposed as `graft_core::BUILD_VERSION` /
//! `graft_core::BUILD_GIT_SHA` so `graftd`, `graft`, and `graft-git` report one
//! shared truth. The SHA is resolved from `GRAFT_BUILD_SHA`, then the git
//! index at build time, then `unknown`; no network access is performed.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=GRAFT_BUILD_VERSION");
    println!("cargo:rerun-if-env-changed=GRAFT_BUILD_SHA");
    // Rebuild when the checked-out HEAD or its pointed ref moves (commit/pull),
    // while keeping incremental builds fast for ordinary source edits.
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    if let Ok(head) = std::fs::read_to_string("../../.git/HEAD")
        && let Some(symref) = head.trim().strip_prefix("ref: ")
    {
        println!("cargo:rerun-if-changed=../../.git/{symref}");
    }

    let version = std::env::var("GRAFT_BUILD_VERSION")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    println!("cargo:rustc-env=GRAFT_BUILD_VERSION={version}");

    let sha = std::env::var("GRAFT_BUILD_SHA")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(git_short_sha)
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=GRAFT_BUILD_SHA={sha}");
}

fn git_short_sha() -> Option<String> {
    let output = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if sha.is_empty() { None } else { Some(sha) }
}
