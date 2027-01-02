//! `graft-core`: Rust feasibility/porting spike for the `nwverse/graft`
//! control-plane/data-plane core.
//!
//! Modules:
//! - [`model`]  — closed ADTs + domain structs (`internal/model`).
//! - [`policy`] — `.graft/policy.json`, globs, blast radius, policy hash.
//! - [`federation`] — Ed25519 COB / fencing / quorum / state digest.
//! - [`wire`]   — CP/DP RPC and spawn-bundle wire types.
//!
//! The crate forbids `unsafe` code at the language level; Ed25519 is provided
//! by the audited `ring` crate (which contains its own internals).

#![forbid(unsafe_code)]

const fn non_empty_or(opt: Option<&'static str>, fallback: &'static str) -> &'static str {
    match opt {
        Some(v) if !v.is_empty() => v,
        _ => fallback,
    }
}

/// Semantic version embedded at build time (`GRAFT_BUILD_VERSION` or the
/// crate version). Single source of truth for every Graft binary.
pub const BUILD_VERSION: &str = non_empty_or(
    option_env!("GRAFT_BUILD_VERSION"),
    env!("CARGO_PKG_VERSION"),
);
/// Short (12-char) commit SHA embedded at build time (`GRAFT_BUILD_SHA`,
/// falling back to `unknown` when built outside release scripts).
pub const BUILD_GIT_SHA: &str = non_empty_or(option_env!("GRAFT_BUILD_SHA"), "unknown");

/// One-line version banner shared by `graft`, `graftd`, and the `--graft-version`
/// introspection flag of `graft-git`, e.g. `graft 0.1.0 (327576566b97)`.
#[must_use]
pub fn version_banner(bin: &str) -> String {
    format!("{bin} {BUILD_VERSION} ({BUILD_GIT_SHA})")
}

pub mod federation;
pub mod http_body;
pub mod mechanical;
pub mod model;
pub mod pattern;
pub mod policy;
pub mod process;
/// Cairn-verified zero-unsafe push RBAC / change-ID / protected-path kernel
/// (`spec/cairn/push_rbac.ca`, `spec/cairn/push_rbac.proof.json`).
#[rustfmt::skip]
pub mod push_rbac_verified;
/// Cairn-verified zero-unsafe peer reconcile, main-drift, scan-outcome, and
/// attestation-gate kernels (`spec/cairn/reconcile_and_gates.ca`,
/// `spec/cairn/reconcile_and_gates.proof.json`).
#[rustfmt::skip]
pub mod reconcile_gates_verified;
pub mod text;
pub mod tls;
pub mod traits;
pub mod wire;

/// Re-exported Rustls so downstream crates name `ServerConfig` without
/// declaring a second TLS dependency (single dependency closure).
pub use rustls;

pub use federation::{
    DelegatesConfig, FedError, FencingToken, FencingVerdict, KeyPair, QuorumCert, SignedCOB,
    parse_delegates_config, state_digest, verify_cob, verify_cob_authorized, verify_quorum_cert,
};
pub use model::{
    Change, DataPlaneNode, DataPlaneNodeStatus, OverlapConflict, RepoConfig, RepoPatch, Timestamp,
    valid_segment, validate_repo_mode_transition,
};
pub use policy::{
    TrustedPolicy, analyze_blast, build_trusted_policy, evaluate_path_policy, parse_policy_file,
    parse_policy_file_strict, scan_content,
};
pub use traits::{ControlPlaneClient, DataPlaneClient, RpcError};
pub use wire::{
    SpawnBundleIngestDPRequest, SpawnBundleIngestRequest, SpawnBundleIngestResponse,
    SpawnQuarantinePolicy,
};
