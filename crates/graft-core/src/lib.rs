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

pub mod federation;
pub mod model;
pub mod pattern;
pub mod policy;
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
    Change, DataPlaneNode, DataPlaneNodeStatus, OverlapConflict, RepoConfig, Timestamp,
    valid_segment,
};
pub use policy::{
    TrustedPolicy, analyze_blast, build_trusted_policy, evaluate_path_policy, parse_policy_file,
    scan_content,
};
pub use traits::{ControlPlaneClient, DataPlaneClient, RpcError};
pub use wire::{SpawnBundleIngestDPRequest, SpawnBundleIngestRequest, SpawnBundleIngestResponse};
