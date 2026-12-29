//! `graft-cp`: the production Rust Control Plane library for `nwverse/graft`.
//!
//! Architectural redline: this crate depends only on `graft-core` and the
//! declared serde/crypto crates. It never depends on `graft-dp`, never invokes
//! `git`, and performs every Git/ODB/CAS operation through
//! [`graft_core::traits::DataPlaneClient`]. The sole subprocess it may spawn
//! is `gh api -i` for GitHub Shadow Sync.

#![forbid(unsafe_code)]

pub mod auth;
pub mod compat;
pub mod controlplane;
pub mod error;
pub mod federation;
pub mod github;
pub mod http;
mod http_cache;
pub mod nodes;
pub mod store;
pub mod timex;
pub mod webhook;

pub use auth::{
    DEV_OPEN_ROLE, HttpAuth, TokenRegistry, constant_time_eq_digest, generate_raw_token,
    hash_token, parse_authorization, repo_scope_allows, try_generate_raw_token,
};
pub use controlplane::{
    ControlPlane, FetchAllKept, GitHubApiMode, LoopHandle, ShadowSyncOptions,
    start_maintenance_loop, start_shadow_loop,
};
pub use error::{CpError, CpResult};
pub use http::{
    BoundServer, FallbackHandler, RawHttpHead, RawHttpRequest, StreamFallbackHandler, serve,
    serve_with_tls_and_stream,
};
pub use nodes::{DataPlaneRouter, DpClientFactory, NodeRegistry};
pub use store::{RepoState, Store};
