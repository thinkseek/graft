//! `graft-dp`: the Graft data-plane library — Git bare-ODB execution, Smart
//! HTTP v2 ingress/egress, quarantine scanning, shadow fetches, federation
//! COB storage, CAS artifacts, hooks and the internal JSON-RPC surface.
//!
//! The crate forbids `unsafe` code at the language level and depends only on
//! the audited `graft-core` types plus `serde`/`serde_json`/`sha2`/`base64`/
//! `flate2`.

#![forbid(unsafe_code)]

pub mod dataplane;
pub mod gitexec;
pub mod hooks;
pub mod httpc;
pub mod httpdcompat;
pub mod httpmod;
pub mod lfs;
pub(crate) mod read_cache;
pub mod reply;
pub mod rpc;
pub mod ssh;
