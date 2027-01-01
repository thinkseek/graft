//! Closed error sum type shared by the Control Plane modules.
//!
//! The crate may only depend on `graft-core` plus the four serde/crypto crates
//! declared in `Cargo.toml`, so this implements [`std::error::Error`] by hand
//! instead of pulling in `thiserror` directly.

use std::fmt;

use graft_core::federation::{FedError, FencingVerdict};
use graft_core::model::Lease;
use graft_core::traits::RpcError;

/// Every failure a Control Plane operation can surface to the HTTP layer or
/// to the [`graft_core::ControlPlaneClient`] trait implementation.
#[derive(Debug)]
pub enum CpError {
    /// The requested repo / change / lease does not exist.
    NotFound(String),
    /// The resource already exists (repo create).
    AlreadyExists(String),
    /// A lease scope overlaps a lease held by a different principal.
    /// The contained lease is the conflicting holder, used by HTTP 409 bodies.
    /// Boxed to keep the error sum small (`result_large_err`).
    LeaseConflict(Box<Lease>),
    /// Caller supplied an invalid argument.
    Invalid(String),
    /// A fail-closed concurrency/provenance conflict (digest, base, or
    /// attestation state no longer matches the live repository). Maps to 409.
    Conflict(String),
    /// Caller is authenticated but not allowed to touch this resource
    /// (e.g. renewing another principal's lease). Maps to 403.
    Forbidden(String),
    /// An exact `(base_oid, head_oid, policy_hash)` proof precondition is not
    /// satisfied (missing/stale/failing required checks, #32/#25). Maps to 412.
    PreconditionFailed(String),
    /// Local CP state storage (filesystem) failure.
    Storage(String),
    /// On-disk state is present but cannot be decoded.
    Corrupt(String),
    /// A Data Plane RPC failed.
    Rpc(RpcError),
    /// A federation / signature / quorum / fencing failure.
    Federation(FedError),
    /// An upstream (GitHub) fetch failed.
    Upstream(String),
    /// A spawn-bundle fencing token was rejected; carries the exact verdict
    /// for the HTTP 409 body.
    FencingRejected {
        verdict: FencingVerdict,
        message: String,
    },
    /// A Data Plane node is unknown or not accepting new repositories
    /// (draining/unhealthy) (#17). Maps to HTTP 409.
    NodeUnavailable(String),
}

impl CpError {
    /// Build a not-found error with a stable message.
    #[must_use]
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::NotFound(msg.into())
    }

    /// Build an invalid-argument error.
    #[must_use]
    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::Invalid(msg.into())
    }

    /// Build a fail-closed conflict error (HTTP 409).
    #[must_use]
    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::Conflict(msg.into())
    }

    /// Build a storage error.
    #[must_use]
    pub fn storage(msg: impl Into<String>) -> Self {
        Self::Storage(msg.into())
    }

    /// Best-effort HTTP status classification used by the JSON server.
    #[must_use]
    pub fn http_status(&self) -> u16 {
        match self {
            Self::NotFound(_) => 404,
            Self::AlreadyExists(_) | Self::LeaseConflict(_) => 409,
            Self::Invalid(_) | Self::Corrupt(_) => 400,
            Self::Conflict(_) => 409,
            Self::Forbidden(_) => 403,
            Self::PreconditionFailed(_) => 412,
            Self::Upstream(_) => 502,
            Self::FencingRejected { .. } => 409,
            Self::NodeUnavailable(_) => 409,
            Self::Federation(FedError::InvalidSignature(_))
            | Self::Federation(FedError::UnauthorizedSigner)
            | Self::Federation(FedError::InsufficientQuorum) => 403,
            Self::Federation(_) => 400,
            Self::Rpc(RpcError::NotFound(_)) => 404,
            Self::Rpc(RpcError::Conflict(_) | RpcError::StaleEpoch(_)) => 409,
            Self::Rpc(RpcError::Forbidden(_)) => 403,
            Self::Rpc(RpcError::BadRequest(_)) => 400,
            Self::Rpc(RpcError::BadGateway(_)) => 502,
            Self::Rpc(RpcError::Internal(_)) => 500,
            Self::Storage(_) => 500,
        }
    }

    /// True when the error is a cryptographic authorization failure that maps
    /// to HTTP 403 rather than the default 400.
    #[must_use]
    pub fn is_forbidden(&self) -> bool {
        matches!(
            self,
            Self::Federation(FedError::InvalidSignature(_))
                | Self::Federation(FedError::UnauthorizedSigner)
                | Self::Federation(FedError::InsufficientQuorum)
        )
    }

    /// The fencing verdict carried by a spawn-bundle rejection, if any.
    #[must_use]
    pub fn fencing_verdict(&self) -> Option<&FencingVerdict> {
        match self {
            Self::FencingRejected { verdict, .. } => Some(verdict),
            _ => None,
        }
    }

    /// Convert into the CP/DP boundary error sum for the trait impl.
    #[must_use]
    pub fn to_rpc(&self) -> RpcError {
        match self {
            Self::NotFound(m) => RpcError::NotFound(m.clone()),
            Self::AlreadyExists(m) => RpcError::Conflict(m.clone()),
            Self::LeaseConflict(l) => RpcError::Conflict(format!(
                "lease conflict {}:{} held by {}",
                l.scope_kind.as_str(),
                l.scope_value,
                l.holder.login
            )),
            Self::Invalid(m) => RpcError::BadRequest(m.clone()),
            Self::Conflict(m) => RpcError::Conflict(m.clone()),
            Self::Forbidden(m) => RpcError::Forbidden(m.clone()),
            Self::PreconditionFailed(m) => RpcError::Conflict(m.clone()),
            Self::Corrupt(m) | Self::Storage(m) => RpcError::Internal(m.clone()),
            Self::Upstream(m) => RpcError::BadGateway(m.clone()),
            Self::FencingRejected { message, .. } => RpcError::Conflict(message.clone()),
            Self::NodeUnavailable(m) => RpcError::Conflict(m.clone()),
            Self::Rpc(e) => clone_rpc(e),
            Self::Federation(e) => RpcError::Forbidden(e.to_string()),
        }
    }
}

fn clone_rpc(e: &RpcError) -> RpcError {
    match e {
        RpcError::NotFound(m) => RpcError::NotFound(m.clone()),
        RpcError::StaleEpoch(m) => RpcError::StaleEpoch(m.clone()),
        RpcError::Forbidden(m) => RpcError::Forbidden(m.clone()),
        RpcError::Conflict(m) => RpcError::Conflict(m.clone()),
        RpcError::BadRequest(m) => RpcError::BadRequest(m.clone()),
        RpcError::BadGateway(m) => RpcError::BadGateway(m.clone()),
        RpcError::Internal(m) => RpcError::Internal(m.clone()),
    }
}

impl fmt::Display for CpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::AlreadyExists(m) => write!(f, "already exists: {m}"),
            Self::LeaseConflict(l) => write!(
                f,
                "lease conflict: {}:{} held by {}",
                l.scope_kind.as_str(),
                l.scope_value,
                l.holder.login
            ),
            Self::Invalid(m) => write!(f, "invalid request: {m}"),
            Self::Conflict(m) => write!(f, "conflict: {m}"),
            Self::Forbidden(m) => write!(f, "forbidden: {m}"),
            Self::PreconditionFailed(m) => write!(f, "precondition failed: {m}"),
            Self::Storage(m) => write!(f, "storage error: {m}"),
            Self::Corrupt(m) => write!(f, "corrupt state: {m}"),
            Self::Rpc(e) => write!(f, "{e}"),
            Self::Federation(e) => write!(f, "{e}"),
            Self::Upstream(m) => write!(f, "upstream error: {m}"),
            Self::FencingRejected { message, .. } => write!(f, "{message}"),
            Self::NodeUnavailable(m) => write!(f, "data plane node unavailable: {m}"),
        }
    }
}

impl std::error::Error for CpError {}

impl From<RpcError> for CpError {
    fn from(value: RpcError) -> Self {
        Self::Rpc(value)
    }
}

impl From<FedError> for CpError {
    fn from(value: FedError) -> Self {
        Self::Federation(value)
    }
}

impl From<std::io::Error> for CpError {
    fn from(value: std::io::Error) -> Self {
        Self::Storage(value.to_string())
    }
}

impl From<serde_json::Error> for CpError {
    fn from(value: serde_json::Error) -> Self {
        Self::Corrupt(value.to_string())
    }
}

/// Crate-wide result alias.
pub type CpResult<T> = Result<T, CpError>;
