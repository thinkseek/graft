//! Zero-unsafe Ed25519 federation primitives.
//!
//! Faithful Rust port of `internal/federation/federation.go`, with the
//! `NodeAuthority` / `FencingToken` / `FencingVerdict` contract kept 1:1 with
//! `thinkseek/spawn/crates/spawn-core/src/authority.rs`.
//!
//! Signing uses `ring` (RFC 8032 Ed25519). There is no `unsafe` code in this
//! crate; the seed is held in a `zeroize::Zeroizing` buffer.

use std::collections::{BTreeMap, HashSet};

use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as RingKeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::model::Timestamp;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Federation / verification error. Mirrors the Go sentinel errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FedError {
    #[error("invalid ed25519 signature: {0}")]
    InvalidSignature(String),
    #[error("signer not authorized in .graft/delegates.json")]
    UnauthorizedSigner,
    #[error("quorum threshold not met")]
    InsufficientQuorum,
    #[error("invalid delegates configuration: {0}")]
    InvalidDelegates(String),
    #[error("invalid fencing token")]
    InvalidFencingToken,
}

// ---------------------------------------------------------------------------
// Hex helpers
// ---------------------------------------------------------------------------

/// Lowercase hex encoding.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Hex decoding accepting upper/lower case; mirrors `hex.DecodeString`.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, FedError> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err(FedError::InvalidSignature("odd-length hex".into()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_val(c: u8) -> Result<u8, FedError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(FedError::InvalidSignature("non-hex byte".into())),
    }
}

/// `ed25519:` + first 8 bytes of `sha256(lower(trim(pub_hex)))` as hex.
#[must_use]
pub fn fingerprint_hex(pub_hex: &str) -> String {
    let norm = pub_hex.trim().to_lowercase();
    let digest = Sha256::digest(norm.as_bytes());
    format!("ed25519:{}", hex_encode(&digest[..8]))
}

// ---------------------------------------------------------------------------
// KeyPair
// ---------------------------------------------------------------------------

/// An Ed25519 identity. The 32-byte seed is zeroized on drop.
#[derive(Clone)]
pub struct KeyPair {
    public: [u8; 32],
    seed: Zeroizing<[u8; 32]>,
}

impl KeyPair {
    /// Build a key pair from a 32-byte seed (RFC 8032).
    pub fn from_seed(seed: [u8; 32]) -> Result<Self, FedError> {
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed)
            .map_err(|_| FedError::InvalidSignature("invalid ed25519 seed".into()))?;
        let public: [u8; 32] = kp
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| FedError::InvalidSignature("bad public key length".into()))?;
        Ok(Self {
            public,
            seed: Zeroizing::new(seed),
        })
    }

    /// Build from a 64-char hex seed.
    pub fn from_seed_hex(hex: &str) -> Result<Self, FedError> {
        let raw = hex_decode(hex)?;
        let seed: [u8; 32] = raw
            .try_into()
            .map_err(|_| FedError::InvalidSignature("seed must be 32 bytes".into()))?;
        Self::from_seed(seed)
    }

    /// Generate a fresh identity using ring's OS-backed RNG.
    pub fn generate() -> Result<Self, FedError> {
        use ring::rand::SecureRandom;
        let rng = ring::rand::SystemRandom::new();
        let mut seed = [0u8; 32];
        rng.fill(&mut seed)
            .map_err(|_| FedError::InvalidSignature("rng failure".into()))?;
        Self::from_seed(seed)
    }

    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public
    }

    #[must_use]
    pub fn pub_key_hex(&self) -> String {
        hex_encode(&self.public)
    }

    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint_hex(&self.pub_key_hex())
    }

    /// Sign a message and return the raw 64-byte signature.
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let kp = Ed25519KeyPair::from_seed_unchecked(&self.seed[..])
            .expect("stored seed is exactly 32 bytes");
        let sig = kp.sign(msg);
        let mut out = [0u8; 64];
        out.copy_from_slice(sig.as_ref());
        out
    }

    #[must_use]
    pub fn sign_hex(&self, msg: &[u8]) -> String {
        hex_encode(&self.sign(msg))
    }
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field("public", &self.pub_key_hex())
            .finish_non_exhaustive()
    }
}

/// Verify an Ed25519 hex signature against a hex public key.
pub fn verify_hex(pub_hex: &str, msg: &[u8], sig_hex: &str) -> Result<(), FedError> {
    let pub_bytes = hex_decode(pub_hex)?;
    if pub_bytes.len() != 32 {
        return Err(FedError::InvalidSignature("malformed public key".into()));
    }
    let sig = hex_decode(sig_hex)?;
    if sig.len() != 64 {
        return Err(FedError::InvalidSignature("malformed signature".into()));
    }
    UnparsedPublicKey::new(&ED25519, pub_bytes)
        .verify(msg, &sig)
        .map_err(|_| FedError::InvalidSignature("signature verification failed".into()))
}

// ---------------------------------------------------------------------------
// Fencing authority (1:1 with spawn-core authority.rs)
// ---------------------------------------------------------------------------

/// A node and one incarnation of its execution service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAuthority {
    pub node_id: String,
    pub boot_id: String,
}

impl NodeAuthority {
    /// Reject missing or ambiguous identities.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        valid_id(&self.node_id) && valid_id(&self.boot_id)
    }
}

/// The exact grant a report must name within its execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FencingToken {
    pub node_id: String,
    pub boot_id: String,
    pub lease_epoch: u64,
}

impl FencingToken {
    #[must_use]
    pub fn holder(&self) -> NodeAuthority {
        NodeAuthority {
            node_id: self.node_id.clone(),
            boot_id: self.boot_id.clone(),
        }
    }

    /// Compare node first, then incarnation, then generation.
    #[must_use]
    pub fn judge(&self, reported: &FencingToken) -> FencingVerdict {
        if !self.holder().is_valid() || self.node_id != reported.node_id {
            return FencingVerdict::NodeMismatch {
                holder_node_id: self.node_id.clone(),
                reported_node_id: reported.node_id.clone(),
            };
        }
        if self.boot_id != reported.boot_id {
            return FencingVerdict::StaleBoot {
                current_boot_id: self.boot_id.clone(),
                reported_boot_id: reported.boot_id.clone(),
            };
        }
        if self.lease_epoch != reported.lease_epoch {
            return FencingVerdict::StaleEpoch {
                current_epoch: self.lease_epoch,
                reported_epoch: reported.lease_epoch,
            };
        }
        FencingVerdict::Accepted {}
    }

    /// Alias matching `spawn-core::FencingToken::verdict`.
    #[must_use]
    pub fn verdict(&self, reported: &FencingToken) -> FencingVerdict {
        self.judge(reported)
    }
}

/// Closed verdict ADT, internally tagged exactly like spawn-core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FencingVerdict {
    /// The report names the current grant.
    Accepted {},
    /// The report names another generation.
    StaleEpoch {
        current_epoch: u64,
        reported_epoch: u64,
    },
    /// The node has restarted.
    StaleBoot {
        current_boot_id: String,
        reported_boot_id: String,
    },
    /// A different node holds the grant.
    NodeMismatch {
        holder_node_id: String,
        reported_node_id: String,
    },
}

fn valid_id(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    s.chars().all(|c| (c as u32) > 0x20 && c as u32 != 0x7f)
}

// ---------------------------------------------------------------------------
// Delegates configuration
// ---------------------------------------------------------------------------

/// One trusted Ed25519 authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delegate {
    pub id: String,
    pub pub_key: String,
    pub roles: Vec<String>,
}

/// Repository-anchored cryptographic trust root (`.graft/delegates.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatesConfig {
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    pub quorum: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sequencer_pub_key: String,
    #[serde(default)]
    pub delegates: Vec<Delegate>,
}

/// Parse and validate `.graft/delegates.json`. Mirrors
/// `federation.ParseDelegatesConfig` (including `DisallowUnknownFields`).
pub fn parse_delegates_config(raw: &str) -> Result<DelegatesConfig, FedError> {
    let mut cfg: DelegatesConfig =
        serde_json::from_str(raw).map_err(|e| FedError::InvalidDelegates(format!("{e}")))?;
    if cfg.version == 0 {
        cfg.version = 1;
    }
    if cfg.quorum <= 0 || cfg.quorum > cfg.delegates.len() as i64 {
        return Err(FedError::InvalidDelegates(format!(
            "invalid quorum {} for {} delegates",
            cfg.quorum,
            cfg.delegates.len()
        )));
    }
    let mut seen = HashSet::new();
    for d in &mut cfg.delegates {
        let pk = d.pub_key.trim().to_lowercase();
        let decoded = hex_decode(&pk);
        if decoded.is_err() || pk.len() != 64 {
            return Err(FedError::InvalidDelegates(format!(
                "delegate {:?} invalid pub_key",
                d.id
            )));
        }
        if !seen.insert(pk.clone()) {
            return Err(FedError::InvalidDelegates(
                "duplicate delegate pub_key".into(),
            ));
        }
        d.pub_key = pk;
    }
    cfg.sequencer_pub_key = cfg.sequencer_pub_key.trim().to_lowercase();
    Ok(cfg)
}

impl DelegatesConfig {
    /// Whether `pub_hex` is a delegate holding `role`; the broad `delegate`
    /// role grants every role, matching Go's `HasRole`.
    #[must_use]
    pub fn has_role(&self, pub_hex: &str, role: &str) -> bool {
        let target = pub_hex.trim().to_lowercase();
        for d in &self.delegates {
            if d.pub_key.trim().to_lowercase() != target {
                continue;
            }
            if role.is_empty() {
                return true;
            }
            for r in &d.roles {
                if r == role || r == "delegate" {
                    return true;
                }
            }
        }
        false
    }
}

// ---------------------------------------------------------------------------
// Quorum certificate
// ---------------------------------------------------------------------------

/// Authorizes a new per-repo sequencer term via >= quorum signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumCert {
    pub repo: String,
    pub term: u64,
    pub node_id: String,
    pub boot_id: String,
    pub leader_pub_key: String,
    pub issued_at: Timestamp,
    #[serde(default)]
    pub signatures: BTreeMap<String, String>,
}

impl QuorumCert {
    /// Exact canonical signing bytes.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let leader = self.leader_pub_key.trim().to_lowercase();
        let canon = format!(
            "graft:quorum-cert:v1|{}|{}|{}|{}|{}|{}",
            self.repo,
            self.term,
            self.node_id,
            self.boot_id,
            leader,
            self.issued_at.to_rfc3339_nano_utc()
        );
        canon.into_bytes()
    }

    /// Add this key's signature.
    pub fn sign(&mut self, kp: &KeyPair) {
        self.leader_pub_key = self.leader_pub_key.trim().to_lowercase();
        let msg = self.signing_bytes();
        let sig = kp.sign_hex(&msg);
        self.signatures.insert(kp.pub_key_hex(), sig);
    }

    /// Threshold verification against the trusted delegates config.
    pub fn verify(&self, cfg: &DelegatesConfig) -> Result<(), FedError> {
        if self.term == 0 || !valid_id(&self.node_id) || !valid_id(&self.boot_id) {
            return Err(FedError::InvalidFencingToken);
        }
        if !cfg.has_role(&self.leader_pub_key, "sequencer") {
            return Err(FedError::UnauthorizedSigner);
        }
        let msg = self.signing_bytes();
        let mut seen = HashSet::new();
        let mut valid_count = 0i64;
        for (pub_key, sig) in &self.signatures {
            let norm = pub_key.trim().to_lowercase();
            if seen.contains(&norm) || !cfg.has_role(&norm, "delegate") {
                continue;
            }
            if verify_hex(&norm, &msg, sig).is_ok() {
                seen.insert(norm);
                valid_count += 1;
            }
        }
        if valid_count < cfg.quorum {
            return Err(FedError::InsufficientQuorum);
        }
        Ok(())
    }
}

/// Free-function parity wrapper for [`QuorumCert::verify`].
pub fn verify_quorum_cert(cfg: &DelegatesConfig, q: &QuorumCert) -> Result<(), FedError> {
    q.verify(cfg)
}

// ---------------------------------------------------------------------------
// Signed Collaborative Object
// ---------------------------------------------------------------------------

/// Closed COB kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum COBKind {
    #[serde(rename = "change")]
    Change,
    #[serde(rename = "review")]
    Review,
    #[serde(rename = "attestation")]
    Attestation,
    #[serde(rename = "quorum_cert")]
    QuorumCert,
}

impl COBKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Change => "change",
            Self::Review => "review",
            Self::Attestation => "attestation",
            Self::QuorumCert => "quorum_cert",
        }
    }

    #[must_use]
    pub fn is_valid(self) -> bool {
        true
    }
}

/// A deterministic, self-verifying collaborative metadata object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedCOB {
    pub version: i64,
    pub kind: COBKind,
    pub repo: String,
    pub id: String,
    pub seq: u64,
    pub author_pub_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub author_id: String,
    pub timestamp: Timestamp,
    #[serde(default)]
    pub payload: serde_json::Value,
    pub signature: String,
}

impl SignedCOB {
    /// Git ref name `refs/graft/cob/<kind>/<id>`.
    #[must_use]
    pub fn ref_name(&self) -> String {
        format!("refs/graft/cob/{}/{}", self.kind.as_str(), self.id)
    }

    /// Canonical (key-sorted, Go-HTML-escaped) payload bytes.
    #[must_use]
    pub fn canonical_payload(&self) -> Vec<u8> {
        canonical_json_value(&self.payload)
    }

    /// Exact `graft:cob:v1|...` signing string bytes.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let norm_payload = self.canonical_payload();
        let payload_hash = hex_encode(&Sha256::digest(&norm_payload));
        let author = self.author_pub_key.trim().to_lowercase();
        let canon = format!(
            "graft:cob:v1|{}|{}|{}|{}|{}|{}|{}|{}",
            self.version,
            self.kind.as_str(),
            self.repo,
            self.id,
            self.seq,
            author,
            self.timestamp.to_rfc3339_nano_utc(),
            payload_hash
        );
        canon.into_bytes()
    }

    /// Sign this COB with `kp`, filling version/timestamp/author defaults.
    pub fn sign(&mut self, kp: &KeyPair) -> Result<(), FedError> {
        if self.version == 0 {
            self.version = 1;
        }
        if self.timestamp.is_zero() {
            self.timestamp = Timestamp::now_utc();
        }
        self.author_pub_key = kp.pub_key_hex();
        let msg = self.signing_bytes();
        self.signature = kp.sign_hex(&msg);
        Ok(())
    }

    /// Verify metadata + Ed25519 signature.
    pub fn verify(&self) -> Result<(), FedError> {
        if !self.kind.is_valid() || !valid_id(&self.id) || self.repo.is_empty() {
            return Err(FedError::InvalidSignature("invalid COB metadata".into()));
        }
        let msg = self.signing_bytes();
        verify_hex(&self.author_pub_key, &msg, &self.signature)
    }

    /// Verify signature plus delegate role authorization.
    pub fn verify_authorized(
        &self,
        cfg: &DelegatesConfig,
        required_role: &str,
    ) -> Result<(), FedError> {
        self.verify()?;
        if !cfg.has_role(&self.author_pub_key, required_role) {
            return Err(FedError::UnauthorizedSigner);
        }
        Ok(())
    }
}

/// Free-function parity wrappers.
pub fn sign_cob(c: &mut SignedCOB, kp: &KeyPair) -> Result<(), FedError> {
    c.sign(kp)
}

pub fn verify_cob(c: &SignedCOB) -> Result<(), FedError> {
    c.verify()
}

pub fn verify_cob_authorized(
    cfg: &DelegatesConfig,
    c: &SignedCOB,
    required_role: &str,
) -> Result<(), FedError> {
    c.verify_authorized(cfg, required_role)
}

// ---------------------------------------------------------------------------
// Deterministic state digest
// ---------------------------------------------------------------------------

/// SHA-256 fingerprint of sorted COB identities + signatures.
#[must_use]
pub fn state_digest(cobs: &[SignedCOB]) -> String {
    let mut order: Vec<usize> = (0..cobs.len()).collect();
    order.sort_by(|&i, &j| {
        let a = &cobs[i];
        let b = &cobs[j];
        a.kind
            .as_str()
            .cmp(b.kind.as_str())
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.seq.cmp(&b.seq))
    });
    let mut h = Sha256::new();
    for i in order {
        let c = &cobs[i];
        h.update(c.signing_bytes());
        h.update(format!("|{}\n", c.signature.to_lowercase()));
    }
    hex_encode(&h.finalize())
}

// ---------------------------------------------------------------------------
// Canonical JSON (Go encoding/json compatible)
// ---------------------------------------------------------------------------

/// Recursively sorted-key compact JSON with Go's HTML/control escaping.
#[must_use]
pub fn canonical_json_value(v: &serde_json::Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &serde_json::Value, out: &mut Vec<u8>) {
    use serde_json::Value;
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(s) => write_go_json_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(item, out);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push(b'{');
            for (i, (key, val)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_go_json_string(key, out);
                out.push(b':');
                write_canonical(val, out);
            }
            out.push(b'}');
        }
    }
}

/// Encode one JSON string (including surrounding quotes) with Go-compatible
/// escaping. Exposed for the policy-hash preimage builder.
#[must_use]
pub fn go_json_string(s: &str) -> String {
    let mut out = Vec::new();
    write_go_json_string(s, &mut out);
    String::from_utf8(out).expect("quoter emits UTF-8")
}

/// Encode a string exactly like Go's `encoding/json` (HTML escaping on).
fn write_go_json_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\u{0c}' => out.extend_from_slice(b"\\f"),
            '<' => out.extend_from_slice(b"\\u003c"),
            '>' => out.extend_from_slice(b"\\u003e"),
            '&' => out.extend_from_slice(b"\\u0026"),
            '\u{2028}' => out.extend_from_slice(b"\\u2028"),
            '\u{2029}' => out.extend_from_slice(b"\\u2029"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

// ---------------------------------------------------------------------------
// Tests — including byte-for-byte Go golden vectors from /tmp/graft-govec
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Golden vectors produced by the REAL Go reference packages
    // (/tmp/graft-govec/cmd/gen, verbatim copies of internal/{model,policy,
    // federation}). Regenerate with the Go harness if the reference changes.
    const SEED1: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const PUB1: &str = "3ccd241cffc9b3618044b97d036d8614593d8b017c340f1dee8773385517654b";
    const PUB2: &str = "2e4e83fdb2d88f88c5f03e663c39ea3f9c7536312b62a2b09a95712dccf11a40";
    const PUB3: &str = "207a067892821e25d770f1fba0c47c11ff4b813e54162ece9eb839e076231ab6";
    const CANON_COB: &str = "graft:cob:v1|1|change|nwverse/graft|cross-vec-0001|42|\
3ccd241cffc9b3618044b97d036d8614593d8b017c340f1dee8773385517654b|\
2026-12-18T10:20:30.123456789Z|ba37ffd52827d56da73fdb9b2c8223b4c67d66a0fb6d4c9be450663717362869";
    const GO_COB_SIG: &str = "9938f5c060155e1db822e377b8bcb72b660f5e4579968858c5c48234415513a7\
b4891092063e45a15e37af49f8f4bf32b19356c3edbdf9758e456620b6642a02";
    const QCANON: &str = "graft:quorum-cert:v1|nwverse/failover|10|n199|boot-2|\
2e4e83fdb2d88f88c5f03e663c39ea3f9c7536312b62a2b09a95712dccf11a40|2026-12-18T11:00:00Z";
    const GO_CERT_SIG_2: &str = "0585cdb04939ee0e123b7c68957802b83d4c2aa172be16c2377ae541dc10d51\
014960986a093c97f2a98ec0d617d91a79e0f5a45e43a6c910c261fd6218d0003";
    const GO_CERT_SIG_3: &str = "a0f9e15da28cd29644d7ac85634ff6b6f9a2ccfab5ed14f037e97d623cba7e7\
b3eb623d8bc5c7d36f113a58083e3b88d4b1ec6552c64425b084bbfa6694b6a04";
    const GO_DIGEST: &str = "ea40e50a0f0c4d0fe8832c2f85d80a67a48ca66b1dabfcad2070b7b604db44b9";

    fn kp1() -> KeyPair {
        KeyPair::from_seed_hex(SEED1).unwrap()
    }

    #[test]
    fn seed_derives_same_public_key_as_go() {
        assert_eq!(kp1().pub_key_hex(), PUB1);
        // Fingerprint shape.
        let fp = kp1().fingerprint();
        assert!(fp.starts_with("ed25519:"));
        assert_eq!(fp.len(), "ed25519:".len() + 16);
    }

    #[test]
    fn go_golden_cob_canonical_string_and_signature_match_byte_for_byte() {
        let kp = kp1();
        let payload: serde_json::Value = serde_json::from_str(
            r#"{"zebra":1,"alpha":{"y":2,"x":[3,1,2]},"mid":"he<llo>&","flag":true}"#,
        )
        .unwrap();
        let mut cob = SignedCOB {
            version: 1,
            kind: COBKind::Change,
            repo: "nwverse/graft".into(),
            id: "cross-vec-0001".into(),
            seq: 42,
            author_pub_key: String::new(),
            author_id: "node-cross".into(),
            timestamp: Timestamp::parse("2026-12-18T10:20:30.123456789Z").unwrap(),
            payload,
            signature: String::new(),
        };
        cob.sign(&kp).unwrap();

        // Canonical payload sorts keys recursively and applies Go HTML
        // escaping (`<` -> the six bytes `<`). Its SHA-256 is the exact
        // digest Go embedded in CANON_COB.
        let payload_canon = String::from_utf8(cob.canonical_payload()).unwrap();
        assert!(payload_canon.contains("he\\u003cllo\\u003e\\u0026"));
        assert!(!payload_canon.contains('<'));
        let payload_hash = hex_encode(&Sha256::digest(cob.canonical_payload()));
        assert_eq!(
            payload_hash,
            "ba37ffd52827d56da73fdb9b2c8223b4c67d66a0fb6d4c9be450663717362869"
        );

        // Exact signing string.
        let canon = String::from_utf8(cob.signing_bytes()).unwrap();
        assert_eq!(canon, CANON_COB);

        // Deterministic Ed25519 signature equals the Go signature.
        assert_eq!(cob.signature, GO_COB_SIG);

        // ring independently verifies the Go-produced signature over the
        // canonical string (true cross-implementation interop).
        verify_hex(PUB1, CANON_COB.as_bytes(), GO_COB_SIG).unwrap();
        cob.verify().unwrap();
    }

    #[test]
    fn signing_and_verification_roundtrip() {
        let kp = KeyPair::generate().unwrap();
        let mut cob = SignedCOB {
            version: 0,
            kind: COBKind::Attestation,
            repo: "nwverse/mesh".into(),
            id: "att-1".into(),
            seq: 1,
            author_pub_key: String::new(),
            author_id: String::new(),
            timestamp: Timestamp::default(),
            payload: json!({"verdict": "pass"}),
            signature: String::new(),
        };
        cob.sign(&kp).unwrap();
        assert_eq!(cob.version, 1);
        assert!(!cob.timestamp.is_zero());
        assert_eq!(cob.author_pub_key, kp.pub_key_hex());
        cob.verify().unwrap();
        assert_eq!(cob.ref_name(), "refs/graft/cob/attestation/att-1");
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let kp = kp1();
        let mut cob = SignedCOB {
            version: 1,
            kind: COBKind::Attestation,
            repo: "nwverse/verify".into(),
            id: "att-tampered".into(),
            seq: 1,
            author_pub_key: String::new(),
            author_id: String::new(),
            timestamp: Timestamp::parse("2026-12-18T12:00:00Z").unwrap(),
            payload: json!({"id": "att-tampered", "verdict": "pass"}),
            signature: String::new(),
        };
        cob.sign(&kp).unwrap();
        cob.verify().unwrap();

        // Mutate the payload after signing (same attack as the Go test).
        cob.payload = json!({"id": "att-tampered", "verdict": "fail"});
        let err = cob.verify().unwrap_err();
        assert!(matches!(err, FedError::InvalidSignature(_)));
    }

    #[test]
    fn unauthorized_signer_is_rejected() {
        let trusted = kp1();
        let rogue = KeyPair::generate().unwrap();
        let cfg = DelegatesConfig {
            version: 1,
            quorum: 1,
            sequencer_pub_key: trusted.pub_key_hex(),
            delegates: vec![Delegate {
                id: "orb-gate".into(),
                pub_key: trusted.pub_key_hex(),
                roles: vec!["delegate".into(), "attester".into()],
            }],
        };
        let mut cob = SignedCOB {
            version: 1,
            kind: COBKind::Attestation,
            repo: "nwverse/verify".into(),
            id: "att-rogue".into(),
            seq: 1,
            author_pub_key: String::new(),
            author_id: String::new(),
            timestamp: Timestamp::parse("2026-12-18T12:00:00Z").unwrap(),
            payload: json!({"verdict": "pass"}),
            signature: String::new(),
        };
        cob.sign(&rogue).unwrap();
        assert!(cob.verify().is_ok()); // signature itself is valid...
        let err = cob.verify_authorized(&cfg, "attester").unwrap_err();
        assert!(matches!(err, FedError::UnauthorizedSigner));
    }

    #[test]
    fn authorized_signer_passes_role_check() {
        let trusted = kp1();
        let cfg = DelegatesConfig {
            version: 1,
            quorum: 1,
            sequencer_pub_key: trusted.pub_key_hex(),
            delegates: vec![Delegate {
                id: "orb-gate".into(),
                pub_key: trusted.pub_key_hex(),
                roles: vec!["delegate".into(), "attester".into()],
            }],
        };
        let mut cob = SignedCOB {
            version: 1,
            kind: COBKind::Attestation,
            repo: "nwverse/verify".into(),
            id: "att-ok".into(),
            seq: 1,
            author_pub_key: String::new(),
            author_id: String::new(),
            timestamp: Timestamp::parse("2026-12-18T12:00:00Z").unwrap(),
            payload: json!({"verdict": "pass"}),
            signature: String::new(),
        };
        cob.sign(&trusted).unwrap();
        cob.verify_authorized(&cfg, "attester").unwrap();
        // The broad "delegate" role grants any required role.
        assert!(cfg.has_role(PUB1, "sequencer"));
    }

    #[test]
    fn fencing_judge_covers_all_four_verdicts() {
        let grant = FencingToken {
            node_id: "n252".into(),
            boot_id: "boot-1".into(),
            lease_epoch: 4,
        };
        let same = grant.clone();
        assert_eq!(grant.judge(&same), FencingVerdict::Accepted {});

        let stale_epoch = FencingToken {
            lease_epoch: 3,
            ..grant.clone()
        };
        assert_eq!(
            grant.judge(&stale_epoch),
            FencingVerdict::StaleEpoch {
                current_epoch: 4,
                reported_epoch: 3
            }
        );
        let future_epoch = FencingToken {
            lease_epoch: 5,
            ..grant.clone()
        };
        assert!(matches!(
            grant.judge(&future_epoch),
            FencingVerdict::StaleEpoch { .. }
        ));

        let stale_boot = FencingToken {
            boot_id: "boot-2".into(),
            ..grant.clone()
        };
        assert_eq!(
            grant.judge(&stale_boot),
            FencingVerdict::StaleBoot {
                current_boot_id: "boot-1".into(),
                reported_boot_id: "boot-2".into()
            }
        );

        let node_mismatch = FencingToken {
            node_id: "orb".into(),
            ..grant.clone()
        };
        assert_eq!(
            grant.judge(&node_mismatch),
            FencingVerdict::NodeMismatch {
                holder_node_id: "n252".into(),
                reported_node_id: "orb".into()
            }
        );

        // Invalid current identity fails closed as node_mismatch.
        let bad = FencingToken {
            node_id: "".into(),
            ..grant.clone()
        };
        assert!(!bad.holder().is_valid());
        assert!(matches!(
            grant.judge(&FencingToken {
                node_id: " ".into(),
                ..grant.clone()
            }),
            FencingVerdict::NodeMismatch { .. }
        ));
    }

    #[test]
    fn fencing_verdict_serializes_like_spawn_core() {
        let v = FencingVerdict::StaleEpoch {
            current_epoch: 4,
            reported_epoch: 3,
        };
        assert_eq!(
            serde_json::to_value(v).unwrap(),
            json!({"kind": "stale_epoch", "current_epoch": 4, "reported_epoch": 3})
        );
        assert_eq!(
            serde_json::to_value(FencingVerdict::Accepted {}).unwrap(),
            json!({"kind": "accepted"})
        );
    }

    fn three_delegate_config() -> DelegatesConfig {
        let k1 = KeyPair::from_seed_hex(SEED1).unwrap();
        let k2 = KeyPair::from_seed_hex(
            "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
        )
        .unwrap();
        let k3 = KeyPair::from_seed_hex(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        assert_eq!(k2.pub_key_hex(), PUB2);
        assert_eq!(k3.pub_key_hex(), PUB3);
        DelegatesConfig {
            version: 1,
            quorum: 2,
            sequencer_pub_key: PUB2.into(),
            delegates: vec![
                Delegate {
                    id: "n252".into(),
                    pub_key: k1.pub_key_hex(),
                    roles: vec!["delegate".into(), "sequencer".into()],
                },
                Delegate {
                    id: "n199".into(),
                    pub_key: k2.pub_key_hex(),
                    roles: vec!["delegate".into(), "sequencer".into()],
                },
                Delegate {
                    id: "edge".into(),
                    pub_key: k3.pub_key_hex(),
                    roles: vec!["delegate".into(), "attester".into()],
                },
            ],
        }
    }

    #[test]
    fn quorum_2_of_3_passes_and_1_of_3_fails() {
        let cfg = three_delegate_config();
        let k2 = KeyPair::from_seed_hex(
            "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
        )
        .unwrap();
        let k3 = KeyPair::from_seed_hex(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();

        let mut good = QuorumCert {
            repo: "nwverse/failover".into(),
            term: 10,
            node_id: "n199".into(),
            boot_id: "boot-2".into(),
            leader_pub_key: PUB2.into(),
            issued_at: Timestamp::parse("2026-12-18T11:00:00Z").unwrap(),
            signatures: BTreeMap::new(),
        };
        assert_eq!(String::from_utf8(good.signing_bytes()).unwrap(), QCANON);
        good.sign(&k2);
        good.sign(&k3);
        good.verify(&cfg).unwrap();

        // Only one signature must fail the 2-of-3 threshold.
        let mut one = QuorumCert {
            signatures: BTreeMap::new(),
            ..good.clone()
        };
        one.signatures.clear();
        one.sign(&k2);
        let err = one.verify(&cfg).unwrap_err();
        assert!(matches!(err, FedError::InsufficientQuorum));
    }

    #[test]
    fn go_quorum_signatures_verify_against_rust_canonical() {
        let cfg = three_delegate_config();
        let cert = QuorumCert {
            repo: "nwverse/failover".into(),
            term: 10,
            node_id: "n199".into(),
            boot_id: "boot-2".into(),
            leader_pub_key: PUB2.into(),
            issued_at: Timestamp::parse("2026-12-18T11:00:00Z").unwrap(),
            signatures: BTreeMap::from([
                (PUB2.to_string(), GO_CERT_SIG_2.to_string()),
                (PUB3.to_string(), GO_CERT_SIG_3.to_string()),
            ]),
        };
        cert.verify(&cfg).unwrap();

        // Rust-generated signatures are byte-identical to Go's.
        let k2 = KeyPair::from_seed_hex(
            "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
        )
        .unwrap();
        let mut mine = cert.clone();
        mine.signatures.clear();
        mine.sign(&k2);
        assert_eq!(mine.signatures[PUB2], GO_CERT_SIG_2);
    }

    #[test]
    fn delegates_parser_accepts_go_schema_and_rejects_bad_quorum() {
        let raw = format!(
            r#"{{"version":1,"quorum":2,"sequencer_pub_key":"{PUB1}","delegates":[
              {{"id":"n252","pub_key":"{PUB1}","roles":["delegate","sequencer"]}},
              {{"id":"n199","pub_key":"{PUB2}","roles":["delegate"]}}
            ]}}"#
        );
        let cfg = parse_delegates_config(&raw).unwrap();
        assert_eq!(cfg.version, 1);
        assert_eq!(cfg.quorum, 2);
        assert!(cfg.has_role(PUB1, "sequencer"));
        assert!(cfg.has_role(PUB2, "attester")); // delegate broad role

        // Unknown field rejected (Go DisallowUnknownFields parity).
        let bad = raw.replace("\"quorum\":2", "\"quorum\":2,\"extra\":1");
        assert!(parse_delegates_config(&bad).is_err());

        // Quorum > delegates invalid.
        let bad_q = raw.replace("\"quorum\":2", "\"quorum\":3");
        assert!(parse_delegates_config(&bad_q).is_err());
    }

    fn digest_cobs() -> Vec<SignedCOB> {
        let kp = kp1();
        let t = Timestamp::parse("2026-12-18T12:00:00Z").unwrap();
        let mk = |kind: COBKind, id: &str, seq: u64, payload: serde_json::Value| {
            let mut c = SignedCOB {
                version: 1,
                kind,
                repo: "nwverse/mesh".into(),
                id: id.into(),
                seq,
                author_pub_key: String::new(),
                author_id: String::new(),
                timestamp: t.clone(),
                payload,
                signature: String::new(),
            };
            c.sign(&kp).unwrap();
            c
        };
        vec![
            mk(COBKind::Change, "chg-a", 1, json!({"change_id": "chg-a"})),
            mk(
                COBKind::Attestation,
                "att-b",
                1,
                json!({"id": "att-b", "verdict": "pass"}),
            ),
            mk(COBKind::Change, "chg-c", 2, json!({"change_id": "chg-c"})),
        ]
    }

    #[test]
    fn state_digest_matches_go_and_is_shuffle_invariant() {
        let cobs = digest_cobs();
        let ordered = state_digest(&cobs);
        assert_eq!(ordered, GO_DIGEST);

        let mut shuffled = cobs.clone();
        shuffled.swap(0, 2);
        shuffled.swap(1, 2);
        assert_eq!(state_digest(&shuffled), ordered);

        // Reverse order too.
        let mut reversed = cobs.clone();
        reversed.reverse();
        assert_eq!(state_digest(&reversed), ordered);
    }
}
