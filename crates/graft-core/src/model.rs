//! Closed domain model for `graft`.
//!
//! Rust port of `internal/model/model.go`. Every Go string-kind enum is a
//! closed Rust ADT that (de)serializes to the exact same wire token.
//!
//! `Timestamp` is a small Go `time.Time`-compatible RFC3339Nano value with
//! nanosecond precision. It keeps the original display offset for JSON (Go
//! preserves the location) but always renders UTC (`Z`) for the federation
//! canonical signing strings, exactly like Go's `t.UTC().Format(RFC3339Nano)`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned by model normalization / timestamp parsing.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ModelError {
    #[error("invalid repo identity {0:?}/{1:?}")]
    InvalidRepoIdentity(String, String),
    #[error("invalid repo mode {0:?}")]
    InvalidRepoMode(String),
    #[error("invalid RFC3339 timestamp {0:?}")]
    InvalidTimestamp(String),
    #[error("invalid upstream url {0:?}")]
    InvalidUpstreamUrl(String),
    #[error("invalid default branch {0:?}")]
    InvalidDefaultBranch(String),
    #[error("invalid custom scan rule: {0}")]
    InvalidCustomRule(String),
    #[error("invalid github_repo {0:?}")]
    InvalidGithubRepo(String),
}

// ---------------------------------------------------------------------------
// Timestamp
// ---------------------------------------------------------------------------

/// A nanosecond-precision instant rendered as RFC3339Nano on the wire.
///
/// The UTC civil components are the canonical instant; `offset_secs` retains
/// the offset of the representation the value was parsed from so JSON output
/// mirrors Go's location-preserving `time.Time.MarshalJSON`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Timestamp {
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    nano: u32,
    /// Display offset east of UTC in seconds; 0 renders as `Z`.
    offset_secs: i32,
}

impl Default for Timestamp {
    /// Go's zero `time.Time`: `0001-01-01T00:00:00Z`.
    fn default() -> Self {
        Self {
            year: 1,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
            nano: 0,
            offset_secs: 0,
        }
    }
}

impl Timestamp {
    /// Construct a UTC timestamp from civil components and nanoseconds.
    #[must_use]
    pub fn utc(
        year: i32,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        second: u32,
        nano: u32,
    ) -> Self {
        Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            nano,
            offset_secs: 0,
        }
    }

    /// The current wall-clock instant in UTC.
    #[must_use]
    pub fn now_utc() -> Self {
        use std::time::{SystemTime, UNIX_EPOCH};
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let secs = dur.as_secs();
        let nano = dur.subsec_nanos();
        let days = (secs / 86_400) as i64;
        let sod = secs % 86_400;
        let (y, m, d) = civil_from_days(days);
        Self {
            year: y as i32,
            month: m,
            day: d,
            hour: (sod / 3600) as u32,
            minute: ((sod % 3600) / 60) as u32,
            second: (sod % 60) as u32,
            nano,
            offset_secs: 0,
        }
    }

    /// Construct a UTC timestamp from whole Unix seconds (nanos zero).
    #[must_use]
    pub fn from_unix_seconds(secs: i64) -> Self {
        let days = secs.div_euclid(86_400);
        let sod = secs.rem_euclid(86_400);
        let (y, m, d) = civil_from_days(days);
        Self {
            year: y as i32,
            month: m,
            day: d,
            hour: (sod / 3600) as u32,
            minute: ((sod % 3600) / 60) as u32,
            second: (sod % 60) as u32,
            nano: 0,
            offset_secs: 0,
        }
    }

    /// True for the Go zero time (`0001-01-01T00:00:00Z`).
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.year == 1
            && self.month == 1
            && self.day == 1
            && self.hour == 0
            && self.minute == 0
            && self.second == 0
            && self.nano == 0
    }

    /// Whole seconds since the Unix epoch for the represented instant.
    #[must_use]
    pub fn unix_seconds(&self) -> i64 {
        let days = days_from_civil(self.year as i64, self.month, self.day);
        let sod =
            i64::from(self.hour) * 3600 + i64::from(self.minute) * 60 + i64::from(self.second);
        days * 86_400 + sod - i64::from(self.offset_secs)
    }

    /// True when this instant is strictly before `now_unix` seconds.
    #[must_use]
    pub fn is_expired_at(&self, now_unix: i64) -> bool {
        self.unix_seconds() < now_unix
    }

    /// RFC3339 rendering at whole-second precision in UTC with a trailing `Z`,
    /// e.g. `2026-12-19T09:00:00Z`. Used for runtime log line prefixes.
    #[must_use]
    pub fn to_rfc3339_secs_utc(&self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    /// RFC3339Nano rendering in UTC with a trailing `Z`. This is the form
    /// used inside every federation canonical signing string.
    #[must_use]
    pub fn to_rfc3339_nano_utc(&self) -> String {
        let frac = fractional_suffix(self.nano);
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second, frac
        )
    }

    /// RFC3339Nano rendering using the retained display offset (JSON form).
    #[must_use]
    pub fn to_rfc3339_nano_display(&self) -> String {
        let utc_days = days_from_civil(self.year as i64, self.month, self.day);
        let utc_sod = self.hour as i64 * 3600 + self.minute as i64 * 60 + self.second as i64;
        let local_total = utc_days * 86_400 + utc_sod + i64::from(self.offset_secs);
        let local_days = local_total.div_euclid(86_400);
        let local_sod = local_total.rem_euclid(86_400);
        let (y, m, d) = civil_from_days(local_days);
        let h = (local_sod / 3600) as u32;
        let mi = ((local_sod % 3600) / 60) as u32;
        let s = (local_sod % 60) as u32;
        let frac = fractional_suffix(self.nano);
        let offset = offset_suffix(self.offset_secs);
        format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}{frac}{offset}")
    }

    /// Parse an RFC3339 / RFC3339Nano timestamp.
    pub fn parse(input: &str) -> Result<Self, ModelError> {
        parse_rfc3339(input)
    }
}

impl Serialize for Timestamp {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_rfc3339_nano_display())
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

fn fractional_suffix(nano: u32) -> String {
    if nano == 0 {
        return String::new();
    }
    // Go's `.999999999` prints up to 9 digits and strips trailing zeros.
    let digits = format!("{nano:09}");
    let trimmed = digits.trim_end_matches('0');
    format!(".{trimmed}")
}

fn offset_suffix(offset_secs: i32) -> String {
    if offset_secs == 0 {
        return "Z".to_string();
    }
    let abs = offset_secs.unsigned_abs();
    let sign = if offset_secs > 0 { '+' } else { '-' };
    format!("{sign}{:02}:{:02}", abs / 3600, (abs % 3600) / 60)
}

fn parse_rfc3339(input: &str) -> Result<Timestamp, ModelError> {
    let bad = || ModelError::InvalidTimestamp(input.to_string());
    // Byte-index slicing below is only valid for ASCII input; reject any
    // multibyte character before touching the buffer.
    if !input.is_ascii() {
        return Err(bad());
    }
    let b = input.as_bytes();
    if b.len() < 19 {
        return Err(bad());
    }
    let year = parse_digits(&input[0..4])? as i32;
    expect_byte(b[4], b'-')?;
    let month = parse_digits(&input[5..7])?;
    expect_byte(b[7], b'-')?;
    let day = parse_digits(&input[8..10])?;
    if !matches!(b[10], b'T' | b't' | b' ') {
        return Err(bad());
    }
    let hour = parse_digits(&input[11..13])?;
    expect_byte(b[13], b':')?;
    let minute = parse_digits(&input[14..16])?;
    expect_byte(b[16], b':')?;
    let second = parse_digits(&input[17..19])?;
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(bad());
    }

    let mut idx = 19;
    let mut nano = 0u32;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == start {
            return Err(bad());
        }
        let frac = &input[start..idx];
        let padded = if frac.len() >= 9 {
            frac[..9].to_string()
        } else {
            let mut p = frac.to_string();
            p.push_str(&"0".repeat(9 - frac.len()));
            p
        };
        nano = parse_digits(&padded)?;
    }

    let rest = &input[idx..];
    let offset_secs = parse_offset(rest).ok_or_else(bad)?;

    // Convert the wall-clock local representation to the UTC instant.
    let days = days_from_civil(i64::from(year), month, day);
    let sod = i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    let total = days * 86_400 + sod - i64::from(offset_secs);
    let utc_days = total.div_euclid(86_400);
    let utc_sod = total.rem_euclid(86_400);
    let (uy, um, ud) = civil_from_days(utc_days);
    Ok(Timestamp {
        year: uy as i32,
        month: um,
        day: ud,
        hour: (utc_sod / 3600) as u32,
        minute: ((utc_sod % 3600) / 60) as u32,
        second: (utc_sod % 60) as u32,
        nano,
        offset_secs,
    })
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

fn parse_offset_part(raw: &str) -> Option<i32> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<i32>().ok()
}

fn parse_offset(rest: &str) -> Option<i32> {
    if rest.is_empty() {
        return Some(0);
    }
    let b = rest.as_bytes();
    if b[0] == b'Z' || b[0] == b'z' {
        return (rest.len() == 1).then_some(0);
    }
    let sign = match b[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let body = &rest[1..];
    let (hh, mm) = if let Some((h, m)) = body.split_once(':') {
        (parse_offset_part(h)?, parse_offset_part(m)?)
    } else if body.len() == 4 {
        (
            parse_offset_part(&body[..2])?,
            parse_offset_part(&body[2..])?,
        )
    } else {
        return None;
    };
    if hh > 23 || mm > 59 {
        return None;
    }
    let total = hh.checked_mul(3600)?.checked_add(mm.checked_mul(60)?)?;
    Some(sign * total)
}

fn parse_digits(s: &str) -> Result<u32, ModelError> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return Err(ModelError::InvalidTimestamp(s.to_string()));
    }
    s.parse::<u32>()
        .map_err(|_| ModelError::InvalidTimestamp(s.to_string()))
}

fn expect_byte(actual: u8, expected: u8) -> Result<(), ModelError> {
    if actual == expected {
        Ok(())
    } else {
        Err(ModelError::InvalidTimestamp(format!(
            "expected {expected:?}, got {actual:?}"
        )))
    }
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y / 400 } else { (y - 399) / 400 };
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5;
    let doy = i64::from(doy) + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`].
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 {
        z / 146_097
    } else {
        (z - 146_096) / 146_097
    };
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

// ---------------------------------------------------------------------------
// Closed kind ADTs
// ---------------------------------------------------------------------------

/// `graftd` process role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeRole {
    #[serde(rename = "all-in-one")]
    AllInOne,
    #[serde(rename = "control-plane")]
    ControlPlane,
    #[serde(rename = "data-plane")]
    DataPlane,
}

impl NodeRole {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AllInOne => "all-in-one",
            Self::ControlPlane => "control-plane",
            Self::DataPlane => "data-plane",
        }
    }

    #[must_use]
    pub fn is_valid(self) -> bool {
        true
    }

    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "all-in-one" => Some(Self::AllInOne),
            "control-plane" => Some(Self::ControlPlane),
            "data-plane" => Some(Self::DataPlane),
            _ => None,
        }
    }
}

/// Repository authority mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RepoModeKind {
    #[serde(rename = "shadow_read_only")]
    ShadowReadOnly,
    #[serde(rename = "shadow_write_through")]
    ShadowWriteThrough,
    #[serde(rename = "primary")]
    Primary,
}

impl RepoModeKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ShadowReadOnly => "shadow_read_only",
            Self::ShadowWriteThrough => "shadow_write_through",
            Self::Primary => "primary",
        }
    }

    #[must_use]
    pub fn is_valid(self) -> bool {
        true
    }

    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "shadow_read_only" => Some(Self::ShadowReadOnly),
            "shadow_write_through" => Some(Self::ShadowWriteThrough),
            "primary" => Some(Self::Primary),
            _ => None,
        }
    }
}

fn repo_mode_to_cairn(
    mode: RepoModeKind,
) -> crate::reconcile_gates_verified::GraftReconcileGatesRepoMode {
    use crate::reconcile_gates_verified::GraftReconcileGatesRepoMode;
    match mode {
        RepoModeKind::Primary => GraftReconcileGatesRepoMode::Primary,
        RepoModeKind::ShadowReadOnly => GraftReconcileGatesRepoMode::ShadowReadOnly,
        RepoModeKind::ShadowWriteThrough => GraftReconcileGatesRepoMode::ShadowWriteThrough,
    }
}

/// Validate a [`RepoModeKind`] transition given the upstream that will be
/// effective after the patch.
///
/// Shadow modes (`shadow_read_only` / `shadow_write_through`) mirror an
/// upstream and therefore require a non-empty trimmed `effective_upstream`.
/// This applies both when *transitioning into* a shadow mode and when *staying*
/// in one (a PATCH may clear the upstream while leaving the mode untouched).
/// [`RepoModeKind::Primary`] is always valid, with or without an upstream.
///
/// Delegates the allow/deny decision to the Cairn-verified
/// `graft_reconcile_gates_decide_mode_transition` kernel.
pub fn validate_repo_mode_transition(
    old: RepoModeKind,
    new: RepoModeKind,
    effective_upstream: &str,
) -> Result<(), String> {
    use crate::reconcile_gates_verified::{
        GraftReconcileGatesModeTransitionVerdict, graft_reconcile_gates_decide_mode_transition,
    };

    let has_upstream = !effective_upstream.trim().is_empty();
    match graft_reconcile_gates_decide_mode_transition(
        repo_mode_to_cairn(old),
        repo_mode_to_cairn(new),
        has_upstream,
    ) {
        GraftReconcileGatesModeTransitionVerdict::Allow => Ok(()),
        GraftReconcileGatesModeTransitionVerdict::DenyShadowWithoutUpstream => Err(format!(
            "cannot {} repository in {} mode without a non-empty upstream_url \
             (current mode is {})",
            if old == new { "keep" } else { "transition to" },
            new.as_str(),
            old.as_str()
        )),
    }
}

// ---------------------------------------------------------------------------
// PeerReconcile closed ADTs (4-way convergence for Primary + upstream)
// ---------------------------------------------------------------------------

/// Exact 4-way (plus empty/equal) relationship between the local default
/// branch tip and the configured peer's tip. Every variant is an empty struct
/// variant except [`PeerRelation::Diverged`], which carries the merge-base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PeerRelation {
    /// Neither side has the tracked branch.
    EmptyBoth {},
    /// Only the local side has the branch.
    LocalOnly {},
    /// Only the peer side has the branch.
    PeerOnly {},
    /// Local and peer tips are the same commit.
    Equal {},
    /// The peer tip is an ancestor of the local tip (local is ahead).
    LocalAhead {},
    /// The local tip is an ancestor of the peer tip (peer is ahead).
    PeerAhead {},
    /// Histories diverged; `merge_base` is empty for unrelated histories.
    Diverged { merge_base: String },
}

impl Default for PeerRelation {
    fn default() -> Self {
        Self::EmptyBoth {}
    }
}

impl PeerRelation {
    /// Wire token for the `kind` tag.
    #[must_use]
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::EmptyBoth {} => "empty_both",
            Self::LocalOnly {} => "local_only",
            Self::PeerOnly {} => "peer_only",
            Self::Equal {} => "equal",
            Self::LocalAhead {} => "local_ahead",
            Self::PeerAhead {} => "peer_ahead",
            Self::Diverged { .. } => "diverged",
        }
    }
}

/// Durable convergence state of one Primary repository's peer relationship.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PeerSyncState {
    /// No reconciliation has run yet.
    Idle {},
    /// Local and peer are aligned at `last_synced_oid`.
    Synced {},
    /// Local has commits waiting to be pushed (or a push is pending retry).
    PendingPush {},
    /// The histories diverged and an archive change is open.
    Diverged {},
    /// A probe/push failed and the next retry is scheduled.
    Failed {},
}

impl Default for PeerSyncState {
    fn default() -> Self {
        Self::Idle {}
    }
}

impl PeerSyncState {
    /// Wire token for the `kind` tag.
    #[must_use]
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Idle {} => "idle",
            Self::Synced {} => "synced",
            Self::PendingPush {} => "pending_push",
            Self::Diverged {} => "diverged",
            Self::Failed {} => "failed",
        }
    }
}

/// Persisted per-repo [`PeerReconcile`](crate) status. There are deliberately
/// no boolean fields: the closed [`PeerSyncState`] + [`PeerRelation`] ADTs carry
/// the mutually-exclusive state. Optional/trailing strings omit themselves when
/// empty so older and newer state files stay byte-clean.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerStatus {
    pub repo: String,
    pub peer_url: String,
    pub branch: String,
    pub state: PeerSyncState,
    pub relation: PeerRelation,
    pub local_oid: String,
    pub peer_oid: String,
    pub last_synced_oid: String,
    pub last_sync_at: Timestamp,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub diverged_archive_ref: String,
    #[serde(default, skip_serializing_if = "is_default")]
    pub diverged_change_number: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_diverged_peer_oid: String,
    /// Commit OID currently staged on `refs/heads/graft-sync/<branch>` awaiting
    /// external required status checks on a protected peer default branch.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub staged_oid: String,
    /// Timestamp when `staged_oid` was staged for external peer checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_at: Option<Timestamp>,
}

// ---------------------------------------------------------------------------
// Observability metrics
// ---------------------------------------------------------------------------

/// Durable per-repository monotonic counters. Every field is a plain `u64`
/// counter (zero bool fields by design) and the whole struct is persisted
/// inside [`RepoState`](crate::RepoState) so counts survive daemon restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RepoMetrics {
    /// Authorized `upload-pack` / `upload-archive` Git services.
    pub git_fetches: u64,
    /// Authorized `receive-pack` Git services.
    pub git_pushes: u64,
    /// Accepted `refs/for/*` proc-receive updates that queued a change.
    pub changes_queued: u64,
    /// Changes successfully landed via `POST .../land`.
    pub lands_ok: u64,
    /// Land attempts that returned an error.
    pub lands_failed: u64,
    /// Successful train executions.
    pub train_executes: u64,
    /// Peer reconcile passes that reached a handled terminal outcome.
    pub peer_reconcile_ok: u64,
    /// Peer reconcile passes that hit a probe/CAS/push failure.
    pub peer_reconcile_failed: u64,
    /// Successful upstream peer pushes.
    pub peer_pushes: u64,
    /// Successful peer-ahead fast-forwards.
    pub peer_fast_forwards: u64,
    /// Divergence events archived as merge changes.
    pub peer_diverged: u64,
    /// Successful shadow sync passes.
    pub shadow_sync_ok: u64,
    /// Failed shadow sync passes.
    pub shadow_sync_failed: u64,
    /// Pushes rejected by pre-receive/proc-receive quarantine or policy scan.
    #[serde(default)]
    pub quarantine_rejected: u64,
    /// Failed cleanup attempts for temporary `refs/heads/graft-sync/*` refs.
    #[serde(default)]
    pub staging_cleanup_failed: u64,
    /// Bundle refreshes skipped because the repository exceeded the bundle size budget.
    #[serde(default)]
    pub bundle_budget_skipped: u64,
    /// Stale bundle bytes reclaimed when bundle refresh was skipped due to budget.
    #[serde(default)]
    pub bundle_bytes_reclaimed: u64,
}

/// Live in-process runtime counters & gauges exported on `GET /api/v1/metrics`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeMetrics {
    pub overflow_active: u64,
    pub sse_active: u64,
    pub http_auth_denied: u64,
    pub http_5xx: u64,
    pub sse_dropped_events: u64,
    #[serde(default)]
    pub webhook_delivered: u64,
    #[serde(default)]
    pub webhook_failed: u64,
    #[serde(default)]
    pub webhook_dropped: u64,
}

/// Summary of one Primary repo currently staged on `refs/heads/graft-sync/<branch>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StagedPeerSummary {
    pub repo: String,
    pub branch: String,
    pub staged_oid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_at: Option<Timestamp>,
    pub staged_age_secs: i64,
}

/// One repository's metrics view for `GET /api/v1/metrics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoMetricsSnapshot {
    /// Canonical `owner/name`.
    pub repo: String,
    /// Current authority mode.
    pub mode: RepoModeKind,
    /// Lifetime counters.
    pub counters: RepoMetrics,
    /// Changes currently open or queued.
    pub open_changes: u64,
    /// Changes in the merged state.
    pub merged_changes: u64,
    /// Durable PeerReconcile status, when one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<PeerStatus>,
}

/// Whole-daemon metrics document returned by `GET /api/v1/metrics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonMetrics {
    /// Compiled package version.
    pub version: String,
    /// Compiled git SHA.
    pub commit: String,
    /// Configured node role (`all-in-one` / `control-plane` / `data-plane`).
    pub role: String,
    /// Seconds since the Control Plane was constructed.
    pub uptime_secs: u64,
    /// Sum of every repository's counters.
    pub totals: RepoMetrics,
    /// Per-repository snapshots sorted by name.
    pub repos: Vec<RepoMetricsSnapshot>,
    /// `owner/name` of Primary repos with an upstream whose peer is unhealthy:
    /// positive consecutive failures, a `diverged` state, or a `failed` state.
    pub unhealthy_peers: Vec<String>,
    /// Primary repos currently staged on `refs/heads/graft-sync/<branch>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub staged_peers: Vec<StagedPeerSummary>,
    /// Live runtime gauges and HTTP/SSE counters.
    #[serde(default)]
    pub runtime: RuntimeMetrics,
}

/// Mergeability state — never GitHub's opaque `UNKNOWN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MergeabilityKind {
    #[serde(rename = "clean")]
    Clean,
    #[serde(rename = "conflict")]
    Conflict,
    #[serde(rename = "unchecked")]
    Unchecked,
}

impl MergeabilityKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Conflict => "conflict",
            Self::Unchecked => "unchecked",
        }
    }
}

/// Change / PR lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChangeStateKind {
    #[serde(rename = "open")]
    Open,
    #[serde(rename = "queued")]
    Queued,
    #[serde(rename = "merged")]
    Merged,
    #[serde(rename = "closed")]
    Closed,
}

impl ChangeStateKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Queued => "queued",
            Self::Merged => "merged",
            Self::Closed => "closed",
        }
    }
}

/// Enforceable authorization role, ordered from least to most privileged.
///
/// `Read < Write < Maintainer < Admin`. The ordering is the source of truth
/// for every RBAC decision (protected paths, land, approvals, token admin).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Read,
    Write,
    Maintainer,
    Admin,
}

impl Role {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Maintainer => "maintainer",
            Self::Admin => "admin",
        }
    }

    /// Parse the wire/CLI token (accepts both snake_case and common aliases).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read" | "r" | "reader" => Some(Self::Read),
            "write" | "w" | "writer" => Some(Self::Write),
            "maintainer" | "maint" | "m" => Some(Self::Maintainer),
            "admin" | "administrator" | "a" => Some(Self::Admin),
            _ => None,
        }
    }

    /// True when this role is at least `required` in the privilege ordering.
    #[must_use]
    pub fn at_least(self, required: Self) -> bool {
        self >= required
    }
}

/// Authentication mode for the Control Plane.
///
/// `Strict` enforces tokens/RBAC for every API and Git operation. `DevOpen`
/// preserves local developer compatibility: anonymous callers get a bounded
/// developer principal, while a valid token still binds its real identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    Strict {},
    DevOpen {},
}

impl AuthMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict {} => "strict",
            Self::DevOpen {} => "dev-open",
        }
    }

    /// Parse a CLI/env value (`strict` | `dev-open` | `dev_open`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "strict" => Some(Self::Strict {}),
            "dev_open" | "dev" | "open" => Some(Self::DevOpen {}),
            _ => None,
        }
    }

    #[must_use]
    pub fn is_strict(self) -> bool {
        matches!(self, Self::Strict {})
    }
}

/// Lifecycle status of an API token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenStatus {
    Active {},
    Revoked {},
}

impl TokenStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active {} => "active",
            Self::Revoked {} => "revoked",
        }
    }
}

impl Serialize for TokenStatus {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for TokenStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // Accept both the clean snake_case string ("active") and the closed
        // empty-struct-variant object form ({"active":{}}).
        let value =
            serde_json::Value::deserialize(deserializer).map_err(serde::de::Error::custom)?;
        let token = match value {
            serde_json::Value::String(s) => s,
            serde_json::Value::Object(map) => map
                .keys()
                .next()
                .cloned()
                .ok_or_else(|| serde::de::Error::custom("empty TokenStatus object"))?,
            other => {
                return Err(serde::de::Error::custom(format!(
                    "invalid TokenStatus: {other}"
                )));
            }
        };
        match token.as_str() {
            "active" => Ok(Self::Active {}),
            "revoked" => Ok(Self::Revoked {}),
            other => Err(serde::de::Error::custom(format!(
                "unknown TokenStatus {other:?}"
            ))),
        }
    }
}

/// A stored API token record.
///
/// Only the SHA-256 hex digest of the raw token is ever persisted or logged;
/// the plaintext token is returned exactly once at creation time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRecord {
    pub id: String,
    /// Lowercase hex SHA-256 of the raw token (never the plaintext).
    pub token_sha256: String,
    pub principal: Principal,
    pub role: Role,
    /// Repo scopes: empty or `*` matches every repo; `owner/*` matches an
    /// owner; `owner/name` matches one exact repo.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repos: Vec<String>,
    #[serde(default = "default_token_status")]
    pub status: TokenStatus,
    pub created_at: Timestamp,
}

fn default_token_status() -> TokenStatus {
    TokenStatus::Active {}
}

/// Lifecycle status of a registered Data Plane node.
///
/// Serializes as the clean snake_case string (`"active"` / `"draining"` /
/// `"unhealthy"`), matching [`TokenStatus`] style. The closed ADT uses empty
/// struct variants (`Active {}`) so there are no bare unit variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataPlaneNodeStatus {
    Active {},
    Draining {},
    Unhealthy {},
}

impl DataPlaneNodeStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active {} => "active",
            Self::Draining {} => "draining",
            Self::Unhealthy {} => "unhealthy",
        }
    }

    /// Parse the canonical snake_case wire form.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Some(Self::Active {}),
            "draining" => Some(Self::Draining {}),
            "unhealthy" => Some(Self::Unhealthy {}),
            _ => None,
        }
    }

    /// True when new repositories may be pinned to this node.
    #[must_use]
    pub fn accepts_new_repos(self) -> bool {
        matches!(self, Self::Active {})
    }
}

impl Serialize for DataPlaneNodeStatus {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for DataPlaneNodeStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // Accept the clean snake_case string and the closed empty-struct
        // object form (`{"active":{}}`), mirroring TokenStatus.
        let value =
            serde_json::Value::deserialize(deserializer).map_err(serde::de::Error::custom)?;
        let raw = match value {
            serde_json::Value::String(s) => s,
            serde_json::Value::Object(map) => map
                .keys()
                .next()
                .cloned()
                .ok_or_else(|| serde::de::Error::custom("empty DataPlaneNodeStatus object"))?,
            other => {
                return Err(serde::de::Error::custom(format!(
                    "invalid DataPlaneNodeStatus: {other}"
                )));
            }
        };
        Self::parse(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown node status {raw:?}")))
    }
}

/// A registered Data Plane node in the multi-DP registry (#17).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataPlaneNode {
    pub id: String,
    pub url: String,
    #[serde(default = "default_node_status")]
    pub status: DataPlaneNodeStatus,
    pub registered_at: Timestamp,
    pub last_heartbeat: Timestamp,
}

fn default_node_status() -> DataPlaneNodeStatus {
    DataPlaneNodeStatus::Active {}
}

/// A one-time, exact-head protected-path approval token.
///
/// Only the SHA-256 digest of the raw approval token is stored. The raw token
/// is returned once on creation and is consumed atomically on first use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedApproval {
    pub id: String,
    pub owner: String,
    pub name: String,
    pub ref_name: String,
    pub head_oid: String,
    /// Lowercase hex SHA-256 of the raw approval token.
    pub token_sha256: String,
    pub issued_by: Principal,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default)]
    pub consumed: bool,
}

/// A user-defined content scan rule (safe bounded regex subset).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomScanRule {
    pub id: String,
    pub pattern: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
}

/// Principal kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrincipalKind {
    #[serde(rename = "human")]
    Human,
    #[serde(rename = "agent")]
    Agent,
}

impl PrincipalKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
        }
    }
}

/// Enforceable ownership scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseScopeKind {
    #[serde(rename = "issue")]
    Issue,
    #[serde(rename = "path_prefix")]
    PathPrefix,
}

impl LeaseScopeKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Issue => "issue",
            Self::PathPrefix => "path_prefix",
        }
    }

    #[must_use]
    pub fn is_valid(self) -> bool {
        true
    }

    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "issue" => Some(Self::Issue),
            "path_prefix" => Some(Self::PathPrefix),
            _ => None,
        }
    }
}

/// Repository-level lease enforcement policy (#31).
///
/// `WarnOnly` preserves the legacy behaviour: a conflicting active lease is
/// advertised as a warning unless the push carries `strict-lease=true`.
/// `EnforceOnPush` makes every conflicting active lease a hard rejection even
/// without an explicit push option. The wire token is a plain snake_case
/// string; the empty string (Go zero value / legacy state) decodes to
/// [`LeaseEnforcement::WarnOnly`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseEnforcement {
    WarnOnly {},
    EnforceOnPush {},
}

impl Default for LeaseEnforcement {
    fn default() -> Self {
        Self::WarnOnly {}
    }
}

impl LeaseEnforcement {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WarnOnly {} => "warn_only",
            Self::EnforceOnPush {} => "enforce_on_push",
        }
    }

    /// Parse the snake_case wire token. An empty string is the Go zero value
    /// and maps to [`Self::WarnOnly`]; everything else is rejected.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "" | "warn_only" => Some(Self::WarnOnly {}),
            "enforce_on_push" => Some(Self::EnforceOnPush {}),
            _ => None,
        }
    }

    #[must_use]
    pub fn enforces(self) -> bool {
        matches!(self, Self::EnforceOnPush {})
    }
}

impl Serialize for LeaseEnforcement {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for LeaseEnforcement {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid lease_enforcement {raw:?}")))
    }
}

/// Exact-head verification verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationVerdictKind {
    #[serde(rename = "pass")]
    Pass,
    #[serde(rename = "fail")]
    Fail,
    /// Check has run but not reached a terminal pass/fail conclusion.
    #[serde(rename = "pending")]
    Pending,
    #[serde(rename = "infra_error")]
    InfraError,
}

impl AttestationVerdictKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Pending => "pending",
            Self::InfraError => "infra_error",
        }
    }

    #[must_use]
    pub fn is_valid(self) -> bool {
        true
    }

    pub fn from_wire(s: &str) -> Option<Self> {
        match s.trim() {
            "pass" => Some(Self::Pass),
            "fail" => Some(Self::Fail),
            "pending" => Some(Self::Pending),
            "infra_error" => Some(Self::InfraError),
            _ => None,
        }
    }
}

/// Policy evaluation outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyVerdictKind {
    #[serde(rename = "allow")]
    Allow,
    #[serde(rename = "reject")]
    Reject,
}

impl PolicyVerdictKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Reject => "reject",
        }
    }
}

/// Train entry status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrainEntryStatus {
    #[serde(rename = "clean")]
    Clean,
    #[serde(rename = "blocked")]
    Blocked,
    #[serde(rename = "skipped")]
    Skipped,
}

impl TrainEntryStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Blocked => "blocked",
            Self::Skipped => "skipped",
        }
    }
}

// ---------------------------------------------------------------------------
// Default path sets
// ---------------------------------------------------------------------------

/// Strips binary/evidence branches from default Git views.
pub const DEFAULT_HIDDEN_REF_PREFIXES: &[&str] = &[
    "refs/heads/artifacts/",
    "refs/heads/pr-assets/",
    "refs/heads/screenshots/",
    "refs/heads/evidence/",
    "refs/heads/assets/",
];

/// Generic guard for every non-persona repository: only Graft's own policy
/// directory is protected by default. Repos with stronger needs configure
/// `protected_paths` explicitly (or via `.graft/policy.json`).
pub const GENERIC_PROTECTED_PATHS: &[&str] = &[".graft/"];

/// Guards gate/constitution files against untrusted edits.
///
/// These are the `nwverse/persona` product-specific defaults. They are only
/// applied automatically to that exact repository identity; every other repo
/// gets [`GENERIC_PROTECTED_PATHS`] instead.
pub const DEFAULT_PROTECTED_PATHS: &[&str] = &[
    "docs/SUPER_RULES.md",
    ".github/",
    "scripts/hooks/",
    "schema/core-paths.txt",
];

/// Shared budgets/ratchets where concurrent PRs cause main drift.
pub const DEFAULT_HOTSPOT_PATHS: &[&str] = &[
    "web/src/startup-preload.ts",
    "web/package-lock.json",
    "server/internal/archguard/testdata/",
    "server/internal/assistant/testdata/prompt_sizes.json",
    "schema/module-classification.txt",
    "schema/core-paths.txt",
    "docs/README.md",
    "server/internal/i18n/",
    "server/internal/db/migrations/",
    "scripts/ci/",
];

/// serde `skip_serializing_if` predicate: omit when the value equals its
/// default (`false` for bool, `0` for integers).
#[must_use]
pub fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

fn default_string_list(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

/// Validate owner/repo path segments without path traversal.
///
/// Mirrors `model.ValidSegment` exactly.
#[must_use]
pub fn valid_segment(s: &str) -> bool {
    if s.is_empty() || s.len() > 100 || s == "." || s == ".." {
        return false;
    }
    for c in s.chars() {
        let ok = c.is_ascii_lowercase()
            || c.is_ascii_uppercase()
            || c.is_ascii_digit()
            || c == '-'
            || c == '_'
            || c == '.';
        if !ok {
            return false;
        }
    }
    !s.starts_with('.') && !s.ends_with(".git")
}

/// Validate a repository slug segment shared by API paths and GitHub slugs.
#[must_use]
pub fn is_valid_repo_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Strict GitHub `owner/repo` slug validation for repo config and shadow sync.
#[must_use]
pub fn is_valid_github_repo_slug(s: &str) -> bool {
    let Some((owner, repo)) = s.split_once('/') else {
        return false;
    };
    !s.contains("..") && is_valid_repo_slug(owner) && is_valid_repo_slug(repo)
}

/// Validate a Git branch name (`refs/heads/<branch>` path component sequence).
///
/// Rejects traversal/expression syntax, control or whitespace bytes, and
/// malformed dotted components so a repo's default branch can never escape
/// `refs/heads/` or inject Git revision operators.
#[must_use]
pub fn valid_branch_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 || name.starts_with('-') || name == "@" {
        return false;
    }
    if name.starts_with('/') || name.ends_with('/') || name.ends_with('.') {
        return false;
    }
    if name.ends_with(".lock")
        || name.contains("..")
        || name.contains("//")
        || name.contains("@{")
        || name.contains('\\')
    {
        return false;
    }
    if name
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'['))
    {
        return false;
    }
    name.split('/')
        .all(|seg| !seg.is_empty() && !seg.starts_with('.') && !seg.ends_with(".lock"))
}

/// True when a full ref name matches a prefix hidden in the default view
/// (implicitly including Graft's own `refs/graft/` namespace).
#[must_use]
pub fn is_hidden_ref(full_ref: &str, hide_prefixes: &[String]) -> bool {
    full_ref.starts_with("refs/graft/")
        || hide_prefixes
            .iter()
            .any(|p| !p.is_empty() && full_ref.starts_with(p))
}

/// True when a revision uses Git's upstream tracking shorthand
/// (`@{upstream}`, `@{u}`, `@{push}`), whose target ref is not spelled out
/// and therefore cannot be proven visible: fail closed.
#[must_use]
pub fn uses_upstream_shorthand(rev: &str) -> bool {
    let lower = rev.to_ascii_lowercase();
    lower.contains("@{upstream}") || lower.contains("@{u}") || lower.contains("@{push}")
}

/// True when `s` is a full lowercase/uppercase hex SHA-1 (40) or SHA-256 (64) OID.
#[must_use]
pub fn is_hex_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validate a caller-supplied Git revision before it reaches a `git` argv.
///
/// Rejects empty strings, option-like leading `-`, range/expression `..`,
/// whitespace/control bytes, and oversized values. Every revision is passed to
/// git as a single argv element after `--end-of-options`; this is the shared
/// fail-closed guard for both HTTP/CP and DP boundaries.
pub fn validate_git_revision(rev: &str) -> Result<(), String> {
    if rev.is_empty() {
        return Err("revision must not be empty".to_string());
    }
    if rev.len() > 256 {
        return Err("revision too long (max 256 bytes)".to_string());
    }
    if rev.starts_with('-') {
        return Err("revision must not start with '-'".to_string());
    }
    if rev.contains("..") {
        return Err("revision must not contain '..' range syntax".to_string());
    }
    if rev.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("revision must not contain whitespace or control characters".to_string());
    }
    Ok(())
}

/// True when `ip` is loopback or an IPv4-mapped loopback address.
#[must_use]
pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6 == Ipv6Addr::LOCALHOST || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Closed SSRF denylist shared by webhook and upstream Git destinations:
/// loopback, RFC1918 private, link-local/metadata, CGNAT, multicast,
/// unspecified, reserved, and IPv4-mapped/transition IPv6 forms of any
/// forbidden IPv4 address.
#[must_use]
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(mapped);
            }
            let segs = v6.segments();
            let is_unspecified = v6 == Ipv6Addr::UNSPECIFIED;
            let is_loopback = v6 == Ipv6Addr::LOCALHOST;
            let is_unique_local = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_multicast = (segs[0] & 0xff00) == 0xff00;
            // Deprecated site-local fec0::/10.
            let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
            // NAT64 well-known prefix 64:ff9b::/96 and RFC 8215 local-use
            // prefix 64:ff9b:1::/48.
            let is_nat64 =
                segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6].iter().all(|s| *s == 0);
            let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
            // IPv4-translated ::ffff:0:a.b.c.d (::ffff:0:0/96).
            let is_v4_translated = segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0;
            // 6to4 2002::/16 and Teredo 2001::/32 transition prefixes.
            let is_6to4 = segs[0] == 0x2002;
            let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
            // IPv4-compatible ::a.b.c.d (deprecated but still routable on some stacks).
            let is_compat_v4 =
                segs[0..6] == [0, 0, 0, 0, 0, 0] && !segs[6..8].iter().all(|s| *s == 0);
            is_unspecified
                || is_loopback
                || is_unique_local
                || is_link_local
                || is_multicast
                || is_site_local
                || is_nat64
                || is_nat64_local
                || is_v4_translated
                || is_6to4
                || is_teredo
                || (is_compat_v4
                    && is_forbidden_ipv4(Ipv4Addr::new(
                        (segs[6] >> 8) as u8,
                        segs[6] as u8,
                        (segs[7] >> 8) as u8,
                        segs[7] as u8,
                    )))
        }
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || o[0] == 0
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 240
}

/// True when `host` is a `localhost` or `.localhost` literal name.
#[must_use]
pub fn host_is_loopback_literal(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost")
}

fn ssrf_blocked_error(ip: IpAddr) -> String {
    format!("git remote url destination {ip} is blocked by SSRF policy")
}

fn check_remote_host_ssrf(host: &str, allow_local: bool) -> Result<(), String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_forbidden_ip(ip) && !(allow_local && is_loopback_ip(ip)) {
            return Err(ssrf_blocked_error(ip));
        }
        return Ok(());
    }
    if host_is_loopback_literal(host) && !allow_local {
        return Err(
            "git remote url loopback destination is blocked by SSRF policy (set GRAFT_ALLOW_LOCAL_UPSTREAM=1 to allow loopback upstreams)"
                .to_string(),
        );
    }
    Ok(())
}

fn scheme_default_port(scheme_lower: &str) -> Option<u16> {
    match scheme_lower {
        "http" => Some(80),
        "https" => Some(443),
        "ssh" => Some(22),
        "git" => Some(9418),
        _ => None,
    }
}

fn parse_host_port(host_port: &str, default_port: u16) -> Option<(String, u16)> {
    let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
        let (host, tail) = after_open.split_once(']')?;
        let port = if tail.is_empty() {
            default_port
        } else {
            tail.strip_prefix(':')?.parse::<u16>().ok()?
        };
        (host, port)
    } else if let Some((host, port)) = host_port.rsplit_once(':') {
        if host.contains(':') {
            return None;
        }
        let parsed = port.parse::<u16>().ok()?;
        (host, parsed)
    } else {
        (host_port, default_port)
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

/// Extract `(host, port)` from an scp-like `[user@]host:path` Git remote.
fn scp_like_host_port(raw: &str) -> Option<(String, u16)> {
    let (before_path, _path) = raw.split_once(':')?;
    if before_path.is_empty() || before_path.contains('/') || before_path.contains('\\') {
        return None;
    }
    let host = before_path.rsplit_once('@').map_or(before_path, |(_, h)| h);
    parse_host_port(host, 22)
}

/// True when `raw` is a syntactically safe HTTP `Host`/authority value:
/// hostname or bracketed IPv6 literal plus optional numeric port.
#[must_use]
pub fn is_safe_host_authority(raw: &str) -> bool {
    let host = raw.trim();
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    if let Some(rest) = host.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if addr.is_empty() || !addr.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            return false;
        }
        return match after {
            "" => true,
            p => p
                .strip_prefix(':')
                .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())),
        };
    }
    let (name, port) = match host.split_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (host, None),
    };
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        && port.is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Lowercase and canonicalize an HTTP authority (`host[:port]`), dropping a
/// trailing port that equals `default_port` and rejecting userinfo/path junk.
#[must_use]
pub fn normalize_authority(raw: &str, default_port: &str) -> Option<String> {
    let auth = raw.trim().to_ascii_lowercase();
    if auth.is_empty() || auth.contains('@') || auth.contains('/') || auth.contains('\\') {
        return None;
    }
    if let Some(rest) = auth.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        if tail.is_empty() {
            return Some(format!("[{host}]"));
        }
        let port = tail.strip_prefix(':')?;
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if port == default_port {
            return Some(format!("[{host}]"));
        }
        return Some(format!("[{host}]:{port}"));
    }
    let (host, port) = match auth.rsplit_once(':') {
        Some((h, p)) => {
            if h.is_empty() || p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (h.to_string(), Some(p.to_string()))
        }
        None => (auth.clone(), None),
    };
    if host.contains(':') {
        return None;
    }
    match port {
        Some(p) if p == default_port => Some(host),
        Some(p) => Some(format!("{host}:{p}")),
        None => Some(host),
    }
}

/// Validate a Git remote URL/path before invoking `git fetch` / `ls-remote` /
/// `push`.
///
/// Rejects empty values, leading `-` (option injection), whitespace/control
/// characters, remote-helper transports (`ext::`, `fd::`, arbitrary
/// `<helper>::`), and SSRF-denied network destinations (loopback, RFC1918,
/// link-local/metadata, CGNAT, multicast, and mapped/transition IPv6 forms).
/// Loopback destinations require the explicit opt-in flag. Callers must still
/// pass remote positional arguments after `--`.
pub fn validate_git_remote_url(raw: &str) -> Result<(), String> {
    validate_git_remote_url_with_local_opt_in(raw, local_upstream_allowed())
}

/// Deterministic variant of [`validate_git_remote_url`] with an explicit
/// loopback opt-in flag (avoids process-global environment races in tests).
pub fn validate_git_remote_url_with_local_opt_in(
    raw: &str,
    allow_local: bool,
) -> Result<(), String> {
    if raw.is_empty() {
        return Err("git remote url must not be empty".to_string());
    }
    if raw.len() > 4096 {
        return Err("git remote url too long (max 4096 bytes)".to_string());
    }
    if raw.starts_with('-') {
        return Err("git remote url must not start with '-'".to_string());
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("git remote url must not contain whitespace or control characters".to_string());
    }
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("ext::") || lower.starts_with("fd::") {
        return Err("git remote url must not use ext:: or fd:: transport helpers".to_string());
    }
    if let Some(idx) = raw.find("::") {
        let before = &raw[..idx];
        if !before.contains('/') && !before.contains(':') {
            return Err("git remote url must not use remote-helper syntax".to_string());
        }
    }
    if let Some((scheme, rest)) = raw.split_once("://") {
        let scheme_lower = scheme.to_ascii_lowercase();
        if !matches!(
            scheme_lower.as_str(),
            "http" | "https" | "ssh" | "git" | "file"
        ) {
            return Err(format!("unsupported git remote url scheme {scheme:?}"));
        }
        if rest.is_empty() {
            return Err("git remote url has an empty host/path".to_string());
        }
        if scheme_lower != "file" {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            if authority.is_empty() || authority.contains('\\') {
                return Err("git remote url has an invalid authority".to_string());
            }
            let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
            let default_port = scheme_default_port(&scheme_lower).unwrap_or(0);
            let (host, _port) = parse_host_port(host_port, default_port)
                .ok_or_else(|| "git remote url has an invalid authority".to_string())?;
            check_remote_host_ssrf(&host, allow_local)?;
        }
    } else if let Some((host, _port)) = scp_like_host_port(raw) {
        check_remote_host_ssrf(&host, allow_local)?;
    }
    Ok(())
}

/// True when the local/non-local upstream opt-in env flag is explicitly set.
/// Defaults to false so production deployments only allow HTTP(S) upstreams
/// and reject loopback/private destinations.
fn local_upstream_allowed() -> bool {
    std::env::var("GRAFT_ALLOW_LOCAL_UPSTREAM")
        .ok()
        .is_some_and(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

/// Validate a repository `upstream_url`: generic Git remote URL syntax + SSRF
/// denylist PLUS a transport policy that rejects `file://`, bare local paths,
/// `ssh://`, and `git://` by default unless `GRAFT_ALLOW_LOCAL_UPSTREAM=1` is
/// set. Loopback destinations likewise require the opt-in; private and
/// metadata addresses stay blocked even with it.
pub fn validate_repo_upstream_url(raw: &str) -> Result<(), String> {
    validate_repo_upstream_url_with_local_opt_in(raw, local_upstream_allowed())
}

/// Deterministic variant of [`validate_repo_upstream_url`] with an explicit
/// loopback/local opt-in flag.
pub fn validate_repo_upstream_url_with_local_opt_in(
    raw: &str,
    allow_local: bool,
) -> Result<(), String> {
    validate_git_remote_url_with_local_opt_in(raw, allow_local)?;
    let lower = raw.to_ascii_lowercase();
    let is_http = lower.starts_with("http://") || lower.starts_with("https://");
    if is_http {
        validate_http_upstream_path(raw)?;
    }
    if !is_http && !allow_local {
        return Err(
            "upstream_url must use http:// or https:// (set GRAFT_ALLOW_LOCAL_UPSTREAM=1 to allow local/ssh/git upstreams)"
                .to_string(),
        );
    }
    Ok(())
}

/// Reject non-canonical HTTP(S) URL paths (query, fragment, backslash,
/// percent-encoding, empty/duplicate segments, `.` and `..`) so Git's `urlmatch`
/// scoping can never diverge from the `http.<scoped>.*` overrides emitted by
/// the data plane.
fn validate_http_upstream_path(raw: &str) -> Result<(), String> {
    let Some((_, rest)) = raw.split_once("://") else {
        return Ok(());
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let tail = &rest[auth_end..];
    if tail.contains(['?', '#', '\\', '%']) {
        return Err(
            "upstream_url path must not contain query, fragment, backslash or percent-encoding"
                .to_string(),
        );
    }
    let trimmed = tail.strip_suffix('/').unwrap_or(tail);
    if trimmed
        .split('/')
        .skip(1)
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(
            "upstream_url path must use canonical segments (no empty, '.', or '..' segments)"
                .to_string(),
        );
    }
    Ok(())
}

/// Deterministic variant of [`validate_repo_upstream_url`] with an explicit
/// loopback/local opt-in flag. Also resolves the hostname and rejects resolved
/// addresses covered by the SSRF denylist.
pub fn validate_repo_upstream_url_resolved_with_local_opt_in(
    raw: &str,
    allow_local: bool,
) -> Result<(), String> {
    validate_repo_upstream_url_resolved_pins_with_local_opt_in(raw, allow_local)?;
    Ok(())
}

/// Resolve a repository upstream URL and return `http.curloptResolve` pin
/// entries (`host:port:ip[,ip...]`) for hostname HTTP(S) URLs so Git connects
/// only to the addresses that passed the SSRF denylist (prevents DNS
/// rebinding between validation and the Git subprocess connect).
pub fn validate_repo_upstream_url_resolved_pins(raw: &str) -> Result<Vec<String>, String> {
    validate_repo_upstream_url_resolved_pins_with_local_opt_in(raw, local_upstream_allowed())
}

/// Deterministic variant of [`validate_repo_upstream_url_resolved_pins`] with
/// an explicit loopback/local opt-in flag.
pub fn validate_repo_upstream_url_resolved_pins_with_local_opt_in(
    raw: &str,
    allow_local: bool,
) -> Result<Vec<String>, String> {
    validate_repo_upstream_url_with_local_opt_in(raw, allow_local)?;
    let Some((scheme, rest)) = raw.split_once("://") else {
        if let Some((host, port)) = scp_like_host_port(raw) {
            resolve_and_check_remote_host_addrs(&host, port, allow_local)?;
        }
        return Ok(Vec::new());
    };
    let scheme_lower = scheme.to_ascii_lowercase();
    let Some(default_port) = scheme_default_port(&scheme_lower) else {
        return Ok(Vec::new());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let (host, port) = parse_host_port(host_port, default_port)
        .ok_or_else(|| "git remote url has an invalid authority".to_string())?;
    if host.parse::<IpAddr>().is_ok() {
        return Ok(Vec::new());
    }
    let addrs = resolve_and_check_remote_host_addrs(&host, port, allow_local)?;
    if !matches!(scheme_lower.as_str(), "http" | "https") {
        return Ok(Vec::new());
    }
    let ips = addrs
        .iter()
        .map(|ip| match ip {
            IpAddr::V4(_) => ip.to_string(),
            IpAddr::V6(_) => format!("[{ip}]"),
        })
        .collect::<Vec<_>>()
        .join(",");
    Ok(vec![format!("{host}:{port}:{ips}")])
}

fn resolve_and_check_remote_host_addrs(
    host: &str,
    port: u16,
    allow_local: bool,
) -> Result<Vec<IpAddr>, String> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("git remote url host {host:?} could not be resolved: {e}"))?;
    let mut resolved = Vec::new();
    for addr in addrs {
        let ip = addr.ip();
        if is_forbidden_ip(ip) && !(allow_local && is_loopback_ip(ip)) {
            return Err(ssrf_blocked_error(ip));
        }
        if !resolved.contains(&ip) {
            resolved.push(ip);
        }
    }
    if resolved.is_empty() {
        return Err(format!(
            "git remote url host {host:?} resolved to no addresses"
        ));
    }
    Ok(resolved)
}

/// Normalize a path prefix for segment-boundary comparison (#31).
///
/// Strips leading `./`, leading/trailing `/`, and collapses repeated `/`.
/// Returns an empty string for a path that normalizes to the root.
#[must_use]
pub fn normalize_path_prefix(raw: &str) -> String {
    let mut s = raw.trim();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    let mut out = String::with_capacity(s.len());
    let mut prev_slash = false;
    for c in s.chars() {
        if c == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(c);
            prev_slash = false;
        }
    }
    out.trim_matches('/').to_string()
}

/// Segment-boundary path overlap (#31).
///
/// Unlike a raw `starts_with`, `"server/internal/api"` does **not** overlap
/// `"server/internal/apiclient/foo.go"`: two paths overlap only when they are
/// equal or one is a directory prefix of the other followed by `/`. An empty
/// or `.` normalized path is the root and overlaps every path.
#[must_use]
pub fn path_prefix_overlaps(a_raw: &str, b_raw: &str) -> bool {
    let a = normalize_path_prefix(a_raw);
    let b = normalize_path_prefix(b_raw);
    if a.is_empty() || a == "." || b.is_empty() || b == "." {
        return true;
    }
    a == b || a.starts_with(&format!("{b}/")) || b.starts_with(&format!("{a}/"))
}

// ---------------------------------------------------------------------------
// Core structs
// ---------------------------------------------------------------------------

/// Access policy for `GET /{owner}/{repo}/bundles/*` static bundle-uri files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BundleAccess {
    /// Require standard repository Read authentication (fail-closed default).
    Authenticated {},
    /// Allow unauthenticated read-only access to static bundle files
    /// (`list`, `base.bundle`, `inc-*.bundle`) for public mirrors and
    /// GitHub-hosted CI runners.
    PublicRead {},
}

impl Default for BundleAccess {
    fn default() -> Self {
        Self::Authenticated {}
    }
}

impl BundleAccess {
    #[must_use]
    pub fn is_default(&self) -> bool {
        matches!(self, Self::Authenticated {})
    }
}

/// Repository configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoConfig {
    pub owner: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// ID of the registered Data Plane node that owns this repository's ODB.
    /// Empty means the default Data Plane (`--dp-url` / the all-in-one local
    /// plane). Adding this field with `#[serde(default)]` keeps existing live
    /// `cp-state` documents (which lack the key) 100% compatible.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub data_plane_node_id: String,
    #[serde(default = "default_main_branch")]
    pub default_branch: String,
    pub mode: RepoModeKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mirror_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bundle_uri: String,
    #[serde(default, skip_serializing_if = "BundleAccess::is_default")]
    pub bundle_access: BundleAccess,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub github_webhook_secret: String,
    #[serde(default)]
    pub hide_ref_prefixes: Vec<String>,
    #[serde(default)]
    pub protected_paths: Vec<String>,
    #[serde(default)]
    pub hotspot_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub privacy_literals: Vec<String>,
    #[serde(default)]
    pub reject_ai_trailer: bool,
    /// Repo-level lease enforcement (#31). Defaults to warn-only; setting
    /// `enforce_on_push` hard-rejects pushes that collide with another
    /// principal's active lease even without `strict-lease=true`.
    #[serde(default)]
    pub lease_enforcement: LeaseEnforcement,
    /// Max single blob size in bytes; 0 means the 5 MiB default.
    #[serde(default)]
    pub max_blob_bytes: u64,
    /// Max total bytes scanned per push; 0 means the 16 MiB default.
    #[serde(default)]
    pub max_scan_bytes: u64,
    /// Additional bounded custom secret rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_rules: Vec<CustomScanRule>,
    /// Glob whitelist of paths skipped during diff content scanning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scan_exclude_globs: Vec<String>,
    /// Required exact-head checks for the #32 proof gate. Empty means the
    /// legacy gate behaviour (no mandatory checks). Merged with the
    /// `.graft/policy.json` overlay and folded into `policy_hash`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_checks: Vec<String>,
    /// Optional `owner/repo` GitHub slug for shadow write-through PR sync when
    /// `upstream_url` is a local bare path or custom remote.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub github_repo: String,
    /// Optional GitHub REST API base (mock servers / LAN proxies). Empty means
    /// the CP global override / `GRAFT_GITHUB_API_BASE` / `gh`/api.github.com.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub github_api_base: String,
    /// Closed/merged change retention window in seconds (#15). `0` retains
    /// archived changes indefinitely; positive values prune archived changes
    /// older than `now - window` during load, WAL compaction, and maintenance.
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub closed_change_retention_seconds: u64,
    pub created_at: Timestamp,
}

/// Default maximum blob size (`5 MiB`) when `max_blob_bytes` is zero.
pub const DEFAULT_MAX_BLOB_BYTES: u64 = 5 * 1024 * 1024;
/// Default maximum total scan budget (`16 MiB`) when `max_scan_bytes` is zero.
pub const DEFAULT_MAX_SCAN_BYTES: u64 = 16 * 1024 * 1024;

fn default_main_branch() -> String {
    "main".to_string()
}

impl RepoConfig {
    #[must_use]
    pub fn full_name(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }

    /// Apply defaults and validate, mirroring `RepoConfig.Normalize`.
    pub fn normalize(&mut self) -> Result<(), ModelError> {
        if !valid_segment(&self.owner) || !valid_segment(&self.name) {
            return Err(ModelError::InvalidRepoIdentity(
                self.owner.clone(),
                self.name.clone(),
            ));
        }
        if self.default_branch.is_empty() {
            self.default_branch = "main".to_string();
        }
        self.description = self.description.trim().chars().take(240).collect();
        if !valid_branch_name(&self.default_branch) {
            return Err(ModelError::InvalidDefaultBranch(
                self.default_branch.clone(),
            ));
        }
        // Go treats the zero Mode string specially before validation; the Rust
        // enum cannot represent the empty string, so callers construct via
        // `with_default_mode` when the mode is genuinely unset.
        if !self.mode.is_valid() {
            return Err(ModelError::InvalidRepoMode(self.mode.as_str().to_string()));
        }
        if !self.upstream_url.is_empty() {
            validate_repo_upstream_url(&self.upstream_url)
                .map_err(|_| ModelError::InvalidUpstreamUrl(self.upstream_url.clone()))?;
        }
        if !self.github_repo.is_empty() && !is_valid_github_repo_slug(&self.github_repo) {
            return Err(ModelError::InvalidGithubRepo(self.github_repo.clone()));
        }
        if self.hide_ref_prefixes.is_empty() {
            self.hide_ref_prefixes = default_string_list(DEFAULT_HIDDEN_REF_PREFIXES);
        }
        // The persona path sets are product-specific: only the canonical
        // `nwverse/persona` repository inherits them automatically. Every
        // other repo gets the clean generic `.graft/` guard and no hotspots
        // unless the caller configured them explicitly.
        let is_persona = self.owner == "nwverse" && self.name == "persona";
        if self.protected_paths.is_empty() {
            let defaults = if is_persona {
                DEFAULT_PROTECTED_PATHS
            } else {
                GENERIC_PROTECTED_PATHS
            };
            self.protected_paths = default_string_list(defaults);
        }
        if self.hotspot_paths.is_empty() && is_persona {
            self.hotspot_paths = default_string_list(DEFAULT_HOTSPOT_PATHS);
        }
        for rule in &self.custom_rules {
            if rule.id.trim().is_empty() {
                return Err(ModelError::InvalidCustomRule(
                    "custom_rules entry has empty id".to_string(),
                ));
            }
        }
        if let Err(err) = crate::policy::compile_custom_rules(&self.custom_rules) {
            return Err(ModelError::InvalidCustomRule(err));
        }
        if self.created_at.is_zero() {
            self.created_at = Timestamp::now_utc();
        }
        Ok(())
    }

    /// Construct a config whose mode follows the Go zero-value rule: an
    /// explicit upstream implies `shadow_read_only`, otherwise `primary`.
    #[must_use]
    pub fn new(
        owner: impl Into<String>,
        name: impl Into<String>,
        upstream_url: Option<String>,
    ) -> Self {
        let upstream = upstream_url.unwrap_or_default();
        let mode = if upstream.is_empty() {
            RepoModeKind::Primary
        } else {
            RepoModeKind::ShadowReadOnly
        };
        Self {
            owner: owner.into(),
            name: name.into(),
            description: String::new(),
            data_plane_node_id: String::new(),
            default_branch: "main".to_string(),
            mode,
            upstream_url: upstream,
            mirror_url: String::new(),
            bundle_uri: String::new(),
            bundle_access: BundleAccess::default(),
            github_webhook_secret: String::new(),
            hide_ref_prefixes: Vec::new(),
            protected_paths: Vec::new(),
            hotspot_paths: Vec::new(),
            privacy_literals: Vec::new(),
            reject_ai_trailer: false,
            lease_enforcement: LeaseEnforcement::default(),
            max_blob_bytes: 0,
            max_scan_bytes: 0,
            custom_rules: Vec::new(),
            scan_exclude_globs: Vec::new(),
            required_checks: Vec::new(),
            github_repo: String::new(),
            github_api_base: String::new(),
            closed_change_retention_seconds: 0,
            created_at: Timestamp::default(),
        }
    }
}

/// Partial update payload for `PATCH /api/v1/repos/{owner}/{repo}` (#21).
///
/// Every field is optional; `None` leaves the stored value unchanged. `owner`
/// and `name` are immutable identity fields: supplying one that differs from
/// the URL coordinate is rejected by the store with `400`. The struct has at
/// most one boolean field so it stays clear of the closed-ADT Cartesian rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPatch {
    /// Immutable owner; only accepted when equal to the URL owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Immutable repository name; only accepted when equal to the URL name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<RepoModeKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_access: Option<BundleAccess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_webhook_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hide_ref_prefixes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hotspot_paths: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_checks: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_exclude_globs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reject_ai_trailer: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_enforcement: Option<LeaseEnforcement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_plane_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_change_retention_seconds: Option<u64>,
}

impl RepoPatch {
    /// True when the patch carries no mutable field at all (identity-only
    /// fields are still validated by the store).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.owner.is_none()
            && self.name.is_none()
            && self.description.is_none()
            && self.default_branch.is_none()
            && self.mode.is_none()
            && self.upstream_url.is_none()
            && self.bundle_uri.is_none()
            && self.bundle_access.is_none()
            && self.github_webhook_secret.is_none()
            && self.github_repo.is_none()
            && self.hide_ref_prefixes.is_none()
            && self.hotspot_paths.is_none()
            && self.required_checks.is_none()
            && self.scan_exclude_globs.is_none()
            && self.reject_ai_trailer.is_none()
            && self.lease_enforcement.is_none()
            && self.data_plane_node_id.is_none()
            && self.closed_change_retention_seconds.is_none()
    }
}

/// Mergeability result for one change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mergeability {
    pub kind: MergeabilityKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub head_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub result_tree_oid: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflict_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub mechanical_only: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// A human or automated principal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub kind: PrincipalKind,
    pub login: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub machine_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_id: String,
    /// Server-bound RBAC role. Present only when the principal was resolved
    /// from a verified token; client-supplied roles are never trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
}

/// One change / pull request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub number: i64,
    pub change_id: String,
    pub title: String,
    pub source_ref: String,
    pub target_branch: String,
    pub base_oid: String,
    pub head_oid: String,
    pub state: ChangeStateKind,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub draft: bool,
    pub author: Principal,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub claim_issue: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub touched_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deleted_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blast_modules: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub core_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hotspot_hits: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_hits: Vec<String>,
    pub mergeability: Mergeability,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub train_position: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub speculative_tree_oid: String,
    /// Minted speculative train commit OID for the current materialization.
    /// Preserved across repeated materialize/execute calls while the
    /// `(parent, tree)` pair is unchanged so attestations stay valid.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub speculative_commit_oid: String,
    /// Head OID at which this change was evicted from the speculative train.
    /// The change stays `open`/`queued`; it is excluded until a new commit is
    /// pushed (which changes `head_oid` and clears the stale eviction marker).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub train_evicted_head_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub merged_commit_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_url: String,
    /// GitHub PR number synced by shadow write-through (#34).
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub upstream_pr_number: i64,
    pub updated_at: Timestamp,
}

/// An enforceable ownership lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub id: String,
    pub scope_kind: LeaseScopeKind,
    pub scope_value: String,
    pub holder: Principal,
    pub acquired_at: Timestamp,
    pub expires_at: Timestamp,
}

/// An exact-head verification attestation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    pub id: String,
    pub check_id: String,
    pub base_oid: String,
    pub head_oid: String,
    pub policy_hash: String,
    pub verdict: AttestationVerdictKind,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub base_also_failed: bool,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub duration_ms: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub artifact_digest: String,
    /// Authenticated principal that recorded this attestation/check-run
    /// (server-owned; bound from the token/HTTP principal, never the body).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub created_by: String,
    pub recorded_at: Timestamp,
}

/// Review decision state for a pull request / change (#20).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReviewStateKind {
    #[serde(rename = "approved")]
    Approved,
    #[serde(rename = "changes_requested")]
    ChangesRequested,
    #[serde(rename = "commented")]
    Commented,
    #[serde(rename = "dismissed")]
    Dismissed,
}

impl ReviewStateKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::ChangesRequested => "changes_requested",
            Self::Commented => "commented",
            Self::Dismissed => "dismissed",
        }
    }

    pub fn from_wire(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "approve" | "approved" => Some(Self::Approved),
            "request_changes" | "changes_requested" => Some(Self::ChangesRequested),
            "comment" | "commented" => Some(Self::Commented),
            "dismiss" | "dismissed" => Some(Self::Dismissed),
            _ => None,
        }
    }
}

/// Persisted pull request review record (#20).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullReview {
    pub id: String,
    pub change_number: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub commit_id: String,
    pub state: ReviewStateKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body: String,
    pub author: Principal,
    pub submitted_at: Timestamp,
}

/// Persisted pull request conversation or inline diff comment (#20).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullComment {
    pub id: String,
    pub change_number: i64,
    pub body: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub commit_id: String,
    pub author: Principal,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Policy evaluation verdict (CP-facing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVerdict {
    pub kind: PolicyVerdictKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub core_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blast_modules: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hotspot_hits: Vec<String>,
    pub policy_hash: String,
}

/// Closed conflict classification for a pairwise overlap, eliminating the
/// impossible `(merge_conflict: false, mechanical_only: true)` Cartesian state
/// while preserving exact JSON wire compatibility with Go `model.OverlapPair`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "OverlapConflictWire", into = "OverlapConflictWire")]
pub enum OverlapConflict {
    None {},
    MechanicalOnly {},
    SemanticConflict {},
}

impl Default for OverlapConflict {
    fn default() -> Self {
        Self::None {}
    }
}

#[derive(Serialize, Deserialize)]
struct OverlapConflictWire {
    #[serde(default)]
    merge_conflict: bool,
    #[serde(default, skip_serializing_if = "is_default")]
    mechanical_only: bool,
}

impl TryFrom<OverlapConflictWire> for OverlapConflict {
    type Error = &'static str;

    fn try_from(w: OverlapConflictWire) -> Result<Self, Self::Error> {
        match (w.merge_conflict, w.mechanical_only) {
            (false, false) => Ok(Self::None {}),
            (true, true) => Ok(Self::MechanicalOnly {}),
            (true, false) => Ok(Self::SemanticConflict {}),
            (false, true) => Err("mechanical_only requires merge_conflict=true"),
        }
    }
}

impl From<OverlapConflict> for OverlapConflictWire {
    fn from(c: OverlapConflict) -> Self {
        match c {
            OverlapConflict::None {} => Self {
                merge_conflict: false,
                mechanical_only: false,
            },
            OverlapConflict::MechanicalOnly {} => Self {
                merge_conflict: true,
                mechanical_only: true,
            },
            OverlapConflict::SemanticConflict {} => Self {
                merge_conflict: true,
                mechanical_only: false,
            },
        }
    }
}

/// Pairwise overlap between two changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlapPair {
    pub change_a: i64,
    pub change_b: i64,
    pub title_a: String,
    pub title_b: String,
    pub shared_paths: Vec<String>,
    #[serde(flatten)]
    pub conflict: OverlapConflict,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflict_paths: Vec<String>,
}

/// Hotspot contention summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotspotContention {
    pub hotspot: String,
    pub changes: Vec<i64>,
}

/// Why an active change is flagged as referencing a path deleted by another
/// active change (#28).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DanglingReferenceReason {
    /// The sibling change directly touches or modifies the deleted path.
    TouchedDeletedPath {},
    /// A file touched by the sibling change still references the deleted path
    /// or module symbol in its blob content.
    ContentReference { referencing_path: String },
}

/// Alert emitted when one active change deletes a path that another active
/// change still touches or references (#28).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DanglingDeletionAlert {
    pub deleted_path: String,
    pub deleted_by: i64,
    pub referenced_by: i64,
    pub reason: DanglingReferenceReason,
}

/// Category of cumulative blast/budget threshold breach across active
/// changes (#28).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BudgetAlertKind {
    HotspotContention {},
    CumulativeTouchedPaths {},
    CumulativeDeletions {},
    CoreBlastSpread {},
}

/// Alert emitted when active changes exceed a cumulative blast or budget
/// threshold (#28).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetThresholdAlert {
    #[serde(flatten)]
    pub kind: BudgetAlertKind,
    pub target: String,
    pub current: u64,
    pub threshold: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<i64>,
    pub summary: String,
}

/// Radar report for a repository.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RadarReport {
    pub repo: String,
    pub base_branch: String,
    pub base_oid: String,
    pub active_changes: i64,
    pub pair_overlaps: Vec<OverlapPair>,
    pub hotspot_contention: Vec<HotspotContention>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dangling_deletions: Vec<DanglingDeletionAlert>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub budget_alerts: Vec<BudgetThresholdAlert>,
    pub generated_at: Timestamp,
}

/// One train entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrainEntry {
    pub position: i64,
    pub change_number: i64,
    pub change_id: String,
    pub title: String,
    pub base_oid: String,
    pub head_oid: String,
    pub status: TrainEntryStatus,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cumulative_tree_oid: String,
    /// Minted speculative commit OID at this slot (zero-worktree train).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub speculative_commit_oid: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflict_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub mechanical_only: bool,
    /// Paths deterministically auto-resolved by the Data Plane in this slot
    /// (#26). Empty for ordinary clean/blocked/draft entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auto_resolved_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hotspot_hits: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// Train report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrainReport {
    pub repo: String,
    pub base_branch: String,
    pub base_oid: String,
    pub final_tree_oid: String,
    pub clean_count: i64,
    pub blocked_count: i64,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub cumulative_hotspots: std::collections::BTreeMap<String, Vec<i64>>,
    pub entries: Vec<TrainEntry>,
    pub generated_at: Timestamp,
}

/// Result of one `execute_train` pass: the atomic landing prefix, evicted
/// changes and the policy triple they were judged against (#25).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrainExecutionReport {
    pub repo: String,
    pub base_branch: String,
    /// Live base OID the pass started from.
    pub old_base_oid: String,
    /// Live base OID after the atomic land (unchanged if nothing landed).
    pub new_base_oid: String,
    pub policy_hash: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub landed_numbers: Vec<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evicted_numbers: Vec<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<TrainEntry>,
}

/// Advisory path-level verdict for whether fast-forward `main` movement since a
/// prior verification base touched any path overlapping a speculative batch.
///
/// `DisjointClean` is strictly a **path-disjoint scheduling signal** — it does
/// not prove cross-file semantic compatibility (e.g. Go/Rust signature changes
/// or global repo invariants) and MUST NOT be used alone to bypass required CI
/// or exact-base verification gates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MainDriftVerdict {
    Unchanged {},
    DisjointClean {},
    Overlapping { overlapping_paths: Vec<String> },
    Unverifiable { reason: String },
}

/// Request parameters for `POST /api/v1/repos/{owner}/{repo}/train/plan`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrainBatchRequest {
    /// Ordered candidate change numbers (empty => all active non-draft changes).
    #[serde(default)]
    pub changes: Vec<i64>,
    /// Maximum clean changes to include in the batch (0 => default 16, cap 64).
    #[serde(default)]
    pub max_batch: usize,
    /// When true, mints one combined speculative commit pinned at
    /// `refs/graft/train/batch/<digest12>` for single-run CI verification.
    #[serde(default)]
    pub materialize: bool,
    /// Optional prior `base_oid` to verify whether `main` drift is strictly
    /// path-disjoint from this batch.
    #[serde(default)]
    pub previous_base_oid: String,
}

/// Request parameters for `POST /api/v1/repos/{owner}/{repo}/train/plan/execute`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrainBatchExecuteRequest {
    /// Ordered candidate change numbers whose live batch must match `batch_digest`.
    #[serde(default)]
    pub changes: Vec<i64>,
    /// Cryptographic `batch_digest` returned by `POST .../train/plan`.
    #[serde(default)]
    pub batch_digest: String,
    /// Optional explicit optimistic lock on the default branch `base_oid`.
    #[serde(default)]
    pub base_oid: String,
}

/// Result of an atomic verified batch train execute (`CAP-19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrainBatchExecuteReport {
    pub repo: String,
    pub base_oid: String,
    pub new_base_oid: String,
    pub batch_digest: String,
    pub speculative_commit_oid: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub landed_changes: Vec<i64>,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub released_leases: usize,
}

/// Deterministic speculative batch plan with cryptographic provenance binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrainBatchPlan {
    pub repo: String,
    pub base_branch: String,
    pub base_oid: String,
    pub policy_hash: String,
    pub final_tree_oid: String,
    /// SHA-256 binding `(base_oid, policy_hash, final_tree_oid, included [(num, head_oid)])`.
    pub batch_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub speculative_commit_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub speculative_ref: String,
    pub included: Vec<TrainEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded: Vec<TrainEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub touched_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift_verdict: Option<MainDriftVerdict>,
    pub generated_at: Timestamp,
}

/// Binary-search bisection plan (`O(log2 N)`) splitting a semantically failing
/// speculative batch into two ready-to-verify halves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrainBisectPlan {
    pub repo: String,
    pub base_oid: String,
    pub input_changes: Vec<i64>,
    pub split_index: usize,
    pub left: TrainBatchPlan,
    pub right: TrainBatchPlan,
}

/// Compact shadow-sync status.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowStatus {
    pub repo: String,
    pub upstream_url: String,
    pub mode: RepoModeKind,
    pub last_sync_at: Timestamp,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    pub base_branch: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base_oid: String,
    pub upstream_ref_count: i64,
    pub kept_ref_count: i64,
    pub hidden_ref_count: i64,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub hidden_prefix_counts: std::collections::BTreeMap<String, i64>,
    pub repo_disk_bytes: i64,
    pub open_pr_count: i64,
    pub clean_pr_count: i64,
    pub conflict_pr_count: i64,
    pub overlap_pair_count: i64,
    pub hotspot_contention: i64,
    pub train_clean_count: i64,
    pub train_blocked_count: i64,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub pruned_pr_refs: i64,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub etag_hit: bool,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub sync_duration_ms: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drift_alerts: Vec<String>,
}

impl ShadowStatus {
    /// Initial zero-value shadow status stamped from `cfg`.
    #[must_use]
    pub fn empty_for(cfg: &RepoConfig) -> Self {
        Self {
            repo: cfg.full_name(),
            upstream_url: cfg.upstream_url.clone(),
            mode: cfg.mode,
            last_sync_at: Timestamp::now_utc(),
            last_error: String::new(),
            base_branch: cfg.default_branch.clone(),
            base_oid: String::new(),
            upstream_ref_count: 0,
            kept_ref_count: 0,
            hidden_ref_count: 0,
            hidden_prefix_counts: std::collections::BTreeMap::new(),
            repo_disk_bytes: 0,
            open_pr_count: 0,
            clean_pr_count: 0,
            conflict_pr_count: 0,
            overlap_pair_count: 0,
            hotspot_contention: 0,
            train_clean_count: 0,
            train_blocked_count: 0,
            pruned_pr_refs: 0,
            etag_hit: false,
            sync_duration_ms: 0,
            warnings: Vec::new(),
            drift_alerts: Vec::new(),
        }
    }
}

/// One point-in-time shadow observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowSnapshot {
    pub synced_at: Timestamp,
    pub base_oid: String,
    pub repo_disk_bytes: i64,
    pub hidden_ref_count: i64,
    pub open_pr_count: i64,
    pub conflict_pr_count: i64,
    pub overlap_pair_count: i64,
    pub hotspot_contention: i64,
    pub train_clean_count: i64,
    pub train_blocked_count: i64,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub etag_hit: bool,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub pruned_pr_refs: i64,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub sync_duration_ms: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alerted_prs: Vec<i64>,
}

/// Deterministic follow-up classification for a previously drift-alerted PR (#37).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DriftOutcome {
    /// PR stayed open and resolved the alerted conflict/overlap prior to landing.
    ConflictResolved {},
    /// PR was closed without merging after the drift alert.
    ClosedWithoutMerge {},
    /// PR merged and a failing attestation was recorded on its head or the new base.
    MainRegressionConfirmed {},
    /// PR merged after revising its head commit following the drift alert.
    MergedAfterFix {},
    /// PR merged at the exact alerted head commit with no failing check (false positive).
    MergedUnchanged {},
    /// Pre-#37 legacy ledger record (or pruned change) where merged vs closed was not split.
    ClosedOrMergedLegacy {},
}

impl DriftOutcome {
    /// Canonical snake_case outcome string stored in `DriftHitRecord.outcome`.
    #[must_use]
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::ConflictResolved {} => "conflict_resolved",
            Self::ClosedWithoutMerge {} => "closed_without_merge",
            Self::MainRegressionConfirmed {} => "main_regression_confirmed",
            Self::MergedAfterFix {} => "merged_after_fix",
            Self::MergedUnchanged {} => "merged_unchanged",
            Self::ClosedOrMergedLegacy {} => "closed_or_merged_after_alert",
        }
    }

    /// Parse legacy or current `DriftHitRecord.outcome` strings deterministically.
    #[must_use]
    pub fn from_wire(raw: &str) -> Self {
        match raw.trim() {
            "conflict_resolved" => Self::ConflictResolved {},
            "closed_without_merge" => Self::ClosedWithoutMerge {},
            "main_regression_confirmed" => Self::MainRegressionConfirmed {},
            "merged_after_fix" => Self::MergedAfterFix {},
            "merged_unchanged" => Self::MergedUnchanged {},
            _ => Self::ClosedOrMergedLegacy {},
        }
    }

    /// True when this reconciled outcome corroborates the drift prediction.
    #[must_use]
    pub fn is_predicted_hit(self) -> bool {
        matches!(
            self,
            Self::ConflictResolved {}
                | Self::ClosedWithoutMerge {}
                | Self::MainRegressionConfirmed {}
                | Self::MergedAfterFix {}
        )
    }

    /// True when this reconciled outcome represents a false-positive alert.
    #[must_use]
    pub fn is_false_positive(self) -> bool {
        matches!(self, Self::MergedUnchanged {})
    }

    /// True when the risk was intercepted before landing on the target branch.
    #[must_use]
    pub fn is_early_interception(self) -> bool {
        matches!(
            self,
            Self::ConflictResolved {} | Self::ClosedWithoutMerge {}
        )
    }
}

/// Follow-up record for a previously flagged PR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftHitRecord {
    pub observed_at: Timestamp,
    pub pr_number: i64,
    pub base_oid: String,
    pub previous_alerts: Vec<String>,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_kind: Option<DriftOutcome>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub alerted_head_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resolved_head_oid: String,
}

impl DriftHitRecord {
    /// Return the typed [`DriftOutcome`], falling back to parsing `outcome` for
    /// pre-#37 persisted ledger entries.
    #[must_use]
    pub fn resolved_outcome(&self) -> DriftOutcome {
        self.outcome_kind
            .unwrap_or_else(|| DriftOutcome::from_wire(&self.outcome))
    }
}

/// Causal basis for interpreting a [`ShadowReport`]'s follow-up ledger.
///
/// A `shadow_read_only` repository never comments on, blocks, or modifies
/// upstream PRs, so follow-up outcomes are strictly passive post-hoc
/// correlation and must never be reported as causal interception.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ShadowObservationBasis {
    /// Read-only shadow polling with zero outbound notifications or gating.
    PassiveShadowCorrelation {},
    /// Active Graft enforcement (`primary` / `shadow_active`) with gating.
    ActiveEnforcement {},
}

impl Default for ShadowObservationBasis {
    fn default() -> Self {
        Self::PassiveShadowCorrelation {}
    }
}

/// Rolling shadow report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowReport {
    pub repo: String,
    #[serde(default)]
    pub observation_basis: ShadowObservationBasis,
    pub samples_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_start: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_end: Option<Timestamp>,
    pub avg_sync_duration_ms: i64,
    pub etag_hit_count: i64,
    pub etag_hit_rate: f64,
    pub latest_disk_bytes: i64,
    pub hidden_ref_count: i64,
    pub total_alerted_prs: i64,
    pub confirmed_followups: i64,
    #[serde(default)]
    pub classified_followup_count: i64,
    #[serde(default)]
    pub predicted_hits: i64,
    #[serde(default)]
    pub false_positives: i64,
    #[serde(default)]
    pub prediction_hit_rate: f64,
    #[serde(default)]
    pub prediction_hit_rate_all_followups: f64,
    #[serde(default)]
    pub observed_pre_merge_resolution_count: i64,
    #[serde(default)]
    pub observed_pre_merge_resolution_rate: f64,
    #[serde(default)]
    pub early_interception_count: i64,
    #[serde(default)]
    pub early_interception_rate: f64,
    #[serde(default)]
    pub resolved_before_merge_count: i64,
    #[serde(default)]
    pub closed_without_merge_count: i64,
    #[serde(default)]
    pub main_regression_confirmed_count: i64,
    #[serde(default)]
    pub merged_after_fix_count: i64,
    #[serde(default)]
    pub merged_unchanged_count: i64,
    #[serde(default)]
    pub legacy_followup_count: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_snapshots: Vec<ShadowSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drift_ledger: Vec<DriftHitRecord>,
}

/// Artifact metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactMeta {
    pub digest: String,
    pub filename: String,
    pub content_type: String,
    pub size_bytes: i64,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub change_number: i64,
    pub created_at: Timestamp,
}

/// Domain event envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub seq: i64,
    #[serde(rename = "type")]
    pub kind: String,
    pub repo: String,
    pub at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_segment_matches_go() {
        assert!(valid_segment("nwverse"));
        assert!(valid_segment("persona-2"));
        assert!(valid_segment("a_b.c"));
        assert!(!valid_segment(""));
        assert!(!valid_segment("."));
        assert!(!valid_segment(".."));
        assert!(!valid_segment("../etc"));
        assert!(!valid_segment("a/b"));
        assert!(!valid_segment("a b"));
    }

    #[test]
    fn git_remote_url_and_revision_validators_reject_option_injection() {
        assert!(validate_git_remote_url("https://github.com/o/r.git").is_ok());
        assert!(validate_git_remote_url("http://127.0.0.1:8080/o/r.git").is_err());
        assert!(
            validate_git_remote_url_with_local_opt_in("http://127.0.0.1:8080/o/r.git", true)
                .is_ok()
        );
        assert!(validate_git_remote_url("file:///tmp/r.git").is_ok());
        assert!(validate_git_remote_url("/tmp/r.git").is_ok());
        assert!(validate_git_remote_url("--upload-pack=sh -c 'touch /tmp/pwned'").is_err());
        assert!(validate_git_remote_url("-c core.sshCommand=sh").is_err());
        assert!(validate_git_remote_url("ext::sh -c id").is_err());
        assert!(validate_git_remote_url("fd::3").is_err());
        assert!(validate_git_remote_url("helper::payload").is_err());
        assert!(validate_git_remote_url("").is_err());
        assert!(validate_git_remote_url("https://example.com/a b").is_err());

        assert!(validate_git_revision("refs/heads/main").is_ok());
        assert!(validate_git_revision(&"a".repeat(40)).is_ok());
        assert!(validate_git_revision("--output=/tmp/x").is_err());
        assert!(validate_git_revision("main..other").is_err());
        assert!(validate_git_revision("").is_err());
        assert!(validate_git_revision("main\n--exec").is_err());
        assert!(is_hex_oid(&"a".repeat(40)));
        assert!(!is_hex_oid("h1"));
    }

    #[test]
    fn valid_segment_rejects_leading_dot_and_git_suffix() {
        assert!(!valid_segment(".hidden"));
        assert!(!valid_segment("repo.git"));
        assert!(!valid_segment("a.git/x")); // slash already rejected
        assert!(valid_segment("repo.gitx"));
        assert!(!valid_segment(&"a".repeat(101)));
        assert!(valid_segment(&"a".repeat(100)));
    }

    #[test]
    fn path_prefix_boundary_proof_31() {
        // The exact proof from issue #31.
        assert!(path_prefix_overlaps(
            "server/internal/api",
            "server/internal/api"
        ));
        assert!(path_prefix_overlaps(
            "server/internal/api",
            "server/internal/api/handler.rs"
        ));
        assert!(!path_prefix_overlaps(
            "server/internal/api",
            "server/internal/apiclient/foo.go"
        ));
        assert!(!path_prefix_overlaps(
            "server/internal/api",
            "server/internal/api_v2/bar.rs"
        ));
        // Normalization: leading ./, slashes and collapsed separators.
        assert!(path_prefix_overlaps(
            "./server/internal/api/",
            "/server//internal/api/handler.rs"
        ));
        // Root overlaps everything.
        assert!(path_prefix_overlaps("", "anything/here"));
        assert!(path_prefix_overlaps(".", "anything/here"));
        // A parent prefix overlaps a deeper path in either argument order.
        assert!(path_prefix_overlaps("server", "server/internal/api/x.go"));
        assert!(path_prefix_overlaps("server/internal/api/x.go", "server"));
    }

    #[test]
    fn lease_enforcement_wire_and_legacy_empty() {
        assert_eq!(
            serde_json::to_string(&LeaseEnforcement::WarnOnly {}).unwrap(),
            "\"warn_only\""
        );
        assert_eq!(
            serde_json::to_string(&LeaseEnforcement::EnforceOnPush {}).unwrap(),
            "\"enforce_on_push\""
        );
        // Go zero value "" and missing field both mean warn-only.
        let warn: LeaseEnforcement = serde_json::from_str("\"\"").unwrap();
        assert_eq!(warn, LeaseEnforcement::WarnOnly {});
        let warn2: LeaseEnforcement = serde_json::from_str("\"warn_only\"").unwrap();
        assert_eq!(warn2, LeaseEnforcement::WarnOnly {});
        let enforce: LeaseEnforcement = serde_json::from_str("\"enforce_on_push\"").unwrap();
        assert_eq!(enforce, LeaseEnforcement::EnforceOnPush {});
        assert!(!LeaseEnforcement::default().enforces());
        assert!(LeaseEnforcement::EnforceOnPush {}.enforces());
        // An unknown token fails closed rather than silently defaulting.
        assert!(serde_json::from_str::<LeaseEnforcement>("\"bogus\"").is_err());
    }

    #[test]
    fn repo_config_lease_enforcement_defaults_warn_only() {
        let cfg: RepoConfig = serde_json::from_str(
            r#"{"owner":"nwverse","name":"persona","mode":"primary","created_at":"2026-12-18T00:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(cfg.lease_enforcement, LeaseEnforcement::WarnOnly {});
        let enforced: RepoConfig = serde_json::from_str(
            r#"{"owner":"o","name":"r","mode":"primary","lease_enforcement":"enforce_on_push","created_at":"2026-12-18T00:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(
            enforced.lease_enforcement,
            LeaseEnforcement::EnforceOnPush {}
        );
        // Legacy Go empty string loads as warn-only with zero errors.
        let legacy: RepoConfig = serde_json::from_str(
            r#"{"owner":"nwverse","name":"persona","mode":"primary","lease_enforcement":"","created_at":"2026-12-18T00:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(legacy.lease_enforcement, LeaseEnforcement::WarnOnly {});
    }

    #[test]
    fn timestamp_formats_match_go_rfc3339nano() {
        let t = Timestamp::utc(2026, 12, 18, 10, 20, 30, 123_456_789);
        assert_eq!(t.to_rfc3339_nano_utc(), "2026-12-18T10:20:30.123456789Z");

        let t = Timestamp::utc(2026, 12, 18, 10, 20, 30, 123_400_000);
        assert_eq!(t.to_rfc3339_nano_utc(), "2026-12-18T10:20:30.1234Z");

        let t = Timestamp::utc(2026, 12, 18, 10, 20, 30, 0);
        assert_eq!(t.to_rfc3339_nano_utc(), "2026-12-18T10:20:30Z");

        // Parsed +08:00 preserves display offset but UTC signing form is Z.
        let parsed = Timestamp::parse("2026-12-18T18:20:30.1234+08:00").unwrap();
        assert_eq!(
            parsed.to_rfc3339_nano_display(),
            "2026-12-18T18:20:30.1234+08:00"
        );
        assert_eq!(parsed.to_rfc3339_nano_utc(), "2026-12-18T10:20:30.1234Z");

        let neg = Timestamp::parse("2026-12-18T05:20:30-05:00").unwrap();
        assert_eq!(neg.to_rfc3339_nano_utc(), "2026-12-18T10:20:30Z");
        assert_eq!(neg.to_rfc3339_nano_display(), "2026-12-18T05:20:30-05:00");

        // +00:00 renders as Z (Go rule).
        let z = Timestamp::parse("2026-12-18T10:20:30+00:00").unwrap();
        assert_eq!(z.to_rfc3339_nano_display(), "2026-12-18T10:20:30Z");
    }

    #[test]
    fn timestamp_json_roundtrip() {
        let t = Timestamp::utc(2026, 12, 18, 10, 20, 30, 123_456_789);
        let json = serde_json::to_string(&t).unwrap();
        assert_eq!(json, "\"2026-12-18T10:20:30.123456789Z\"");
        let back: Timestamp = serde_json::from_str(&json).unwrap();
        assert_eq!(back, t);
    }

    #[test]
    fn repo_config_normalize_fills_generic_defaults_for_non_persona() {
        let mut cfg = RepoConfig::new("nwverse", "graft", None);
        cfg.normalize().unwrap();
        assert_eq!(cfg.default_branch, "main");
        assert_eq!(cfg.mode, RepoModeKind::Primary);
        assert_eq!(
            cfg.hide_ref_prefixes.len(),
            DEFAULT_HIDDEN_REF_PREFIXES.len()
        );
        // Generic repos get only the clean `.graft/` guard and no hotspots.
        assert_eq!(cfg.protected_paths, vec![".graft/".to_string()]);
        assert!(cfg.hotspot_paths.is_empty());
        assert!(!cfg.created_at.is_zero());
        assert_eq!(cfg.full_name(), "nwverse/graft");
    }

    #[test]
    fn repo_config_normalize_fills_persona_defaults_only_for_persona() {
        let mut cfg = RepoConfig::new("nwverse", "persona", None);
        cfg.normalize().unwrap();
        assert_eq!(cfg.protected_paths.len(), DEFAULT_PROTECTED_PATHS.len());
        assert_eq!(cfg.hotspot_paths.len(), DEFAULT_HOTSPOT_PATHS.len());

        // Explicit configuration is never replaced by defaults.
        let mut explicit = RepoConfig::new("nwverse", "persona", None);
        explicit.protected_paths = vec!["custom/".to_string()];
        explicit.hotspot_paths = vec!["hot/".to_string()];
        explicit.normalize().unwrap();
        assert_eq!(explicit.protected_paths, vec!["custom/".to_string()]);
        assert_eq!(explicit.hotspot_paths, vec!["hot/".to_string()]);
    }

    #[test]
    fn repo_config_rejects_bad_identity() {
        let mut cfg = RepoConfig::new("..", "x", None);
        assert!(cfg.normalize().is_err());
    }

    #[test]
    fn string_kind_enums_roundtrip_wire_tokens() {
        assert_eq!(
            serde_json::to_string(&RepoModeKind::ShadowReadOnly).unwrap(),
            "\"shadow_read_only\""
        );
        assert_eq!(
            serde_json::to_string(&RepoModeKind::ShadowWriteThrough).unwrap(),
            "\"shadow_write_through\""
        );
        assert_eq!(
            serde_json::to_string(&RepoModeKind::Primary).unwrap(),
            "\"primary\""
        );
        assert_eq!(
            serde_json::to_string(&NodeRole::AllInOne).unwrap(),
            "\"all-in-one\""
        );
        assert_eq!(
            serde_json::to_string(&NodeRole::ControlPlane).unwrap(),
            "\"control-plane\""
        );
        assert_eq!(
            serde_json::to_string(&LeaseScopeKind::PathPrefix).unwrap(),
            "\"path_prefix\""
        );
        assert_eq!(
            serde_json::to_string(&AttestationVerdictKind::InfraError).unwrap(),
            "\"infra_error\""
        );
        assert_eq!(
            serde_json::to_string(&ChangeStateKind::Queued).unwrap(),
            "\"queued\""
        );
        assert_eq!(
            serde_json::to_string(&TrainEntryStatus::Blocked).unwrap(),
            "\"blocked\""
        );
    }

    #[test]
    fn drift_outcome_roundtrip_and_legacy_compat() {
        let legacy: DriftHitRecord = serde_json::from_str(
            r#"{
                "observed_at": "2026-12-25T19:22:37Z",
                "pr_number": 41696,
                "base_oid": "423dd9a49933f993b99497476083a82322688627",
                "previous_alerts": ["overlap"],
                "outcome": "closed_or_merged_after_alert"
            }"#,
        )
        .unwrap();
        assert_eq!(
            legacy.resolved_outcome(),
            DriftOutcome::ClosedOrMergedLegacy {}
        );
        assert!(!legacy.resolved_outcome().is_predicted_hit());
        assert!(!legacy.resolved_outcome().is_false_positive());

        let legacy_resolved: DriftHitRecord = serde_json::from_str(
            r#"{
                "observed_at": "2026-12-25T19:22:37Z",
                "pr_number": 41697,
                "base_oid": "423dd9a49933f993b99497476083a82322688627",
                "previous_alerts": ["conflict"],
                "outcome": "conflict_resolved"
            }"#,
        )
        .unwrap();
        assert_eq!(
            legacy_resolved.resolved_outcome(),
            DriftOutcome::ConflictResolved {}
        );
        assert!(legacy_resolved.resolved_outcome().is_predicted_hit());
        assert!(legacy_resolved.resolved_outcome().is_early_interception());

        let fp = DriftOutcome::MergedUnchanged {};
        let enc = serde_json::to_string(&fp).unwrap();
        assert_eq!(enc, r#"{"kind":"merged_unchanged"}"#);
        let dec: DriftOutcome = serde_json::from_str(&enc).unwrap();
        assert_eq!(dec, fp);
        assert!(dec.is_false_positive());
        assert!(!dec.is_predicted_hit());
    }

    #[test]
    fn timestamp_parse_rejects_non_ascii_and_out_of_range_fields() {
        assert!(Timestamp::parse("€€€€€€€").is_err());
        for bad in [
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2025-02-29T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01T00:00:00+24:00",
            "2026-01-01T00:00:00+00:60",
            "2026-01-01T00:00:00+99999999999999999999:00",
            "2026-01-01T00:00:00+05:00junk",
        ] {
            assert!(Timestamp::parse(bad).is_err(), "must reject {bad}");
        }
        assert!(Timestamp::parse("2024-02-29T12:34:56+05:30").is_ok());
        assert!(Timestamp::parse("2026-01-01T00:00:00-23:59").is_ok());
        assert!(Timestamp::parse("2026-01-01T00:00:00Z").is_ok());
    }

    #[test]
    fn repo_config_normalize_rejects_invalid_custom_rules() {
        let mut cfg = RepoConfig::new("o", "r", None);
        cfg.custom_rules = vec![CustomScanRule {
            id: "bad".into(),
            pattern: "(".repeat(5000),
            description: String::new(),
        }];
        assert!(matches!(
            cfg.normalize(),
            Err(ModelError::InvalidCustomRule(_))
        ));
        let mut cfg2 = RepoConfig::new("o", "r", None);
        cfg2.custom_rules = vec![CustomScanRule {
            id: "ok".into(),
            pattern: "SECRET_[0-9]+".into(),
            description: String::new(),
        }];
        assert!(cfg2.normalize().is_ok());
    }

    #[test]
    fn repo_config_normalize_validates_default_branch_syntax() {
        assert!(valid_branch_name("main"));
        assert!(valid_branch_name("release/v1.2"));
        assert!(valid_branch_name("feat_api-1"));
        assert!(!valid_branch_name(""));
        for bad in [
            "-option",
            "..",
            "a..b",
            "a//b",
            "a/",
            "a.",
            "a/.hidden",
            "a/b.lock",
            "a@{0}",
            "a b",
            "a:b",
            "x\ny",
        ] {
            assert!(!valid_branch_name(bad), "must reject branch {bad:?}");
            let mut cfg = RepoConfig::new("o", "r", None);
            cfg.default_branch = bad.to_string();
            assert!(
                matches!(cfg.normalize(), Err(ModelError::InvalidDefaultBranch(_))),
                "normalize must reject default_branch {bad:?}"
            );
        }
    }

    #[test]
    fn repo_config_normalize_restricts_upstream_transports_by_default() {
        for allowed in ["https://github.com/o/r.git", "http://example.com/o/r.git"] {
            let mut cfg = RepoConfig::new("o", "r", Some(allowed.to_string()));
            assert!(cfg.normalize().is_ok(), "must allow {allowed}");
        }
        for blocked in [
            "file:///tmp/r.git",
            "/tmp/r.git",
            "./r.git",
            "git@github.com:o/r.git",
            "ssh://git@example.com/o/r.git",
            "git://example.com/o/r.git",
            "http://127.0.0.1:9000/o/r.git",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:127.0.0.1]/o/r.git",
        ] {
            let mut cfg = RepoConfig::new("o", "r", Some(blocked.to_string()));
            assert!(
                matches!(cfg.normalize(), Err(ModelError::InvalidUpstreamUrl(_))),
                "must reject {blocked} by default"
            );
        }
    }

    #[test]
    fn upstream_url_ssrf_denylist_blocks_local_and_metadata_by_default() {
        for blocked in [
            "http://127.0.0.1:9000/o/r.git",
            "http://127.1.2.3/o/r.git",
            "http://[::1]:9000/o/r.git",
            "http://[::ffff:127.0.0.1]/o/r.git",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/o/r.git",
            "http://192.168.1.10/o/r.git",
            "http://100.64.0.1/o/r.git",
            "http://192.0.0.192/o/r.git",
            "http://192.0.2.1/o/r.git",
            "http://198.18.0.1/o/r.git",
            "http://198.19.255.254/o/r.git",
            "http://198.51.100.7/o/r.git",
            "http://203.0.113.9/o/r.git",
            "http://0.0.0.0/o/r.git",
            "http://[fe80::1]/o/r.git",
            "http://[fc00::1]/o/r.git",
            "http://localhost:9000/o/r.git",
            "http://LOCALHOST:9000/o/r.git",
            "ssh://git@127.0.0.1/o/r.git",
            "git@127.0.0.1:o/r.git",
        ] {
            assert!(
                validate_repo_upstream_url_with_local_opt_in(blocked, false).is_err(),
                "must reject SSRF upstream {blocked} by default"
            );
        }
        for allowed in [
            "http://127.0.0.1:9000/o/r.git",
            "http://[::1]:9000/o/r.git",
            "http://[::ffff:127.0.0.1]/o/r.git",
            "http://localhost:9000/o/r.git",
        ] {
            assert!(
                validate_repo_upstream_url_with_local_opt_in(allowed, true).is_ok(),
                "loopback opt-in must allow {allowed}"
            );
        }
        for still_blocked in [
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/o/r.git",
            "http://192.168.1.10/o/r.git",
            "http://192.0.0.192/o/r.git",
            "http://198.18.0.1/o/r.git",
            "http://[fe80::1]/o/r.git",
        ] {
            assert!(
                validate_repo_upstream_url_with_local_opt_in(still_blocked, true).is_err(),
                "loopback opt-in must not allow {still_blocked}"
            );
        }
        assert!(
            validate_repo_upstream_url_with_local_opt_in("https://github.com/o/r.git", false)
                .is_ok()
        );
        assert!(
            validate_git_remote_url_with_local_opt_in("http://[::ffff:127.0.0.1]/o/r.git", false)
                .is_err()
        );
    }

    #[test]
    fn resolved_upstream_url_rejects_dns_answer_to_loopback_by_default() {
        assert!(
            validate_repo_upstream_url_with_local_opt_in("http://localhost.:1/o/r.git", false)
                .is_err()
        );
        let err = resolve_and_check_remote_host_addrs("localhost", 1, false)
            .expect_err("DNS answer to loopback must be blocked");
        assert!(err.contains("SSRF policy"), "unexpected error: {err}");
        assert!(
            resolve_and_check_remote_host_addrs("127.0.0.1", 1, true).is_ok(),
            "loopback opt-in must allow resolved loopback DNS"
        );
        assert!(
            validate_repo_upstream_url_resolved_with_local_opt_in(
                "http://[::ffff:127.0.0.1]/o/r.git",
                false
            )
            .is_err()
        );
        assert!(
            validate_repo_upstream_url_resolved_with_local_opt_in(
                "http://localhost:1/o/r.git",
                true
            )
            .is_ok()
        );
    }

    #[test]
    fn upstream_url_rejects_non_canonical_http_paths() {
        for ok in [
            "https://example.com/o/r.git",
            "https://example.com/o/r.git/",
            "http://127.0.0.1:8080/o/r.git",
        ] {
            assert!(
                validate_repo_upstream_url_with_local_opt_in(ok, true).is_ok(),
                "canonical URL must pass: {ok}"
            );
        }
        for bad in [
            "https://example.com/o/r.git?x=1",
            "https://example.com/o/r.git#frag",
            "https://example.com/o/../r.git",
            "https://example.com/o/./r.git",
            "https://example.com//o/r.git",
            "https://example.com/o//r.git",
            "https://example.com/o/r.git//",
            "https://example.com/%2e%2e/r.git",
            "https://example.com/o%2fr.git",
            "https://example.com/o\\r.git",
        ] {
            assert!(
                validate_repo_upstream_url_with_local_opt_in(bad, true).is_err(),
                "non-canonical URL must be rejected: {bad}"
            );
        }
    }

    #[test]
    fn github_repo_slug_validation_shared_and_enforced_by_normalize() {
        assert!(is_valid_github_repo_slug("acme/widgets"));
        assert!(is_valid_github_repo_slug("a_b/c.d-e"));
        for bad in [
            "",
            "acme",
            "acme/",
            "/widgets",
            "acme//widgets",
            "acme/../widgets",
            "acme/widgets/extra",
            "acme/wid gets",
            "acme/widget\u{0}",
        ] {
            assert!(!is_valid_github_repo_slug(bad), "must reject {bad:?}");
        }
        let too_long = format!("{}/{}", "a".repeat(128), "b".repeat(129));
        assert!(!is_valid_github_repo_slug(&too_long));
        let mut cfg = RepoConfig::new("o", "r", None);
        cfg.github_repo = "acme/widgets".to_string();
        assert!(cfg.normalize().is_ok());
        for bad in ["acme", "acme/", "/widgets", "acme/../x", "acme/a b"] {
            let mut cfg = RepoConfig::new("o", "r", None);
            cfg.github_repo = bad.to_string();
            assert!(
                matches!(cfg.normalize(), Err(ModelError::InvalidGithubRepo(_))),
                "normalize must reject github_repo {bad:?}"
            );
        }
        // Empty github_repo remains unset/allowed.
        let mut unset = RepoConfig::new("o", "r", None);
        unset.github_repo.clear();
        assert!(unset.normalize().is_ok());
    }

    #[test]
    fn repo_patch_scan_exclude_globs_is_empty_and_serde() {
        let empty = RepoPatch::default();
        assert!(empty.is_empty());
        assert_eq!(serde_json::to_string(&empty).unwrap(), "{}");

        for globs in [vec!["tests/**".to_string()], Vec::new()] {
            let patch = RepoPatch {
                scan_exclude_globs: Some(globs),
                ..RepoPatch::default()
            };
            assert!(!patch.is_empty());
            let json = serde_json::to_string(&patch).unwrap();
            assert_eq!(serde_json::from_str::<RepoPatch>(&json).unwrap(), patch);
        }
    }

    #[test]
    fn metrics_legacy_json_defaults_new_counters_to_zero() {
        let repo: RepoMetrics = serde_json::from_str(r#"{"git_fetches":3}"#).unwrap();
        assert_eq!(repo.git_fetches, 3);
        assert_eq!(repo.bundle_budget_skipped, 0);
        assert_eq!(repo.bundle_bytes_reclaimed, 0);

        let runtime: RuntimeMetrics = serde_json::from_str(r#"{"http_5xx":2}"#).unwrap();
        assert_eq!(runtime.http_5xx, 2);
        assert_eq!(runtime.webhook_delivered, 0);
        assert_eq!(runtime.webhook_failed, 0);
        assert_eq!(runtime.webhook_dropped, 0);
    }
}
