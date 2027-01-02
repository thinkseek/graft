//! Hand-rolled command-line parsing for the `graft` CLI.
//!
//! Avoids heavy third-party argument frameworks: the flag surface of the Go
//! reference CLI (`cmd/graft/main.go`) and the Rust-cutover command set are
//! parsed with a small tokenizer.
//!
//! The parser accepts both Go-flag spellings (`--repo`, `-repo`,
//! `--repo=owner/name`), lets flags appear before or after positional
//! arguments, and resolves connection defaults with flag-over-environment
//! precedence: `--server` > `GRAFT_SERVER` > built-in default.

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;

use graft_core::valid_segment;

/// Default graftd base URL, matching the Go CLI.
pub const DEFAULT_SERVER: &str = "http://127.0.0.1:8420";

/// Process environment inputs that configure the client.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Env {
    /// `GRAFT_SERVER`: base URL of graftd.
    pub server: Option<String>,
    /// `GRAFT_ACTOR`: principal forwarded as `X-Graft-Actor`.
    pub actor: Option<String>,
    /// `GRAFT_TOKEN`: bearer token sent as `Authorization: Bearer …`.
    pub token: Option<String>,
    /// `GRAFT_REPO`: default `owner/name` coordinate (fallback after `--repo`).
    pub repo: Option<String>,
}

impl Env {
    /// Read `GRAFT_SERVER` / `GRAFT_ACTOR` / `GRAFT_TOKEN` / `GRAFT_REPO`.
    pub fn from_process() -> Self {
        Self {
            server: std::env::var("GRAFT_SERVER").ok().filter(|v| !v.is_empty()),
            actor: std::env::var("GRAFT_ACTOR").ok().filter(|v| !v.is_empty()),
            token: std::env::var("GRAFT_TOKEN").ok().filter(|v| !v.is_empty()),
            repo: std::env::var("GRAFT_REPO")
                .ok()
                .filter(|v| !v.trim().is_empty()),
        }
    }

    /// Build an environment view from explicit values (used by tests).
    #[cfg(test)]
    pub fn from_values(server: Option<&str>, actor: Option<&str>) -> Self {
        Self {
            server: server.map(str::to_owned),
            actor: actor.map(str::to_owned),
            token: None,
            repo: None,
        }
    }
}

/// A validated `owner/name` repository coordinate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoRef {
    /// Owner segment.
    pub owner: String,
    /// Repository name segment.
    pub name: String,
}

impl RepoRef {
    /// Return the canonical `owner/name` coordinate.
    pub fn full_name(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }
}

/// Global connection/output options shared by every command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalOpts {
    /// Resolved graftd base URL.
    pub server: String,
    /// Resolved actor identity sent as `X-Graft-Actor`.
    pub actor: String,
    /// Resolved bearer token sent as `Authorization: Bearer …`.
    pub token: String,
    /// Emit machine-readable JSON instead of the human report.
    pub json: bool,
}

/// `repo create` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoCreateArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// `primary` | `shadow_read_only` | `shadow_write_through`.
    pub mode: String,
    /// Upstream git URL.
    pub upstream: String,
    /// Default branch (Go default `main`).
    pub branch: String,
    /// Reject AI attribution trailers (Go default `true`).
    pub reject_ai_trailer: bool,
}

/// `repo list` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoListArgs {
    /// Global options.
    pub global: GlobalOpts,
}

/// `repo get` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoGetArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
}

/// Arguments for commands that only need a repository coordinate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommonArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
}

/// `graft fleet` subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FleetAction {
    Train {},
}

/// `graft fleet train [--org <org>]` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetArgs {
    pub global: GlobalOpts,
    pub action: FleetAction,
    pub org: Option<String>,
}

/// `graft peer` subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAction {
    /// `graft peer status` — read the durable PeerReconcile status.
    Status,
    /// `graft peer sync` — run one reconciliation pass.
    Sync,
    /// `graft peer heal` — attempt lossless peer divergence self-heal.
    Heal,
}

/// `peer status|sync` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// The peer subcommand.
    pub action: PeerAction,
}

/// `changes` (`pulls`) arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangesArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Optional state filter (`open|queued|merged|closed`).
    pub state: String,
    /// Optional page size (`--limit N`, clamped by server to 1..=500).
    pub limit: Option<u64>,
    /// Optional pagination offset (`--offset N`).
    pub offset: u64,
    /// Request compact projection (`--compact`, omitting large path arrays).
    pub compact: bool,
}

/// `graft train` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrainAction {
    Status,
    Materialize,
    Execute,
    Plan {
        changes: Vec<i64>,
        max_batch: usize,
        materialize: bool,
        previous_base_oid: String,
    },
    Bisect {
        changes: Vec<i64>,
        materialize: bool,
    },
    ExecuteBatch {
        changes: Vec<i64>,
        batch_digest: String,
        base_oid: String,
    },
}

/// Closed baseline mode for `graft scan` CI diffing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanBaselineMode {
    Off {},
    Diff { path: PathBuf },
    Write { path: PathBuf },
}

/// `graft scan` arguments (zero-checkout bare-ODB content-addressed scanner).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanArgs {
    pub global: GlobalOpts,
    pub repo: RepoRef,
    pub scope: graft_core::wire::TreeScanScope,
    pub binary_mode: graft_core::wire::TreeScanBinaryMode,
    pub max_blob_bytes: u64,
    pub max_findings: usize,
    pub baseline: ScanBaselineMode,
}

/// `train [materialize|execute]` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrainArgs {
    pub global: GlobalOpts,
    pub repo: RepoRef,
    pub action: TrainAction,
}

/// `change <num>` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Change number.
    pub number: u64,
}

/// `change create` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeCreateArgs {
    pub global: GlobalOpts,
    pub repo: RepoRef,
    pub title: String,
    pub source: String,
    pub target: String,
    pub head: String,
    pub base: String,
    pub draft: bool,
    pub claim_issue: String,
}

/// `review` subcommand payload discriminator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReviewAction {
    Approve,
    RequestChanges,
    Comment { path: String, line: Option<u32> },
}

/// `review approve|request-changes|comment <num>` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewArgs {
    pub global: GlobalOpts,
    pub repo: RepoRef,
    pub number: u64,
    pub body: String,
    pub commit: String,
    pub action: ReviewAction,
}

/// `approval create` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalCreateArgs {
    pub global: GlobalOpts,
    pub repo: RepoRef,
    pub ref_name: String,
    pub head_oid: String,
    pub ttl_secs: Option<i64>,
    pub reason: String,
}

/// `land <num>` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Change number.
    pub number: u64,
    /// Land strategy (`squash` default, `merge`, or `ff_only`).
    pub mode: graft_core::wire::LandMode,
}

/// `lease claim` arguments (the Go reference calls this `lease acquire`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseClaimArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Scope kind: `issue` or `path_prefix`.
    pub kind: String,
    /// Scope value: issue number or path prefix.
    pub value: String,
    /// Owner login.
    pub login: String,
    /// Agent id (non-empty switches holder kind to `agent`).
    pub agent: String,
    /// Machine id.
    pub machine: String,
    /// TTL in seconds (Go default `7200`).
    pub ttl: i64,
}

/// `shadow sync` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowSyncArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Optional upstream URL (also triggers best-effort repo creation).
    pub upstream: String,
    /// Shallow fetch depth (`0` = full history; Go default `50`).
    pub depth: i64,
    /// Max open PRs to shadow-evaluate (Go default `25`).
    pub max_prs: i64,
    /// Also fetch all non-hidden branches.
    pub fetch_all_kept: bool,
}

/// `maintain` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintainArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Sweep artifacts older than this many seconds (`0` = no age cutoff).
    pub artifact_max_age_seconds: i64,
    /// Rebuild the bundle-uri bundle during maintenance.
    pub refresh_bundle: bool,
}

/// `doctor` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorArgs {
    /// Global options.
    pub global: GlobalOpts,
}

/// Closed sum describing a list-valued field update in `graft repo update`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListPatch {
    Unchanged {},
    Replace { values: Vec<String> },
}

impl Default for ListPatch {
    fn default() -> Self {
        Self::Unchanged {}
    }
}

impl ListPatch {
    /// Convert into an optional wire replacement (`None` when unchanged).
    pub fn to_option(&self) -> Option<Vec<String>> {
        match self {
            Self::Unchanged {} => None,
            Self::Replace { values } => Some(values.clone()),
        }
    }
}

/// `repo update` arguments (#21). Every patch field is optional; an empty
/// string for an option that carries a value still serializes as present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoUpdateArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// New mode (`primary` / `shadow_read_only` / `shadow_write_through`).
    pub mode: Option<String>,
    /// New upstream URL.
    pub upstream: Option<String>,
    /// New default branch.
    pub branch: Option<String>,
    /// New bundle URI.
    pub bundle_uri: Option<String>,
    /// Bundle access policy (`authenticated_only` | `public_read`).
    pub bundle_access: Option<String>,
    /// Lease enforcement token (`warn_only` / `enforce_on_push`).
    pub lease_enforcement: Option<String>,
    /// AI-trailer rejection flag (`--reject-ai-trailer[=bool]`).
    pub reject_ai_trailer: Option<bool>,
    /// Replacement list for `required_checks` (`--required-check` / `--clear-required-checks`).
    pub required_checks: ListPatch,
    /// Replacement list for `hide_ref_prefixes` (`--hide-ref-prefix` / `--clear-hide-ref-prefixes`).
    pub hide_ref_prefixes: ListPatch,
    /// Replacement list for `scan_exclude_globs` (`--scan-exclude-glob` / `--clear-scan-exclude-globs`).
    pub scan_exclude_globs: ListPatch,
    /// Replacement list for `hotspot_paths` (`--hotspot-path` / `--clear-hotspot-paths`).
    pub hotspot_paths: ListPatch,
    /// Closed/merged change retention window in seconds (`--closed-retention-secs`).
    pub closed_retention_secs: Option<u64>,
}

/// `repo delete` arguments (Admin-only safe metadata unregister).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoDeleteArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
}

/// `metrics` arguments (daemon observability snapshot).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsArgs {
    /// Global options.
    pub global: GlobalOpts,
}

/// `lease release` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseReleaseArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Lease id.
    pub lease_id: String,
}

/// `lease renew` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRenewArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Lease id.
    pub lease_id: String,
    /// New TTL in seconds (`0` lets the server keep its default).
    pub ttl: i64,
}

/// `check record` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckRecordArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Exact head OID the check ran against.
    pub head: String,
    /// Exact base OID the check ran against (required for #32 exact proof gate).
    pub base: String,
    /// Stable check identifier.
    pub check: String,
    /// Verdict (`pass` / `fail` / `pending`).
    pub status: String,
    /// Policy hash the check was evaluated against.
    pub policy_hash: String,
    /// Human summary.
    pub summary: String,
}

/// `check list` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckListArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Optional head OID filter.
    pub head: String,
}

/// `artifact put` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactPutArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Local file to upload (mutually exclusive with `data`).
    pub file: String,
    /// Inline text payload (mutually exclusive with `file`).
    pub data: String,
    /// Artifact name / filename.
    pub name: String,
    /// Content type.
    pub content_type: String,
    /// Optional change number to attach the artifact to (`0` = unattached).
    pub change: i64,
}

/// `artifact list` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactListArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Optional change number filter (`?change=<n>`).
    pub change: Option<i64>,
}

/// `artifact migrate-refs` arguments (#40 offline ref-to-CAS migrator).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactMigrateRefsArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Target repository coordinate (optional when `--dry-run` is set).
    pub repo: Option<RepoRef>,
    /// Local git repository or bare ODB path to inspect read-only.
    pub git_dir: String,
    /// Ref prefix to scan (default `refs/heads/artifacts/`).
    pub prefix: String,
    /// Optional manifest output path written atomically.
    pub out: String,
    /// When true, compute SHA-256 digests locally without uploading to graftd.
    pub dry_run: bool,
}

/// `artifact get` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactGetArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Artifact digest.
    pub digest: String,
    /// Optional output path; absent writes raw bytes to stdout.
    pub out: String,
}

/// `events watch` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventsWatchArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Replay events with seq strictly greater than this id.
    pub since: i64,
    /// Stop after N events (`0` means unbounded until timeout).
    pub limit: u64,
    /// Stop after this many seconds (`0` means wait indefinitely).
    pub timeout: u64,
}

/// Every supported CLI invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `graft --version` / `graft -V` / `graft version`.
    Version,
    /// `graft repo create ...`
    RepoCreate(RepoCreateArgs),
    /// `graft repo list`
    RepoList(RepoListArgs),
    /// `graft repo get <owner/name>`
    RepoGet(RepoGetArgs),
    /// `graft repo update ...` (#21)
    RepoUpdate(RepoUpdateArgs),
    /// `graft repo delete <owner/name>` (Admin)
    RepoDelete(RepoDeleteArgs),
    /// `graft metrics`
    Metrics(MetricsArgs),
    /// `graft changes ...` (alias `pulls`)
    Changes(ChangesArgs),
    /// `graft change <num> ...`
    Change(ChangeArgs),
    /// `graft change create ...`
    ChangeCreate(ChangeCreateArgs),
    /// `graft change close <num> ...`
    ChangeClose(ChangeArgs),
    /// `graft change diff <num> ...`
    ChangeDiff(ChangeArgs),
    /// `graft review approve|request-changes|comment <num> ...`
    Review(ReviewArgs),
    /// `graft approval create ...`
    ApprovalCreate(ApprovalCreateArgs),
    /// `graft radar ...`
    Radar(CommonArgs),
    /// `graft scan ...`
    Scan(ScanArgs),
    /// `graft train [materialize|execute|plan|bisect] ...`
    Train(TrainArgs),
    /// `graft land <num> ...`
    Land(LandArgs),
    /// `graft lease claim ...` (alias `acquire`)
    LeaseClaim(LeaseClaimArgs),
    /// `graft lease list ...`
    LeaseList(CommonArgs),
    /// `graft lease release <id> ...`
    LeaseRelease(LeaseReleaseArgs),
    /// `graft lease renew <id> ...`
    LeaseRenew(LeaseRenewArgs),
    /// `graft check record ...`
    CheckRecord(CheckRecordArgs),
    /// `graft check list ...`
    CheckList(CheckListArgs),
    /// `graft artifact put ...`
    ArtifactPut(ArtifactPutArgs),
    /// `graft artifact list ...`
    ArtifactList(ArtifactListArgs),
    /// `graft artifact get <digest> ...`
    ArtifactGet(ArtifactGetArgs),
    /// `graft artifact migrate-refs ...` (#40)
    ArtifactMigrateRefs(ArtifactMigrateRefsArgs),
    /// `graft events watch ...`
    EventsWatch(EventsWatchArgs),
    /// `graft shadow sync ...`
    ShadowSync(ShadowSyncArgs),
    /// `graft shadow status ...`
    ShadowStatus(CommonArgs),
    /// `graft shadow report ...`
    ShadowReport(CommonArgs),
    /// `graft fleet train [--org <org>]`
    Fleet(FleetArgs),
    /// `graft peer status|sync|heal ...`
    Peer(PeerArgs),
    /// `graft maintain ...`
    Maintain(MaintainArgs),
    /// `graft doctor`
    Doctor(DoctorArgs),
    /// `graft --help` / `graft help`
    Help,
}

impl Command {
    /// The global options carried by every command except [`Command::Help`]
    /// and [`Command::Version`].
    pub fn global(&self) -> Option<&GlobalOpts> {
        match self {
            Command::Version | Command::Help => None,
            Command::RepoCreate(a) => Some(&a.global),
            Command::RepoList(a) => Some(&a.global),
            Command::RepoGet(a) => Some(&a.global),
            Command::RepoUpdate(a) => Some(&a.global),
            Command::RepoDelete(a) => Some(&a.global),
            Command::Metrics(a) => Some(&a.global),
            Command::Changes(a) => Some(&a.global),
            Command::Change(a) | Command::ChangeClose(a) | Command::ChangeDiff(a) => {
                Some(&a.global)
            }
            Command::ChangeCreate(a) => Some(&a.global),
            Command::Review(a) => Some(&a.global),
            Command::ApprovalCreate(a) => Some(&a.global),
            Command::Radar(a) => Some(&a.global),
            Command::Scan(a) => Some(&a.global),
            Command::Train(a) => Some(&a.global),
            Command::Land(a) => Some(&a.global),
            Command::LeaseClaim(a) => Some(&a.global),
            Command::LeaseList(a) => Some(&a.global),
            Command::LeaseRelease(a) => Some(&a.global),
            Command::LeaseRenew(a) => Some(&a.global),
            Command::CheckRecord(a) => Some(&a.global),
            Command::CheckList(a) => Some(&a.global),
            Command::ArtifactPut(a) => Some(&a.global),
            Command::ArtifactList(a) => Some(&a.global),
            Command::ArtifactGet(a) => Some(&a.global),
            Command::ArtifactMigrateRefs(a) => Some(&a.global),
            Command::EventsWatch(a) => Some(&a.global),
            Command::ShadowSync(a) => Some(&a.global),
            Command::ShadowStatus(a) => Some(&a.global),
            Command::ShadowReport(a) => Some(&a.global),
            Command::Fleet(a) => Some(&a.global),
            Command::Peer(a) => Some(&a.global),
            Command::Maintain(a) => Some(&a.global),
            Command::Doctor(a) => Some(&a.global),
        }
    }
}

/// A parsing failure. The CLI maps this to exit code 2 and prints usage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// Human-readable problem description.
    pub message: String,
}

impl ParseError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ParseError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValueKind {
    String,
    Integer,
    Boolean,
}

const FLAG_SPECS: &[(&str, ValueKind)] = &[
    ("server", ValueKind::String),
    ("actor", ValueKind::String),
    ("token", ValueKind::String),
    ("json", ValueKind::Boolean),
    ("help", ValueKind::Boolean),
    ("repo", ValueKind::String),
    ("mode", ValueKind::String),
    ("upstream", ValueKind::String),
    ("branch", ValueKind::String),
    ("reject-ai-trailer", ValueKind::Boolean),
    ("state", ValueKind::String),
    ("number", ValueKind::Integer),
    ("kind", ValueKind::String),
    ("value", ValueKind::String),
    ("login", ValueKind::String),
    ("agent", ValueKind::String),
    ("machine", ValueKind::String),
    ("ttl", ValueKind::Integer),
    ("depth", ValueKind::Integer),
    ("max-prs", ValueKind::Integer),
    ("fetch-all-kept", ValueKind::Boolean),
    ("artifact-max-age", ValueKind::Integer),
    ("refresh-bundle", ValueKind::Boolean),
    ("format", ValueKind::String),
    ("bundle-uri", ValueKind::String),
    ("lease-enforcement", ValueKind::String),
    ("head", ValueKind::String),
    ("base", ValueKind::String),
    ("check", ValueKind::String),
    ("status", ValueKind::String),
    ("policy-hash", ValueKind::String),
    ("summary", ValueKind::String),
    ("file", ValueKind::String),
    ("data", ValueKind::String),
    ("name", ValueKind::String),
    ("content-type", ValueKind::String),
    ("out", ValueKind::String),
    ("change", ValueKind::Integer),
    ("prefix", ValueKind::String),
    ("git-dir", ValueKind::String),
    ("dry-run", ValueKind::Boolean),
    ("since", ValueKind::Integer),
    ("limit", ValueKind::Integer),
    ("offset", ValueKind::Integer),
    ("compact", ValueKind::Boolean),
    ("timeout", ValueKind::Integer),
    ("title", ValueKind::String),
    ("source", ValueKind::String),
    ("target", ValueKind::String),
    ("draft", ValueKind::Boolean),
    ("claim-issue", ValueKind::String),
    ("body", ValueKind::String),
    ("commit", ValueKind::String),
    ("path", ValueKind::String),
    ("line", ValueKind::Integer),
    ("ref", ValueKind::String),
    ("reason", ValueKind::String),
    ("rev", ValueKind::String),
    ("skip-binary", ValueKind::Boolean),
    ("max-blob-bytes", ValueKind::Integer),
    ("max-findings", ValueKind::Integer),
    ("changes", ValueKind::String),
    ("max-batch", ValueKind::Integer),
    ("materialize", ValueKind::Boolean),
    ("prev-base", ValueKind::String),
    ("batch-digest", ValueKind::String),
    ("base-oid", ValueKind::String),
    ("org", ValueKind::String),
    ("baseline", ValueKind::String),
    ("write-baseline", ValueKind::String),
    ("required-check", ValueKind::String),
    ("clear-required-checks", ValueKind::Boolean),
    ("hide-ref-prefix", ValueKind::String),
    ("clear-hide-ref-prefixes", ValueKind::Boolean),
    ("scan-exclude-glob", ValueKind::String),
    ("clear-scan-exclude-globs", ValueKind::Boolean),
    ("hotspot-path", ValueKind::String),
    ("clear-hotspot-paths", ValueKind::Boolean),
    ("bundle-access", ValueKind::String),
    ("closed-retention-secs", ValueKind::Integer),
];

fn spec_for(raw_name: &str) -> Option<(&'static str, ValueKind)> {
    let normalized = raw_name.trim_start_matches('-').replace('_', "-");
    FLAG_SPECS
        .iter()
        .copied()
        .find(|&(name, _)| name == normalized)
}

#[derive(Debug, Clone)]
enum FlagValue {
    /// A flag supplied with an explicit value (`--name value` or `--name=v`).
    Text(String),
    /// A bare boolean flag (`--name`).
    Bare,
}

#[derive(Debug, Default)]
struct FlagBag {
    values: HashMap<String, Vec<FlagValue>>,
}

impl FlagBag {
    fn from_tokens(flags: Vec<(String, FlagValue)>) -> Self {
        let mut values: HashMap<String, Vec<FlagValue>> = HashMap::with_capacity(flags.len());
        for (name, value) in flags {
            values.entry(name).or_default().push(value);
        }
        Self { values }
    }

    fn last(&self, name: &str) -> Option<&FlagValue> {
        self.values.get(name).and_then(|v| v.last())
    }

    fn string(&self, name: &str) -> Option<String> {
        match self.last(name) {
            Some(FlagValue::Text(v)) => Some(v.clone()),
            _ => None,
        }
    }

    fn strings(&self, name: &str) -> Vec<String> {
        self.values
            .get(name)
            .map(|vals| {
                vals.iter()
                    .filter_map(|v| match v {
                        FlagValue::Text(s) => Some(s.clone()),
                        FlagValue::Bare => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn integer(&self, name: &str, default: i64) -> Result<i64, ParseError> {
        match self.last(name) {
            Some(FlagValue::Text(v)) => v
                .parse::<i64>()
                .map_err(|_| ParseError::new(format!("invalid integer value {v:?} for --{name}"))),
            Some(FlagValue::Bare) => Err(ParseError::new(format!("flag --{name} needs a value"))),
            None => Ok(default),
        }
    }

    fn boolean(&self, name: &str, default: bool) -> Result<bool, ParseError> {
        match self.last(name) {
            Some(FlagValue::Bare) => Ok(true),
            Some(FlagValue::Text(v)) => parse_bool(v),
            None => Ok(default),
        }
    }
}

/// Parse the Go-style boolean spellings accepted by `flag.ParseBool`.
fn parse_bool(value: &str) -> Result<bool, ParseError> {
    match value {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(false),
        other => Err(ParseError::new(format!(
            "invalid boolean value {other:?} (expected true or false)"
        ))),
    }
}

#[derive(Debug, Default)]
struct Lexed {
    positionals: Vec<String>,
    flags: Vec<(String, FlagValue)>,
}

/// Tokenize arguments into positional words and typed flag entries.
fn lex(tokens: &[String]) -> Result<Lexed, ParseError> {
    let mut lexed = Lexed::default();
    let mut only_positionals = false;
    let mut index = 0;
    while index < tokens.len() {
        let token = &tokens[index];
        if only_positionals {
            lexed.positionals.push(token.clone());
            index += 1;
            continue;
        }
        if token == "--" {
            only_positionals = true;
            index += 1;
            continue;
        }
        if token == "-" || !token.starts_with('-') {
            lexed.positionals.push(token.clone());
            index += 1;
            continue;
        }

        let (raw_name, attached) = match token.find('=') {
            Some(eq) => (token[..eq].to_owned(), Some(token[eq + 1..].to_owned())),
            None => (token.clone(), None),
        };
        let (spec_name, spec_kind) = spec_for(&raw_name)
            .ok_or_else(|| ParseError::new(format!("unknown flag {raw_name:?}")))?;

        let value = match attached {
            Some(text) => FlagValue::Text(text),
            None if spec_kind == ValueKind::Boolean => FlagValue::Bare,
            None => {
                index += 1;
                let next = tokens
                    .get(index)
                    .ok_or_else(|| ParseError::new(format!("flag --{spec_name} needs a value")))?;
                FlagValue::Text(next.clone())
            }
        };
        lexed.flags.push((spec_name.to_owned(), value));
        index += 1;
    }
    Ok(lexed)
}

/// Split and validate an `owner/name` coordinate.
pub fn split_repo(raw: &str) -> Result<RepoRef, ParseError> {
    let (owner, name) = raw
        .split_once('/')
        .ok_or_else(|| ParseError::new(format!("invalid --repo {raw:?} (expected owner/name)")))?;
    if !valid_segment(owner) || !valid_segment(name) {
        return Err(ParseError::new(format!(
            "invalid --repo {raw:?} (owner/name segments are invalid)"
        )));
    }
    Ok(RepoRef {
        owner: owner.to_owned(),
        name: name.to_owned(),
    })
}

fn resolve_repo(bag: &FlagBag, positionals: &[String], env: &Env) -> Result<RepoRef, ParseError> {
    if let Some(raw) = bag.string("repo") {
        return split_repo(&raw);
    }
    if let Some(raw) = positionals.iter().find(|p| p.contains('/')) {
        return split_repo(raw);
    }
    if let Some(raw) = &env.repo {
        return split_repo(raw);
    }
    Err(ParseError::new(
        "missing required --repo owner/name (or set GRAFT_REPO / run inside a git clone)"
            .to_owned(),
    ))
}

fn resolve_number(bag: &FlagBag, positionals: &[String], command: &str) -> Result<u64, ParseError> {
    if let Some(raw) = bag.string("number") {
        return raw
            .parse::<u64>()
            .map_err(|_| ParseError::new(format!("invalid change number {raw:?} for {command}")));
    }
    if let Some(raw) = positionals.iter().find(|p| p.parse::<u64>().is_ok()) {
        return raw
            .parse::<u64>()
            .map_err(|_| ParseError::new(format!("invalid change number {raw:?} for {command}")));
    }
    Err(ParseError::new(format!(
        "missing change number for `graft {command} <num>`"
    )))
}

fn resolve_global(bag: &FlagBag, env: &Env) -> Result<GlobalOpts, ParseError> {
    let server = bag
        .string("server")
        .or_else(|| env.server.clone())
        .unwrap_or_else(|| DEFAULT_SERVER.to_owned());
    let actor = bag
        .string("actor")
        .or_else(|| env.actor.clone())
        .unwrap_or_default();
    let token = bag
        .string("token")
        .or_else(|| env.token.clone())
        .unwrap_or_default();
    let json_flag = bag.boolean("json", false)?;
    let json = match bag.string("format").as_deref() {
        Some("json") => true,
        Some("table") => json_flag,
        Some(other) => {
            return Err(ParseError::new(format!(
                "invalid --format {other:?} (expected table|json)"
            )));
        }
        None => json_flag,
    };
    Ok(GlobalOpts {
        server,
        actor,
        token,
        json,
    })
}

fn common_args(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
    env: &Env,
) -> Result<CommonArgs, ParseError> {
    Ok(CommonArgs {
        global: global.clone(),
        repo: resolve_repo(bag, positionals, env)?,
    })
}

fn parse_list_patch(
    bag: &FlagBag,
    item_flag: &str,
    clear_flag: &str,
) -> Result<ListPatch, ParseError> {
    let items = bag.strings(item_flag);
    let clear = bag.boolean(clear_flag, false)?;
    if clear && !items.is_empty() {
        return Err(ParseError::new(format!(
            "cannot combine --{item_flag} and --{clear_flag}"
        )));
    }
    if clear {
        return Ok(ListPatch::Replace { values: Vec::new() });
    }
    if items.is_empty() {
        return Ok(ListPatch::Unchanged {});
    }
    let mut values = Vec::with_capacity(items.len());
    for raw in items {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ParseError::new(format!(
                "--{item_flag} value must not be empty"
            )));
        }
        values.push(trimmed.to_owned());
    }
    Ok(ListPatch::Replace { values })
}

fn parse_repo(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
    env: &Env,
) -> Result<Command, ParseError> {
    let sub = positionals.first().map(String::as_str).ok_or_else(|| {
        ParseError::new("usage: graft repo create|get|list|update|delete [flags]".to_owned())
    })?;
    let rest = &positionals[1..];
    match sub {
        "create" => {
            let repo = resolve_repo(bag, &positionals[1..], env)?;
            Ok(Command::RepoCreate(RepoCreateArgs {
                global: global.clone(),
                repo,
                mode: bag.string("mode").unwrap_or_default(),
                upstream: bag.string("upstream").unwrap_or_default(),
                branch: bag.string("branch").unwrap_or_else(|| "main".to_owned()),
                reject_ai_trailer: bag.boolean("reject-ai-trailer", true)?,
            }))
        }
        "list" => Ok(Command::RepoList(RepoListArgs {
            global: global.clone(),
        })),
        "get" => Ok(Command::RepoGet(RepoGetArgs {
            global: global.clone(),
            repo: resolve_repo(bag, rest, env)?,
        })),
        "update" => {
            let repo = resolve_repo(bag, rest, env)?;
            let reject_ai_trailer = match bag.last("reject-ai-trailer") {
                Some(FlagValue::Bare) => Some(true),
                Some(FlagValue::Text(v)) => Some(parse_bool(v)?),
                None => None,
            };
            let bundle_access = bag
                .string("bundle-access")
                .map(|raw| match raw.trim() {
                    t @ ("authenticated_only" | "public_read") => Ok(t.to_owned()),
                    _ => Err(ParseError::new(format!(
                        "invalid --bundle-access {raw:?} (expected authenticated_only|public_read)"
                    ))),
                })
                .transpose()?;
            let closed_retention_secs = bag
                .string("closed-retention-secs")
                .map(|raw| {
                    raw.trim().parse::<u64>().map_err(|_| {
                        ParseError::new(format!(
                            "invalid --closed-retention-secs {raw:?} (expected non-negative integer)"
                        ))
                    })
                })
                .transpose()?;
            Ok(Command::RepoUpdate(RepoUpdateArgs {
                global: global.clone(),
                repo,
                mode: bag.string("mode"),
                upstream: bag.string("upstream"),
                branch: bag.string("branch"),
                bundle_uri: bag.string("bundle-uri"),
                bundle_access,
                lease_enforcement: bag.string("lease-enforcement"),
                reject_ai_trailer,
                required_checks: parse_list_patch(bag, "required-check", "clear-required-checks")?,
                hide_ref_prefixes: parse_list_patch(
                    bag,
                    "hide-ref-prefix",
                    "clear-hide-ref-prefixes",
                )?,
                scan_exclude_globs: parse_list_patch(
                    bag,
                    "scan-exclude-glob",
                    "clear-scan-exclude-globs",
                )?,
                hotspot_paths: parse_list_patch(bag, "hotspot-path", "clear-hotspot-paths")?,
                closed_retention_secs,
            }))
        }
        "delete" => {
            let repo = resolve_repo(bag, rest, env)?;
            Ok(Command::RepoDelete(RepoDeleteArgs {
                global: global.clone(),
                repo,
            }))
        }
        other => Err(ParseError::new(format!(
            "unknown repo subcommand {other:?} (expected create|get|list|update|delete)"
        ))),
    }
}

fn parse_shadow(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
    env: &Env,
) -> Result<Command, ParseError> {
    let sub = positionals
        .first()
        .map(String::as_str)
        .ok_or_else(|| ParseError::new("usage: graft shadow sync|status|report [flags]"))?;
    let rest = &positionals[1..];
    match sub {
        "sync" => {
            let repo = resolve_repo(bag, rest, env)?;
            Ok(Command::ShadowSync(ShadowSyncArgs {
                global: global.clone(),
                repo,
                upstream: bag.string("upstream").unwrap_or_default(),
                depth: bag.integer("depth", 50)?,
                max_prs: bag.integer("max-prs", 25)?,
                fetch_all_kept: bag.boolean("fetch-all-kept", false)?,
            }))
        }
        "status" => Ok(Command::ShadowStatus(common_args(global, bag, rest, env)?)),
        "report" => Ok(Command::ShadowReport(common_args(global, bag, rest, env)?)),
        other => Err(ParseError::new(format!(
            "unknown shadow subcommand {other:?} (expected sync|status|report)"
        ))),
    }
}

fn parse_fleet(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
) -> Result<Command, ParseError> {
    match positionals {
        [s] if s == "train" => {}
        // `main.rs` matches `"train"` as repo-scoped and appends an inferred `owner/name`
        // when invoked inside a git clone; tolerate that single valid repo coordinate.
        [s, r] if s == "train" && split_repo(r).is_ok() => {}
        _ => {
            return Err(ParseError::new(
                "usage: graft fleet train [--org ORG] [flags]",
            ));
        }
    }
    let org = bag
        .string("org")
        .map(|raw| {
            let t = raw.trim();
            (!t.is_empty() && valid_segment(t))
                .then(|| t.to_owned())
                .ok_or_else(|| ParseError::new(format!("invalid --org {raw:?}")))
        })
        .transpose()?;
    Ok(Command::Fleet(FleetArgs {
        global: global.clone(),
        action: FleetAction::Train {},
        org,
    }))
}

fn parse_peer(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
    env: &Env,
) -> Result<Command, ParseError> {
    let sub = positionals.first().map(String::as_str).ok_or_else(|| {
        ParseError::new("usage: graft peer status|sync|heal [owner/name] [flags]")
    })?;
    let rest = &positionals[1..];
    let action = match sub {
        "status" => PeerAction::Status,
        "sync" => PeerAction::Sync,
        "heal" => PeerAction::Heal,
        other => {
            return Err(ParseError::new(format!(
                "unknown peer subcommand {other:?} (expected status|sync|heal)"
            )));
        }
    };
    Ok(Command::Peer(PeerArgs {
        global: global.clone(),
        repo: resolve_repo(bag, rest, env)?,
        action,
    }))
}

fn parse_lease(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
    env: &Env,
) -> Result<Command, ParseError> {
    let sub = positionals.first().map(String::as_str).ok_or_else(|| {
        ParseError::new("usage: graft lease claim|list|renew|release [flags]".to_owned())
    })?;
    let rest = &positionals[1..];
    match sub {
        "claim" | "acquire" => {
            let repo = resolve_repo(bag, rest, env)?;
            Ok(Command::LeaseClaim(LeaseClaimArgs {
                global: global.clone(),
                repo,
                kind: bag.string("kind").unwrap_or_else(|| "issue".to_owned()),
                value: bag.string("value").unwrap_or_default(),
                login: bag.string("login").unwrap_or_default(),
                agent: bag.string("agent").unwrap_or_default(),
                machine: bag.string("machine").unwrap_or_default(),
                ttl: bag.integer("ttl", 7200)?,
            }))
        }
        "list" => Ok(Command::LeaseList(common_args(global, bag, rest, env)?)),
        "release" => {
            let repo = resolve_repo(bag, rest, env)?;
            let lease_id = positional_id(rest, "lease id")?;
            Ok(Command::LeaseRelease(LeaseReleaseArgs {
                global: global.clone(),
                repo,
                lease_id,
            }))
        }
        "renew" => {
            let repo = resolve_repo(bag, rest, env)?;
            let lease_id = positional_id(rest, "lease id")?;
            Ok(Command::LeaseRenew(LeaseRenewArgs {
                global: global.clone(),
                repo,
                lease_id,
                ttl: bag.integer("ttl", 0)?,
            }))
        }
        other => Err(ParseError::new(format!(
            "unknown lease subcommand {other:?} (expected claim|list|renew|release)"
        ))),
    }
}

/// First non-`owner/name` positional is an id (lease id / digest / ...).
fn positional_id(positionals: &[String], what: &str) -> Result<String, ParseError> {
    positionals
        .iter()
        .find(|p| !p.contains('/'))
        .cloned()
        .ok_or_else(|| ParseError::new(format!("missing {what}")))
}

fn parse_check(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
    env: &Env,
) -> Result<Command, ParseError> {
    let sub = positionals
        .first()
        .map(String::as_str)
        .ok_or_else(|| ParseError::new("usage: graft check record|list [flags]"))?;
    let rest = &positionals[1..];
    match sub {
        "record" => {
            let repo = resolve_repo(bag, rest, env)?;
            let head = bag.string("head").unwrap_or_default();
            if head.is_empty() {
                return Err(ParseError::new(
                    "check record requires --head <oid>".to_owned(),
                ));
            }
            let check = bag.string("check").unwrap_or_default();
            if check.is_empty() {
                return Err(ParseError::new(
                    "check record requires --check <id>".to_owned(),
                ));
            }
            let status = bag.string("status").unwrap_or_default();
            if graft_core::model::AttestationVerdictKind::from_wire(&status).is_none() {
                return Err(ParseError::new(
                    "check record --status must be pass|fail|pending".to_owned(),
                ));
            }
            Ok(Command::CheckRecord(CheckRecordArgs {
                global: global.clone(),
                repo,
                head,
                base: bag.string("base").unwrap_or_default(),
                check,
                status,
                policy_hash: bag.string("policy-hash").unwrap_or_default(),
                summary: bag.string("summary").unwrap_or_default(),
            }))
        }
        "list" => Ok(Command::CheckList(CheckListArgs {
            global: global.clone(),
            repo: resolve_repo(bag, rest, env)?,
            head: bag.string("head").unwrap_or_default(),
        })),
        other => Err(ParseError::new(format!(
            "unknown check subcommand {other:?} (expected record|list)"
        ))),
    }
}

fn parse_artifact(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
    env: &Env,
) -> Result<Command, ParseError> {
    let sub = positionals.first().map(String::as_str).ok_or_else(|| {
        ParseError::new("usage: graft artifact put|list|get|migrate-refs [flags]")
    })?;
    let rest = &positionals[1..];
    match sub {
        "put" => {
            let repo = resolve_repo(bag, rest, env)?;
            let file = bag.string("file").unwrap_or_default();
            let data = bag.string("data").unwrap_or_default();
            if file.is_empty() && data.is_empty() {
                return Err(ParseError::new(
                    "artifact put requires --file <path> or --data <text>".to_owned(),
                ));
            }
            if !file.is_empty() && !data.is_empty() {
                return Err(ParseError::new(
                    "artifact put accepts only one of --file and --data".to_owned(),
                ));
            }
            let change = bag.integer("change", 0)?;
            if change < 0 {
                return Err(ParseError::new(
                    "artifact put --change must be a non-negative integer".to_owned(),
                ));
            }
            Ok(Command::ArtifactPut(ArtifactPutArgs {
                global: global.clone(),
                repo,
                file,
                data,
                name: bag.string("name").unwrap_or_default(),
                content_type: bag
                    .string("content-type")
                    .unwrap_or_else(|| "application/octet-stream".to_owned()),
                change,
            }))
        }
        "list" => {
            let change = match bag.string("change") {
                Some(_) => {
                    let n = bag.integer("change", 0)?;
                    if n <= 0 {
                        return Err(ParseError::new(
                            "artifact list --change must be a positive integer".to_owned(),
                        ));
                    }
                    Some(n)
                }
                None => None,
            };
            Ok(Command::ArtifactList(ArtifactListArgs {
                global: global.clone(),
                repo: resolve_repo(bag, rest, env)?,
                change,
            }))
        }
        "get" => {
            let repo = resolve_repo(bag, rest, env)?;
            let digest = positional_id(rest, "artifact digest")?;
            Ok(Command::ArtifactGet(ArtifactGetArgs {
                global: global.clone(),
                repo,
                digest,
                out: bag.string("out").unwrap_or_default(),
            }))
        }
        "migrate-refs" => {
            let dry_run = bag.boolean("dry-run", false)?;
            let repo = if dry_run {
                resolve_repo(bag, rest, env).ok()
            } else {
                Some(resolve_repo(bag, rest, env)?)
            };
            let prefix = bag
                .string("prefix")
                .unwrap_or_else(|| "refs/heads/artifacts/".to_owned());
            if prefix.is_empty() || prefix.starts_with('-') {
                return Err(ParseError::new(format!(
                    "invalid --prefix {prefix:?} (must be a non-empty ref prefix)"
                )));
            }
            Ok(Command::ArtifactMigrateRefs(ArtifactMigrateRefsArgs {
                global: global.clone(),
                repo,
                git_dir: bag.string("git-dir").unwrap_or_else(|| ".".to_owned()),
                prefix,
                out: bag.string("out").unwrap_or_default(),
                dry_run,
            }))
        }
        other => Err(ParseError::new(format!(
            "unknown artifact subcommand {other:?} (expected put|list|get|migrate-refs)"
        ))),
    }
}

fn parse_events(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
    env: &Env,
) -> Result<Command, ParseError> {
    let sub = positionals
        .first()
        .map(String::as_str)
        .ok_or_else(|| ParseError::new("usage: graft events watch [flags]"))?;
    let rest = &positionals[1..];
    if sub != "watch" {
        return Err(ParseError::new(format!(
            "unknown events subcommand {sub:?} (expected watch)"
        )));
    }
    Ok(Command::EventsWatch(EventsWatchArgs {
        global: global.clone(),
        repo: resolve_repo(bag, rest, env)?,
        since: bag.integer("since", 0)?,
        limit: bag.integer("limit", 0)? as u64,
        timeout: bag.integer("timeout", 0)? as u64,
    }))
}

fn req_flag(bag: &FlagBag, name: &str, cmd: &str) -> Result<String, ParseError> {
    bag.string(name)
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| ParseError::new(format!("{cmd} requires --{name}")))
}

fn opt_pos_i64(bag: &FlagBag, name: &str, cmd: &str) -> Result<Option<i64>, ParseError> {
    if !bag.values.contains_key(name) {
        return Ok(None);
    }
    let n = bag.integer(name, 0)?;
    if n <= 0 {
        return Err(ParseError::new(format!("{cmd} --{name} must be >= 1")));
    }
    Ok(Some(n))
}

fn parse_change_list(raw: &str, cmd: &str) -> Result<Vec<i64>, ParseError> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let n = trimmed
            .parse::<i64>()
            .ok()
            .filter(|&v| v > 0)
            .ok_or_else(|| {
                ParseError::new(format!(
                    "invalid change number {trimmed:?} for {cmd} --changes"
                ))
            })?;
        out.push(n);
    }
    Ok(out)
}

fn parse_scan(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
    env: &Env,
) -> Result<Command, ParseError> {
    let rev = bag
        .string("rev")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let base = bag
        .string("base")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let head = bag
        .string("head")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let scope = match (rev, base, head) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
            return Err(ParseError::new(
                "scan accepts either --rev OR --base + --head, not both",
            ));
        }
        (None, Some(b), Some(h)) => graft_core::wire::TreeScanScope::Delta { base: b, head: h },
        (None, Some(_), None) | (None, None, Some(_)) => {
            return Err(ParseError::new(
                "scan delta requires both --base and --head",
            ));
        }
        (Some(r), None, None) => graft_core::wire::TreeScanScope::FullTree { rev: r },
        (None, None, None) => graft_core::wire::TreeScanScope::FullTree {
            rev: "HEAD".to_owned(),
        },
    };
    let max_blob = bag.integer("max-blob-bytes", 0)?;
    if max_blob < 0 {
        return Err(ParseError::new("scan --max-blob-bytes must be >= 0"));
    }
    let max_findings = bag.integer("max-findings", 0)?;
    if !(0..=1000).contains(&max_findings) {
        return Err(ParseError::new("scan --max-findings must be in 0..=1000"));
    }
    let binary_mode = if bag.boolean("skip-binary", false)? {
        graft_core::wire::TreeScanBinaryMode::SkipBinary {}
    } else {
        graft_core::wire::TreeScanBinaryMode::ScanRaw {}
    };
    let baseline = match (bag.string("baseline"), bag.string("write-baseline")) {
        (Some(_), Some(_)) => {
            return Err(ParseError::new(
                "scan accepts either --baseline OR --write-baseline, not both",
            ));
        }
        (Some(p), None) if !p.trim().is_empty() => ScanBaselineMode::Diff {
            path: p.trim().into(),
        },
        (None, Some(p)) if !p.trim().is_empty() => ScanBaselineMode::Write {
            path: p.trim().into(),
        },
        (Some(_), None) | (None, Some(_)) => {
            return Err(ParseError::new("scan baseline path must not be empty"));
        }
        (None, None) => ScanBaselineMode::Off {},
    };
    Ok(Command::Scan(ScanArgs {
        global: global.clone(),
        repo: resolve_repo(bag, positionals, env)?,
        scope,
        binary_mode,
        max_blob_bytes: max_blob as u64,
        max_findings: max_findings as usize,
        baseline,
    }))
}

fn parse_train(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
    env: &Env,
) -> Result<Command, ParseError> {
    let (action, rest) = match positionals.split_first() {
        Some((s, rest)) if s == "materialize" => (TrainAction::Materialize, rest),
        Some((s, rest)) if s == "execute" => (TrainAction::Execute, rest),
        Some((s, rest)) if s == "plan" => {
            let changes = match bag.string("changes") {
                Some(raw) => parse_change_list(&raw, "train plan")?,
                None => Vec::new(),
            };
            let max_batch = bag.integer("max-batch", 0)?;
            if !(0..=64).contains(&max_batch) {
                return Err(ParseError::new("train plan --max-batch must be in 0..=64"));
            }
            (
                TrainAction::Plan {
                    changes,
                    max_batch: max_batch as usize,
                    materialize: bag.boolean("materialize", false)?,
                    previous_base_oid: bag.string("prev-base").unwrap_or_default(),
                },
                rest,
            )
        }
        Some((s, rest)) if s == "bisect" => {
            let raw = req_flag(bag, "changes", "train bisect")?;
            let changes = parse_change_list(&raw, "train bisect")?;
            if changes.len() < 2 {
                return Err(ParseError::new(
                    "train bisect --changes requires at least 2 change numbers",
                ));
            }
            (
                TrainAction::Bisect {
                    changes,
                    materialize: bag.boolean("materialize", false)?,
                },
                rest,
            )
        }
        Some((s, rest)) if s == "execute-batch" => {
            let raw = req_flag(bag, "changes", "train execute-batch")?;
            let changes = parse_change_list(&raw, "train execute-batch")?;
            if changes.is_empty() {
                return Err(ParseError::new(
                    "train execute-batch --changes requires at least 1 change number",
                ));
            }
            let batch_digest = req_flag(bag, "batch-digest", "train execute-batch")?;
            let batch_digest = batch_digest.trim().to_owned();
            if batch_digest.is_empty() {
                return Err(ParseError::new(
                    "train execute-batch --batch-digest must not be empty",
                ));
            }
            (
                TrainAction::ExecuteBatch {
                    changes,
                    batch_digest,
                    base_oid: bag.string("base-oid").unwrap_or_default(),
                },
                rest,
            )
        }
        None => (TrainAction::Status, positionals),
        Some((p, _)) if p.contains('/') => (TrainAction::Status, positionals),
        Some((other, _)) => {
            return Err(ParseError::new(format!(
                "unknown train subcommand {other:?} (expected materialize|execute|execute-batch|plan|bisect)"
            )));
        }
    };
    Ok(Command::Train(TrainArgs {
        global: global.clone(),
        repo: resolve_repo(bag, rest, env)?,
        action,
    }))
}

fn parse_change(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
    env: &Env,
) -> Result<Command, ParseError> {
    let s = |k| bag.string(k).unwrap_or_default();
    let num_args = |p, cmd| {
        Ok(ChangeArgs {
            global: global.clone(),
            repo: resolve_repo(bag, p, env)?,
            number: resolve_number(bag, p, cmd)?,
        })
    };
    if let Some((sub, rest)) = positionals.split_first() {
        match sub.as_str() {
            "create" => {
                let (source, head) = (s("source"), s("head"));
                if source.trim().is_empty() && head.trim().is_empty() {
                    return Err(ParseError::new("change create requires --source or --head"));
                }
                return Ok(Command::ChangeCreate(ChangeCreateArgs {
                    global: global.clone(),
                    repo: resolve_repo(bag, rest, env)?,
                    title: req_flag(bag, "title", "change create")?,
                    source,
                    target: s("target"),
                    head,
                    base: s("base"),
                    draft: bag.boolean("draft", false)?,
                    claim_issue: s("claim-issue"),
                }));
            }
            "close" => return Ok(Command::ChangeClose(num_args(rest, "change close")?)),
            "diff" => return Ok(Command::ChangeDiff(num_args(rest, "change diff")?)),
            _ => {}
        }
    }
    Ok(Command::Change(num_args(positionals, "change")?))
}

fn parse_review(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
    env: &Env,
) -> Result<Command, ParseError> {
    let Some((sub, rest)) = positionals.split_first() else {
        return Err(ParseError::new(
            "usage: graft review approve|request-changes|comment <num> [flags]",
        ));
    };
    let (action, body) = match sub.as_str() {
        "approve" | "request-changes" => {
            if bag.values.contains_key("path") || bag.values.contains_key("line") {
                return Err(ParseError::new("--path/--line require `review comment`"));
            }
            match sub.as_str() {
                "approve" => (
                    ReviewAction::Approve,
                    bag.string("body").unwrap_or_default(),
                ),
                _ => (
                    ReviewAction::RequestChanges,
                    req_flag(bag, "body", "review request-changes")?,
                ),
            }
        }
        "comment" => {
            let path = bag.string("path").unwrap_or_default();
            let line = opt_pos_i64(bag, "line", "review comment")?
                .map(|n| {
                    if path.trim().is_empty() {
                        return Err(ParseError::new("review comment --line requires --path"));
                    }
                    u32::try_from(n).map_err(|_| ParseError::new("--line out of range"))
                })
                .transpose()?;
            (
                ReviewAction::Comment { path, line },
                req_flag(bag, "body", "review comment")?,
            )
        }
        other => {
            return Err(ParseError::new(format!(
                "unknown review subcommand {other:?}"
            )));
        }
    };
    Ok(Command::Review(ReviewArgs {
        global: global.clone(),
        repo: resolve_repo(bag, rest, env)?,
        number: resolve_number(bag, rest, &format!("review {sub}"))?,
        body,
        commit: bag.string("commit").unwrap_or_default(),
        action,
    }))
}

fn parse_approval(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
    env: &Env,
) -> Result<Command, ParseError> {
    let Some((_, rest)) = positionals.split_first().filter(|(s, _)| *s == "create") else {
        return Err(ParseError::new(
            "usage: graft approval create [owner/name] [flags]",
        ));
    };
    Ok(Command::ApprovalCreate(ApprovalCreateArgs {
        global: global.clone(),
        repo: resolve_repo(bag, rest, env)?,
        ref_name: req_flag(bag, "ref", "approval create")?,
        head_oid: req_flag(bag, "head", "approval create")?,
        ttl_secs: opt_pos_i64(bag, "ttl", "approval create")?,
        reason: bag.string("reason").unwrap_or_default(),
    }))
}

/// Parse raw argv tokens (excluding the program name) into a command.
pub fn parse(args: &[String], env: Env) -> Result<Command, ParseError> {
    // `--version`/`-V` and `-h` are handled before lexing so short aliases do
    // not need entries in the long-flag table.
    if args.iter().any(|a| a == "--version" || a == "-V") {
        return Ok(Command::Version);
    }
    if args.iter().any(|a| a == "-h") {
        return Ok(Command::Help);
    }
    let lexed = lex(args)?;
    if lexed.flags.iter().any(|(name, _)| name == "help") {
        return Ok(Command::Help);
    }
    let bag = FlagBag::from_tokens(lexed.flags);
    let global = resolve_global(&bag, &env)?;
    let positionals = lexed.positionals;
    if positionals.is_empty() {
        return Err(ParseError::new("missing command".to_owned()));
    }

    let head = positionals[0].as_str();
    let rest = &positionals[1..];
    let command = match head {
        "version" => Command::Version,
        "repo" => parse_repo(&global, &bag, rest, &env)?,
        "shadow" => parse_shadow(&global, &bag, rest, &env)?,
        "fleet" => parse_fleet(&global, &bag, rest)?,
        "peer" => parse_peer(&global, &bag, rest, &env)?,
        "lease" => parse_lease(&global, &bag, rest, &env)?,
        "check" => parse_check(&global, &bag, rest, &env)?,
        "artifact" => parse_artifact(&global, &bag, rest, &env)?,
        "events" => parse_events(&global, &bag, rest, &env)?,
        "radar" => Command::Radar(common_args(&global, &bag, rest, &env)?),
        "scan" => parse_scan(&global, &bag, rest, &env)?,
        "train" => parse_train(&global, &bag, rest, &env)?,
        "changes" | "pulls" => {
            let limit = if bag.values.contains_key("limit") {
                let raw = bag.integer("limit", 0)?;
                if raw <= 0 {
                    return Err(ParseError::new("--limit must be a positive integer"));
                }
                Some(raw as u64)
            } else {
                None
            };
            let offset_raw = bag.integer("offset", 0)?;
            if offset_raw < 0 {
                return Err(ParseError::new("--offset must be non-negative"));
            }
            Command::Changes(ChangesArgs {
                global,
                repo: resolve_repo(&bag, rest, &env)?,
                state: bag.string("state").unwrap_or_default(),
                limit,
                offset: offset_raw as u64,
                compact: bag.boolean("compact", false)?,
            })
        }
        "change" => parse_change(&global, &bag, rest, &env)?,
        "review" => parse_review(&global, &bag, rest, &env)?,
        "approval" => parse_approval(&global, &bag, rest, &env)?,
        "land" => {
            let mode =
                graft_core::wire::LandMode::parse_str(&bag.string("mode").unwrap_or_default())
                    .map_err(ParseError::new)?;
            Command::Land(LandArgs {
                global,
                repo: resolve_repo(&bag, rest, &env)?,
                number: resolve_number(&bag, rest, "land")?,
                mode,
            })
        }
        "maintain" => Command::Maintain(MaintainArgs {
            global,
            repo: resolve_repo(&bag, rest, &env)?,
            artifact_max_age_seconds: bag.integer("artifact-max-age", 0)?,
            refresh_bundle: bag.boolean("refresh-bundle", false)?,
        }),
        "doctor" => Command::Doctor(DoctorArgs { global }),
        "metrics" => Command::Metrics(MetricsArgs { global }),
        "help" => Command::Help,
        other => {
            return Err(ParseError::new(format!(
                "unknown command {other:?}; run `graft --help`"
            )));
        }
    };
    Ok(command)
}

/// The canonical usage text printed to stderr on usage errors and stdout for
/// `--help`.
pub fn usage() -> &'static str {
    "graft — AI-native Git-compatible code platform CLI

Commands:
  graft version | --version | -V
  graft repo create   --server URL --repo owner/name [--mode primary|shadow_read_only|shadow_write_through] [--upstream URL] [--branch main] [--reject-ai-trailer=true]
  graft repo list     [--server URL] [--format table|json]
  graft repo get      [owner/name] [--repo owner/name] [--server URL] [--format table|json]
  graft repo update   [owner/name] [--mode M] [--upstream URL] [--branch B] [--bundle-uri U] [--bundle-access authenticated_only|public_read] [--lease-enforcement warn_only|enforce_on_push] [--reject-ai-trailer=bool] [--required-check ID]... [--clear-required-checks] [--hide-ref-prefix PFX]... [--clear-hide-ref-prefixes] [--scan-exclude-glob GLOB]... [--clear-scan-exclude-globs] [--hotspot-path PATH]... [--clear-hotspot-paths] [--closed-retention-secs SECS]
  graft repo delete   [owner/name] [--server URL] [--token TOKEN]   (Admin only; removes CP state only, keeps the bare ODB)
  graft metrics       [--server URL] [--format table|json]
  graft changes       --server URL --repo owner/name [--state open|queued|merged|closed] [--limit N] [--offset N] [--compact]
  graft change <num>  --server URL --repo owner/name
  graft change create [owner/name] --title T (--source REF | --head OID) [--target B] [--base OID] [--draft] [--claim-issue ID]
  graft change close  <num> [owner/name]
  graft change diff   <num> [owner/name]
  graft review approve|request-changes <num> [owner/name] [--body T] [--commit SHA]
  graft review comment <num> [owner/name] --body T [--path P] [--line N] [--commit SHA]
  graft approval create [owner/name] --ref REF --head OID [--ttl SECS] [--reason T]
  graft radar         --server URL --repo owner/name
  graft scan          [owner/name] [--rev REF | --base BASE --head HEAD] [--skip-binary] [--max-blob-bytes N] [--max-findings N] [--baseline FILE | --write-baseline FILE]
  graft fleet train   [--org ORG] [--server URL] [--format table|json]
  graft train [materialize|execute] [owner/name]
  graft train plan    [owner/name] [--changes N1,N2,...] [--max-batch N] [--materialize] [--prev-base OID]
  graft train bisect  [owner/name] --changes N1,N2,... [--materialize]
  graft train execute-batch [owner/name] --changes N1,N2,... --batch-digest SHA256 [--base-oid OID]
  graft land <num>    --server URL --repo owner/name
  graft lease claim   --server URL --repo owner/name --kind issue|path_prefix --value SCOPE --login USER [--agent ID] [--machine ID] [--ttl 7200]
  graft lease list    --server URL --repo owner/name
  graft lease renew   [owner/name] <lease-id> [--ttl SECS]
  graft lease release [owner/name] <lease-id>
  graft check record  [owner/name] --head OID --check ID --status pass|fail|pending [--policy-hash H] [--summary T]
  graft check list    [owner/name] [--head OID]
  graft artifact put          [owner/name] (--file PATH | --data TEXT) [--name N] [--content-type CT] [--change N]
  graft artifact list         [owner/name] [--change N]
  graft artifact get          [owner/name] <digest> [--out PATH]
  graft artifact migrate-refs [owner/name] [--git-dir PATH] [--prefix refs/heads/artifacts/] [--out FILE] [--dry-run]
  graft events watch  [owner/name] [--since ID] [--limit N] [--timeout SECS]
  graft shadow sync   --server URL --repo owner/name [--upstream URL] [--depth 50] [--max-prs 25] [--fetch-all-kept]
  graft shadow status --server URL --repo owner/name
  graft shadow report --server URL --repo owner/name
  graft peer status   [owner/name] [--server URL] [--repo owner/name] [--format table|json]
  graft peer sync     [owner/name] [--server URL] [--repo owner/name] [--format table|json]
  graft peer heal     [owner/name] [--server URL] [--repo owner/name] [--format table|json]
  graft maintain      --server URL --repo owner/name [--artifact-max-age SECONDS] [--refresh-bundle]
  graft doctor        [--server URL]

Repository resolution: --repo owner/name > GRAFT_REPO > git origin (inside a clone).

Global flags:
  --server URL      graftd base URL (default http://127.0.0.1:8420; env GRAFT_SERVER)
  --actor ID        actor forwarded as X-Graft-Actor (env GRAFT_ACTOR)
  --token TOKEN     bearer token (env GRAFT_TOKEN)
  --repo owner/name repository coordinate (env GRAFT_REPO)
  --format table|json  output format (default table; --json is a shorthand for json)
  --json            print raw JSON responses
  -h, --help        show this help
"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Env {
        Env::from_values(None, None)
    }

    fn parse_str(args: &[&str]) -> Result<Command, ParseError> {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        parse(&owned, env())
    }

    #[test]
    fn parses_repo_create_defaults() {
        let cmd = parse_str(&["repo", "create", "--repo", "acme/widget"]).unwrap();
        match cmd {
            Command::RepoCreate(a) => {
                assert_eq!(a.repo.full_name(), "acme/widget");
                assert_eq!(a.branch, "main");
                assert_eq!(a.mode, "");
                assert!(a.reject_ai_trailer);
                assert_eq!(a.global.server, DEFAULT_SERVER);
                assert!(!a.global.json);
            }
            other => panic!("expected RepoCreate, got {other:?}"),
        }
    }

    #[test]
    fn parses_repo_create_equals_and_bool_false() {
        let cmd = parse_str(&[
            "repo",
            "create",
            "--repo=acme/widget",
            "--mode=shadow_read_only",
            "--upstream=https://example.com/w.git",
            "--reject-ai-trailer=false",
        ])
        .unwrap();
        match cmd {
            Command::RepoCreate(a) => {
                assert_eq!(a.mode, "shadow_read_only");
                assert_eq!(a.upstream, "https://example.com/w.git");
                assert!(!a.reject_ai_trailer);
            }
            other => panic!("expected RepoCreate, got {other:?}"),
        }
    }

    #[test]
    fn parses_repo_list_with_env_server_and_json() {
        let owned: Vec<String> = ["repo", "list", "--json"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let env = Env::from_values(Some("http://env.example:9000"), Some("bot-1"));
        let cmd = parse(&owned, env).unwrap();
        match cmd {
            Command::RepoList(a) => {
                assert_eq!(a.global.server, "http://env.example:9000");
                assert_eq!(a.global.actor, "bot-1");
                assert!(a.global.json);
            }
            other => panic!("expected RepoList, got {other:?}"),
        }
    }

    #[test]
    fn flag_server_overrides_environment() {
        let cmd = parse_str(&["radar", "--repo", "o/r", "--server", "http://flag:1"]).unwrap();
        match cmd {
            Command::Radar(a) => assert_eq!(a.global.server, "http://flag:1"),
            other => panic!("expected Radar, got {other:?}"),
        }
    }

    #[test]
    fn parses_changes_with_state_and_pulls_alias() {
        let cmd = parse_str(&["pulls", "--repo", "o/r", "--state", "open"]).unwrap();
        match cmd {
            Command::Changes(a) => {
                assert_eq!(a.repo.full_name(), "o/r");
                assert_eq!(a.state, "open");
            }
            other => panic!("expected Changes, got {other:?}"),
        }
    }

    #[test]
    fn parses_change_number_positional() {
        let cmd = parse_str(&["change", "42", "--repo", "o/r"]).unwrap();
        match cmd {
            Command::Change(a) => {
                assert_eq!(a.number, 42);
                assert_eq!(a.repo.full_name(), "o/r");
            }
            other => panic!("expected Change, got {other:?}"),
        }
    }

    #[test]
    fn parses_land_number_after_flags() {
        let cmd = parse_str(&["land", "--repo", "o/r", "7"]).unwrap();
        match cmd {
            Command::Land(a) => {
                assert_eq!(a.number, 7);
                assert_eq!(a.mode, graft_core::wire::LandMode::Squash {});
            }
            other => panic!("expected Land, got {other:?}"),
        }
        let m = parse_str(&["land", "9", "--repo", "o/r", "--mode", "merge"]).unwrap();
        assert!(matches!(
            m,
            Command::Land(LandArgs {
                number: 9,
                mode: graft_core::wire::LandMode::Merge {},
                ..
            })
        ));
        let ff = parse_str(&["land", "9", "--repo", "o/r", "--mode", "ff-only"]).unwrap();
        assert!(matches!(
            ff,
            Command::Land(LandArgs {
                number: 9,
                mode: graft_core::wire::LandMode::FfOnly {},
                ..
            })
        ));
        assert!(parse_str(&["land", "9", "--repo", "o/r", "--mode", "bogus"]).is_err());
    }

    #[test]
    fn parses_lease_claim_defaults_and_agent_holder() {
        let cmd = parse_str(&[
            "lease", "claim", "--repo", "o/r", "--value", "12", "--login", "alice", "--agent",
            "agent-9", "--ttl", "300",
        ])
        .unwrap();
        match cmd {
            Command::LeaseClaim(a) => {
                assert_eq!(a.kind, "issue");
                assert_eq!(a.value, "12");
                assert_eq!(a.login, "alice");
                assert_eq!(a.agent, "agent-9");
                assert_eq!(a.ttl, 300);
            }
            other => panic!("expected LeaseClaim, got {other:?}"),
        }

        let alias = parse_str(&["lease", "acquire", "--repo", "o/r", "--value", "1"]).unwrap();
        assert!(matches!(alias, Command::LeaseClaim(_)));
    }

    #[test]
    fn parses_lease_list() {
        let cmd = parse_str(&["lease", "list", "--repo", "o/r"]).unwrap();
        assert!(matches!(cmd, Command::LeaseList(_)));
    }

    #[test]
    fn parses_shadow_sync_defaults() {
        let cmd = parse_str(&[
            "shadow",
            "sync",
            "--repo",
            "o/r",
            "--upstream",
            "https://x/y.git",
            "--fetch-all-kept",
        ])
        .unwrap();
        match cmd {
            Command::ShadowSync(a) => {
                assert_eq!(a.depth, 50);
                assert_eq!(a.max_prs, 25);
                assert!(a.fetch_all_kept);
            }
            other => panic!("expected ShadowSync, got {other:?}"),
        }
    }

    #[test]
    fn parses_shadow_status_and_report() {
        assert!(matches!(
            parse_str(&["shadow", "status", "--repo", "o/r"]).unwrap(),
            Command::ShadowStatus(_)
        ));
        assert!(matches!(
            parse_str(&["shadow", "report", "--repo", "o/r"]).unwrap(),
            Command::ShadowReport(_)
        ));
    }

    #[test]
    fn parses_peer_status_and_sync() {
        let status = parse_str(&["peer", "status", "--repo", "o/r"]).unwrap();
        match status {
            Command::Peer(a) => {
                assert_eq!(a.action, PeerAction::Status);
                assert_eq!(a.repo.full_name(), "o/r");
                assert!(!a.global.json);
            }
            other => panic!("expected Peer, got {other:?}"),
        }
        // Positional owner/name and --format json both resolve.
        let sync = parse_str(&["peer", "sync", "o/r", "--format", "json"]).unwrap();
        match sync {
            Command::Peer(a) => {
                assert_eq!(a.action, PeerAction::Sync);
                assert_eq!(a.repo.full_name(), "o/r");
                assert!(a.global.json);
            }
            other => panic!("expected Peer, got {other:?}"),
        }
        // `--json` shorthand is accepted too.
        let sync2 = parse_str(&["peer", "sync", "--repo", "o/r", "--json"]).unwrap();
        assert!(matches!(sync2, Command::Peer(a) if a.action == PeerAction::Sync && a.global.json));
        // Unknown subcommand fails closed.
        assert!(parse_str(&["peer", "frobnicate", "--repo", "o/r"]).is_err());
    }

    #[test]
    fn parses_peer_repo_from_graft_repo_env() {
        let env = Env {
            server: None,
            actor: None,
            token: None,
            repo: Some("env/o-repo".to_string()),
        };
        let owned: Vec<String> = ["peer", "status"].iter().map(|s| s.to_string()).collect();
        let cmd = parse(&owned, env).unwrap();
        match cmd {
            Command::Peer(a) => assert_eq!(a.repo.full_name(), "env/o-repo"),
            other => panic!("expected Peer, got {other:?}"),
        }
    }

    #[test]
    fn parses_maintain_flags() {
        let cmd = parse_str(&[
            "maintain",
            "--repo",
            "o/r",
            "--artifact-max-age",
            "86400",
            "--refresh-bundle",
        ])
        .unwrap();
        match cmd {
            Command::Maintain(a) => {
                assert_eq!(a.artifact_max_age_seconds, 86400);
                assert!(a.refresh_bundle);
            }
            other => panic!("expected Maintain, got {other:?}"),
        }
    }

    #[test]
    fn parses_doctor_without_repo() {
        assert!(matches!(
            parse_str(&["doctor"]).unwrap(),
            Command::Doctor(_)
        ));
    }

    #[test]
    fn accepts_single_dash_go_style_flags() {
        let cmd = parse_str(&["radar", "-repo", "o/r", "-server", "http://x"]).unwrap();
        match cmd {
            Command::Radar(a) => {
                assert_eq!(a.repo.full_name(), "o/r");
                assert_eq!(a.global.server, "http://x");
            }
            other => panic!("expected Radar, got {other:?}"),
        }
    }

    #[test]
    fn accepts_positional_repo_coordinate() {
        let cmd = parse_str(&["radar", "o/r"]).unwrap();
        match cmd {
            Command::Radar(a) => assert_eq!(a.repo.full_name(), "o/r"),
            other => panic!("expected Radar, got {other:?}"),
        }
    }

    #[test]
    fn help_variants_parse() {
        assert!(matches!(parse_str(&["--help"]).unwrap(), Command::Help));
        assert!(matches!(parse_str(&["help"]).unwrap(), Command::Help));
        assert!(matches!(
            parse_str(&["repo", "list", "--help"]).unwrap(),
            Command::Help
        ));
    }

    #[test]
    fn rejects_bad_repo_and_missing_repo() {
        assert!(parse_str(&["radar", "--repo", "noslash"]).is_err());
        assert!(parse_str(&["radar", "--repo", "a/b/c"]).is_err());
        assert!(parse_str(&["radar"]).is_err());
    }

    #[test]
    fn rejects_unknown_command_and_flag() {
        assert!(parse_str(&["frobnicate"]).is_err());
        assert!(parse_str(&["radar", "--repo", "o/r", "--bogus"]).is_err());
    }

    #[test]
    fn rejects_invalid_numbers_and_bools() {
        assert!(parse_str(&["change", "nope", "--repo", "o/r"]).is_err());
        assert!(parse_str(&["lease", "claim", "--repo", "o/r", "--ttl", "soon"]).is_err());
        assert!(
            parse_str(&[
                "repo",
                "create",
                "--repo",
                "o/r",
                "--reject-ai-trailer=maybe"
            ])
            .is_err()
        );
    }

    #[test]
    fn double_dash_ends_flags() {
        let cmd = parse_str(&["change", "--repo", "o/r", "--", "9"]).unwrap();
        match cmd {
            Command::Change(a) => assert_eq!(a.number, 9),
            other => panic!("expected Change, got {other:?}"),
        }
    }

    #[test]
    fn version_variants_parse() {
        assert!(matches!(
            parse_str(&["--version"]).unwrap(),
            Command::Version
        ));
        assert!(matches!(parse_str(&["-V"]).unwrap(), Command::Version));
        assert!(matches!(parse_str(&["version"]).unwrap(), Command::Version));
    }

    #[test]
    fn format_flag_maps_to_json_and_rejects_unknown() {
        let json = parse_str(&["repo", "list", "--format", "json"]).unwrap();
        assert!(json.global().unwrap().json);
        let table = parse_str(&["repo", "list", "--format", "table"]).unwrap();
        assert!(!table.global().unwrap().json);
        assert!(parse_str(&["repo", "list", "--format", "yaml"]).is_err());
    }

    #[test]
    fn graft_repo_env_is_used_as_fallback() {
        let env = Env {
            server: None,
            actor: None,
            token: None,
            repo: Some("env/repo".to_owned()),
        };
        let owned: Vec<String> = ["lease", "list"].iter().map(|s| s.to_string()).collect();
        let cmd = parse(&owned, env).unwrap();
        match cmd {
            Command::LeaseList(a) => assert_eq!(a.repo.full_name(), "env/repo"),
            other => panic!("expected LeaseList, got {other:?}"),
        }
    }

    #[test]
    fn repo_update_parses_all_patch_fields() {
        let cmd = parse_str(&[
            "repo",
            "update",
            "o/r",
            "--mode",
            "shadow_write_through",
            "--upstream",
            "https://e/r.git",
            "--branch",
            "dev",
            "--bundle-uri",
            "bundle://x",
            "--lease-enforcement",
            "enforce_on_push",
            "--reject-ai-trailer=false",
        ])
        .unwrap();
        match cmd {
            Command::RepoUpdate(a) => {
                assert_eq!(a.repo.full_name(), "o/r");
                assert_eq!(a.mode.as_deref(), Some("shadow_write_through"));
                assert_eq!(a.upstream.as_deref(), Some("https://e/r.git"));
                assert_eq!(a.branch.as_deref(), Some("dev"));
                assert_eq!(a.bundle_uri.as_deref(), Some("bundle://x"));
                assert_eq!(a.bundle_access, None);
                assert_eq!(a.lease_enforcement.as_deref(), Some("enforce_on_push"));
                assert_eq!(a.reject_ai_trailer, Some(false));
                assert_eq!(a.required_checks, ListPatch::Unchanged {});
                assert_eq!(a.hide_ref_prefixes, ListPatch::Unchanged {});
                assert_eq!(a.closed_retention_secs, None);
            }
            other => panic!("expected RepoUpdate, got {other:?}"),
        }
    }

    #[test]
    fn repo_update_parses_and_validates_policy_flags() {
        let p = |s: &str| parse_str(&s.split_whitespace().collect::<Vec<_>>());
        let rep = |v: &[&str]| ListPatch::Replace {
            values: v.iter().map(|s| (*s).into()).collect(),
        };
        assert_eq!(ListPatch::default(), ListPatch::Unchanged {});
        let Ok(Command::RepoUpdate(a)) = p(
            "repo update o/r --required-check ci/unit --required-check ci/lint --hide-ref-prefix refs/heads/artifacts/ --hide-ref-prefix refs/tmp/ --bundle-access public_read --closed-retention-secs 86400",
        ) else {
            panic!("expected RepoUpdate");
        };
        assert_eq!(a.required_checks, rep(&["ci/unit", "ci/lint"]));
        assert_eq!(
            a.hide_ref_prefixes,
            rep(&["refs/heads/artifacts/", "refs/tmp/"])
        );
        assert_eq!(a.bundle_access.as_deref(), Some("public_read"));
        assert_eq!(a.closed_retention_secs, Some(86400));
        let Ok(Command::RepoUpdate(c)) = p(
            "repo update o/r --clear-required-checks --clear-hide-ref-prefixes --bundle-access authenticated_only --closed-retention-secs 0",
        ) else {
            panic!("expected RepoUpdate");
        };
        assert_eq!(
            (c.required_checks, c.hide_ref_prefixes),
            (rep(&[]), rep(&[]))
        );
        assert_eq!(c.bundle_access.as_deref(), Some("authenticated_only"));
        assert_eq!(c.closed_retention_secs, Some(0));
        for bad in [
            "repo update o/r --required-check ci/a --clear-required-checks",
            "repo update o/r --hide-ref-prefix refs/x/ --clear-hide-ref-prefixes",
            "repo update o/r --required-check=",
            "repo update o/r --bundle-access bogus",
            "repo update o/r --bundle-access authenticated",
            "repo update o/r --bundle-access=",
            "repo update o/r --closed-retention-secs -1",
            "repo update o/r --closed-retention-secs abc",
            "repo update o/r --closed-retention-secs=",
        ] {
            assert!(p(bad).is_err(), "{bad}");
        }
        assert!(parse_str(&["repo", "update", "o/r", "--hide-ref-prefix", "   "]).is_err());
        let h = usage();
        let flags = "--required-check --clear-required-checks --hide-ref-prefix --clear-hide-ref-prefixes --bundle-access --closed-retention-secs";
        assert!(flags.split_whitespace().all(|f| h.contains(f)));
    }

    #[test]
    fn lease_renew_and_release_parse_id_and_ttl() {
        let renew = parse_str(&["lease", "renew", "o/r", "lease-7", "--ttl", "300"]).unwrap();
        match renew {
            Command::LeaseRenew(a) => {
                assert_eq!(a.lease_id, "lease-7");
                assert_eq!(a.ttl, 300);
                assert_eq!(a.repo.full_name(), "o/r");
            }
            other => panic!("expected LeaseRenew, got {other:?}"),
        }
        let release = parse_str(&["lease", "release", "lease-9", "--repo", "o/r"]).unwrap();
        match release {
            Command::LeaseRelease(a) => assert_eq!(a.lease_id, "lease-9"),
            other => panic!("expected LeaseRelease, got {other:?}"),
        }
    }

    #[test]
    fn check_record_requires_head_check_and_valid_status() {
        let ok = parse_str(&[
            "check",
            "record",
            "o/r",
            "--head",
            "abc123",
            "--check",
            "build",
            "--status",
            "pending",
            "--policy-hash",
            "ph",
        ])
        .unwrap();
        assert!(matches!(ok, Command::CheckRecord(_)));
        assert!(
            parse_str(&["check", "record", "o/r", "--check", "c", "--status", "pass"]).is_err()
        );
        assert!(
            parse_str(&[
                "check", "record", "o/r", "--head", "h", "--check", "c", "--status", "bogus"
            ])
            .is_err()
        );
    }

    #[test]
    fn artifact_put_requires_exactly_one_source() {
        let file = parse_str(&[
            "artifact",
            "put",
            "o/r",
            "--file",
            "/tmp/a.bin",
            "--name",
            "a",
        ])
        .unwrap();
        assert!(matches!(file, Command::ArtifactPut(_)));
        assert!(parse_str(&["artifact", "put", "o/r"]).is_err());
        assert!(parse_str(&["artifact", "put", "o/r", "--file", "a", "--data", "x"]).is_err());
    }

    #[test]
    fn artifact_get_and_events_watch_parse() {
        let get = parse_str(&["artifact", "get", "o/r", "sha256:abc", "--out", "/tmp/o"]).unwrap();
        match get {
            Command::ArtifactGet(a) => {
                assert_eq!(a.digest, "sha256:abc");
                assert_eq!(a.out, "/tmp/o");
            }
            other => panic!("expected ArtifactGet, got {other:?}"),
        }
        let watch = parse_str(&[
            "events",
            "watch",
            "o/r",
            "--since",
            "3",
            "--limit",
            "2",
            "--timeout",
            "5",
        ])
        .unwrap();
        match watch {
            Command::EventsWatch(a) => {
                assert_eq!(a.since, 3);
                assert_eq!(a.limit, 2);
                assert_eq!(a.timeout, 5);
            }
            other => panic!("expected EventsWatch, got {other:?}"),
        }
    }

    #[test]
    fn parses_workflow_commands_and_rejects_invalid() {
        let p = |s: &str| parse_str(&s.split_whitespace().collect::<Vec<_>>());
        assert!(matches!(p("train o/r"), Ok(Command::Train(a)) if a.action == TrainAction::Status));
        assert!(
            matches!(p("train materialize o/r"), Ok(Command::Train(a)) if a.action == TrainAction::Materialize)
        );
        assert!(
            matches!(p("train execute --repo o/r"), Ok(Command::Train(a)) if a.action == TrainAction::Execute)
        );
        assert!(matches!(
            p("train execute-batch o/r --changes 1,2 --batch-digest abcd --base-oid 1111"),
            Ok(Command::Train(a))
                if a.action
                    == TrainAction::ExecuteBatch {
                        changes: vec![1, 2],
                        batch_digest: "abcd".into(),
                        base_oid: "1111".into(),
                    }
        ));
        assert!(
            matches!(p("change create o/r --title A --source refs/heads/f --target main --draft --claim-issue 4"), Ok(Command::ChangeCreate(a)) if a.draft && a.claim_issue == "4")
        );
        assert!(matches!(p("change close 7 o/r"), Ok(Command::ChangeClose(a)) if a.number == 7));
        assert!(matches!(p("change diff o/r 8"), Ok(Command::ChangeDiff(a)) if a.number == 8));
        assert!(
            matches!(p("review approve 5 o/r --commit abc"), Ok(Command::Review(a)) if a.number == 5 && a.action == ReviewAction::Approve)
        );
        assert!(
            matches!(p("review request-changes 5 o/r --body fix"), Ok(Command::Review(a)) if a.action == ReviewAction::RequestChanges)
        );
        assert!(
            matches!(p("review comment 5 o/r --body nit --path a.rs --line 3"), Ok(Command::Review(a)) if matches!(a.action, ReviewAction::Comment { line: Some(3), .. }))
        );
        assert!(
            matches!(p("approval create o/r --ref refs/heads/main --head abc --ttl 600 --reason hotfix"), Ok(Command::ApprovalCreate(a)) if a.ttl_secs == Some(600))
        );
        for bad in [
            "train bogus o/r",
            "change create o/r --source f",
            "change create o/r --title t",
            "review request-changes 5 o/r",
            "review approve 5 o/r --path a.rs",
            "review comment 5 o/r --body n --line 3",
            "review comment 5 o/r --body n --path a.rs --line 0",
            "approval create o/r --ref r",
            "approval create o/r --ref r --head h --ttl 0",
            "approval bogus o/r",
        ] {
            assert!(p(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parses_fleet_peer_heal_and_scan_baseline() {
        let p = |s: &str| parse_str(&s.split_whitespace().collect::<Vec<_>>());
        assert!(
            matches!(p("fleet train").unwrap(), Command::Fleet(a) if a.action == FleetAction::Train {} && a.org.is_none() && !a.global.json)
        );
        assert!(
            matches!(p("fleet train o/r").unwrap(), Command::Fleet(a) if a.action == FleetAction::Train {})
        );
        assert!(
            matches!(p("fleet train --org acme --json").unwrap(), Command::Fleet(a) if a.org.as_deref() == Some("acme") && a.global.json)
        );
        assert!(
            matches!(p("fleet train --format json").unwrap(), Command::Fleet(a) if a.global.json)
        );
        assert!(
            matches!(p("peer heal o/r").unwrap(), Command::Peer(a) if a.action == PeerAction::Heal && a.repo.full_name() == "o/r")
        );
        assert!(
            matches!(p("peer heal --repo o/r --json").unwrap(), Command::Peer(a) if a.action == PeerAction::Heal && a.global.json)
        );
        assert!(
            matches!(p("scan o/r").unwrap(), Command::Scan(a) if a.baseline == ScanBaselineMode::Off {})
        );
        assert!(
            matches!(p("scan o/r --baseline b.json").unwrap(), Command::Scan(a) if a.baseline == ScanBaselineMode::Diff { path: "b.json".into() })
        );
        assert!(
            matches!(p("scan o/r --write-baseline w.json").unwrap(), Command::Scan(a) if a.baseline == ScanBaselineMode::Write { path: "w.json".into() })
        );
        for bad in [
            "fleet",
            "fleet bad",
            "fleet train extra",
            "fleet train o/r a/b",
            "fleet train --org ../x",
        ] {
            assert!(p(bad).is_err(), "{bad}");
        }
        for bad in [
            &["fleet", "train", "--org", ""][..],
            &["scan", "o/r", "--baseline", "a", "--write-baseline", "b"],
            &["scan", "o/r", "--baseline", "  "],
            &["scan", "o/r", "--write-baseline", ""],
        ] {
            assert!(parse_str(bad).is_err(), "{bad:?}");
        }
        let h = usage();
        assert!(
            ["fleet train", "peer heal", "--baseline", "--write-baseline"]
                .iter()
                .all(|n| h.contains(n))
        );
    }

    #[test]
    fn repo_get_resolves_coordinate_sources() {
        let Ok(Command::RepoGet(a)) = parse_str(&["repo", "get", "acme/widget"]) else {
            panic!("expected RepoGet");
        };
        assert_eq!(a.repo.full_name(), "acme/widget");
        assert!(!a.global.json);
        let Ok(Command::RepoGet(flag_repo)) = parse_str(&["repo", "get", "--repo", "o/r"]) else {
            panic!("expected RepoGet via --repo");
        };
        assert_eq!(flag_repo.repo.full_name(), "o/r");
        let mut env = env();
        env.repo = Some("env/repo".to_owned());
        let args: Vec<String> = ["repo", "get", "--json"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let Ok(Command::RepoGet(env_got)) = parse(&args, env) else {
            panic!("expected RepoGet via env");
        };
        assert_eq!(env_got.repo.full_name(), "env/repo");
        assert!(env_got.global.json);
        assert!(parse_str(&["repo", "get"]).is_err());
        assert!(parse_str(&["repo", "get", "bad"]).is_err());
    }

    #[test]
    fn repo_update_parses_scan_exclude_and_hotspot_patches() {
        let Ok(Command::RepoUpdate(defaults)) = parse_str(&["repo", "update", "o/r"]) else {
            panic!("expected RepoUpdate");
        };
        assert_eq!(defaults.scan_exclude_globs, ListPatch::Unchanged {});
        assert_eq!(defaults.hotspot_paths, ListPatch::Unchanged {});

        let Ok(Command::RepoUpdate(set)) = parse_str(&[
            "repo",
            "update",
            "o/r",
            "--scan-exclude-glob",
            "fixtures/**",
            "--scan-exclude-glob=tests/**",
            "--hotspot-path",
            "docs/api/**",
        ]) else {
            panic!("expected RepoUpdate with patches");
        };
        assert_eq!(
            set.scan_exclude_globs,
            ListPatch::Replace {
                values: vec!["fixtures/**".to_owned(), "tests/**".to_owned()]
            }
        );
        assert_eq!(
            set.hotspot_paths,
            ListPatch::Replace {
                values: vec!["docs/api/**".to_owned()]
            }
        );

        let Ok(Command::RepoUpdate(clear)) = parse_str(&[
            "repo",
            "update",
            "o/r",
            "--clear-scan-exclude-globs",
            "--clear-hotspot-paths",
        ]) else {
            panic!("expected cleared RepoUpdate");
        };
        assert_eq!(
            clear.scan_exclude_globs,
            ListPatch::Replace { values: Vec::new() }
        );
        assert_eq!(
            clear.hotspot_paths,
            ListPatch::Replace { values: Vec::new() }
        );

        for bad in [
            &[
                "repo",
                "update",
                "o/r",
                "--scan-exclude-glob",
                "a/**",
                "--clear-scan-exclude-globs",
            ][..],
            &[
                "repo",
                "update",
                "o/r",
                "--hotspot-path",
                "src/**",
                "--clear-hotspot-paths",
            ],
            &["repo", "update", "o/r", "--scan-exclude-glob="],
            &["repo", "update", "o/r", "--hotspot-path", "  "],
        ] {
            assert!(parse_str(bad).is_err(), "{bad:?}");
        }
        let h = usage();
        for flag in [
            "repo get",
            "--scan-exclude-glob",
            "--clear-scan-exclude-globs",
            "--hotspot-path",
            "--clear-hotspot-paths",
        ] {
            assert!(h.contains(flag), "usage missing {flag}");
        }
    }
}
