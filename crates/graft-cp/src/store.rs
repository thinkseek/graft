//! Pure Control Plane coordination state.
//!
//! Rust port of `internal/store/store.go`. `Store` persists one JSON document
//! per repository at `<data-dir>/cp-state/<owner>/<repo>.json` using an
//! atomic temp-file + rename. The on-disk schema is identical to the Go
//! `RepoState` struct; Go `null` slices and zero-value enum strings are
//! tolerated via [`crate::compat`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, RwLock, atomic};
use std::time::Duration;

use sha2::{Digest, Sha256};

use graft_core::model::{
    ArtifactMeta, Attestation, AttestationVerdictKind, Change, ChangeStateKind, DriftHitRecord,
    DriftOutcome, Event, Lease, LeaseScopeKind, Mergeability, PeerStatus, Principal,
    ProtectedApproval, RepoConfig, RepoMetrics, RepoMetricsSnapshot, RepoModeKind, RepoPatch,
    ShadowObservationBasis, ShadowReport, ShadowSnapshot, ShadowStatus, path_prefix_overlaps,
    validate_repo_mode_transition,
};

use graft_core::text::hex_encode;

use crate::compat::normalize_go_json;
use crate::error::{CpError, CpResult};
use crate::timex;

/// The persisted per-repository document. Field order mirrors the Go struct
/// so pretty-printed output stays close to the live state files.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RepoState {
    pub config: RepoConfig,
    #[serde(default)]
    pub ref_epoch: u64,
    #[serde(default)]
    pub next_change_number: i64,
    #[serde(default)]
    pub changes: Vec<Change>,
    #[serde(default)]
    pub leases: Vec<Lease>,
    #[serde(default)]
    pub attestations: Vec<Attestation>,
    #[serde(default)]
    pub artifacts: Vec<ArtifactMeta>,
    #[serde(default)]
    pub shadow: Option<ShadowStatus>,
    /// Durable PeerReconcile convergence status for Primary + upstream repos.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<PeerStatus>,
    #[serde(default)]
    pub shadow_history: Vec<ShadowSnapshot>,
    #[serde(default)]
    pub drift_ledger: Vec<DriftHitRecord>,
    #[serde(default)]
    pub alerted_pr_notes: std::collections::BTreeMap<i64, Vec<String>>,
    /// First observed `head_oid` when a PR entered `alerted_pr_notes` (#37).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub alerted_pr_heads: std::collections::BTreeMap<i64, String>,
    /// One-time exact-head protected-path approvals (only token digests).
    #[serde(default)]
    pub approvals: Vec<ProtectedApproval>,
    /// Durable lifetime observability counters. Old state files without this
    /// key deserialize to all-zero counters.
    #[serde(default)]
    pub metrics: RepoMetrics,
    /// Controller failover term for Spawn fencing. Advanced only by a verified
    /// quorum failover (`advance_spawn_quorum_term`), never by ordinary DP
    /// ref mutations, so the high `ref_epoch` sequence cannot fence fresh
    /// per-task Spawn leases. Old state files default to 0.
    #[serde(default)]
    pub spawn_quorum_term: u64,
    /// Highest accepted `lease_epoch` per canonical Spawn task slug. A stale
    /// worker replaying a lower epoch for the same task is fenced; fresh tasks
    /// start from zero regardless of the DP `ref_epoch` sequence.
    #[serde(default)]
    pub spawn_task_epochs: std::collections::BTreeMap<String, u64>,
    /// Canonical SHA-256 of the bundle accepted at the task's latest
    /// `spawn_task_epochs` entry, used to allow idempotent equal-epoch exact
    /// replays while rejecting conflicting replays.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub spawn_task_bundle_hashes: std::collections::BTreeMap<String, String>,
    /// Monotonic generation bumped on every full JSON snapshot rewrite. WAL
    /// records in `<repo>.changes.jsonl` carry this generation so a crash
    /// between snapshot rename and WAL deletion can never replay stale entries.
    #[serde(default)]
    pub journal_gen: u64,
    /// Repository webhooks delivered asynchronously with HMAC-SHA256 signatures (#22).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub webhooks: Vec<crate::webhook::WebhookConfig>,
    /// Pull request reviews (#20).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reviews: Vec<graft_core::model::PullReview>,
    /// Pull request conversation and inline comments (#20).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub comments: Vec<graft_core::model::PullComment>,
}

/// Number of O(1) WAL appends before automatically compacting into the full
/// per-repo JSON snapshot and removing the WAL file.
const JOURNAL_COMPACT_THRESHOLD: usize = 256;
const WAL_FORMAT_VERSION: u8 = 1;

/// Legacy pre-v1 WAL line (`{"gen":...,"next_change_number":...,"change":...}`)
/// kept strictly for zero-downtime backward-compatible replay of existing
/// `<repo>.changes.jsonl` journals.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeWalEntry {
    r#gen: u64,
    next_change_number: i64,
    change: Change,
}

/// Versioned generation-tagged WAL record persisted to `<repo>.changes.jsonl`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct RepoWalRecord {
    v: u8,
    r#gen: u64,
    #[serde(flatten)]
    op: RepoWalOp,
}

/// Closed tagged ADT of O(1) append-only repository state mutations.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum RepoWalOp {
    UpsertChange {
        next_change_number: i64,
        change: Box<Change>,
    },
    ClaimLease {
        lease: Lease,
        #[serde(default, skip_serializing_if = "graft_core::model::Timestamp::is_zero")]
        prune_before: graft_core::model::Timestamp,
    },
    RenewLease {
        lease_id: String,
        expires_at: graft_core::model::Timestamp,
    },
    ReleaseLease {
        lease_id: String,
    },
    AddAttestation {
        attestation: Attestation,
    },
    UpdateAttestation {
        attestation: Attestation,
    },
    AddReview {
        review: graft_core::model::PullReview,
    },
    AddComment {
        comment: graft_core::model::PullComment,
    },
    AddArtifact {
        artifact: ArtifactMeta,
    },
    AddApproval {
        approval: ProtectedApproval,
    },
    RecordSpawnTaskEpoch {
        task_slug: String,
        epoch: u64,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        bundle_sha256: String,
    },
    SyncChangesBatch {
        next_change_number: i64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        upserts: Vec<Change>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        close_gh_pr_nums: Vec<i64>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        evicted_gh_pr_nums: Vec<i64>,
        #[serde(default, skip_serializing_if = "graft_core::model::Timestamp::is_zero")]
        closed_at: graft_core::model::Timestamp,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        released_lease_ids: Vec<String>,
    },
    UpdateShadow {
        status: Box<ShadowStatus>,
    },
    FinalizeShadowSync {
        status: Box<ShadowStatus>,
        snap: ShadowSnapshot,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        active_alerts: Vec<(i64, Vec<String>)>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        evicted_open_prs: Vec<i64>,
        #[serde(default)]
        drained_metrics: RepoMetrics,
    },
}

enum WalDecision {
    Noop {},
    Append { op: RepoWalOp },
    Compact { op: RepoWalOp },
}

/// Opaque snapshot wrapper enforcing at compile time that every full-file
/// snapshot rewrite advances `RepoState::journal_gen`.
struct StateSnapshot(RepoState);

fn take_state_snapshot(mut st: RepoState) -> StateSnapshot {
    st.journal_gen = st.journal_gen.saturating_add(1);
    StateSnapshot(st)
}

/// Maximum deduplicated alert strings retained per drift-ledger record or PR
/// alert bucket. Prevents megabyte-scale amplification on wide hotspot PRs.
const MAX_DRIFT_ALERTS_PER_RECORD: usize = 16;
const MAX_ATTESTATIONS_PER_REPO: usize = 2_000;
const MAX_REVIEWS_PER_REPO: usize = 2_000;
const MAX_COMMENTS_PER_REPO: usize = 5_000;
const MAX_APPROVALS_PER_REPO: usize = 500;
const MAX_ARTIFACTS_PER_REPO: usize = 1_000;
const MAX_ACTIVE_LEASES_PER_REPO: usize = 1_000;
const MAX_LEASE_TTL_SECS: u64 = 7 * 24 * 60 * 60;
/// Maximum byte length accepted for a Spawn task slug (P1 #7).
pub(crate) const MAX_SPAWN_TASK_SLUG_LEN: usize = 256;
/// Maximum per-repo `spawn_task_epochs` fencing entries retained (P1 #7).
const MAX_SPAWN_TASK_EPOCHS_PER_REPO: usize = 4_096;

/// Targeted read-only view of repository changes needed by GitHub shadow sync
/// without cloning archived or unrelated change records.
pub struct GithubSyncView {
    pub existing_by_change_id: HashMap<String, Change>,
    pub existing_by_num: HashMap<i64, Change>,
    pub occupied_numbers: HashSet<i64>,
}

/// Partial mutation applied to an existing attestation / check-run (#23).
#[derive(Debug, Default, Clone)]
pub struct AttestationPatch {
    pub verdict: Option<graft_core::model::AttestationVerdictKind>,
    pub summary: Option<String>,
    pub duration_ms: Option<i64>,
    pub artifact_digest: Option<String>,
    pub policy_hash: Option<String>,
}

/// Closed authorization context for [`Store::release_lease_with_auth`].
pub enum LeaseReleaseAuth<'a> {
    /// Internal / dev-open caller bypassing holder ownership check.
    Unchecked {},
    /// Authenticated principal; non-maintainers may release only their own lease.
    Principal {
        caller: &'a Principal,
        can_override: bool,
    },
}

/// Closed authorization context for change ownership checks performed inside
/// the persist-locked store mutation (closes read/check/write TOCTOU windows).
pub enum ChangeMutationAuth {
    /// Maintainer/Admin (or trusted internal) path.
    Maintainer {},
    /// Authenticated principal; may mutate only its own changes (or legacy
    /// unowned rows whose `author.login` is empty).
    Principal { principal: Principal },
    /// Unauthenticated caller: only legacy unowned rows are mutable.
    Unbound {},
}

impl ChangeMutationAuth {
    /// True when this caller may mutate `existing`.
    #[must_use]
    pub fn can_mutate(&self, existing: &graft_core::model::Change) -> bool {
        match self {
            Self::Maintainer {} => true,
            Self::Principal { principal } => {
                existing.author.login.is_empty() || same_holder(&existing.author, principal)
            }
            Self::Unbound {} => existing.author.login.is_empty(),
        }
    }
}

/// Compact runtime sidecar persisted to `cp-runtime/<owner>/<name>.json`
/// (~300–600 B) so frequent metric ticks, ref-epoch bumps, and no-op
/// PeerReconcile heartbeats never rewrite the full repository state document
/// while remaining crash-durable and rollback-safe.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct RuntimeSidecar {
    #[serde(default)]
    metrics: RepoMetrics,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    peer: Option<PeerStatus>,
    #[serde(default)]
    ref_epoch: u64,
}

impl RuntimeSidecar {
    fn from_state(st: &RepoState) -> Self {
        Self {
            metrics: st.metrics.clone(),
            peer: st.peer.clone(),
            ref_epoch: st.ref_epoch,
        }
    }
}

/// Prepared durable runtime-sidecar mutation awaiting atomic persistence.
struct PreparedRuntimeWrite {
    next_metrics: RepoMetrics,
    sidecar: RuntimeSidecar,
    drained: RepoMetrics,
}

/// Zero-clone projection returned by [`Store::metrics_rows`].
#[derive(Debug, Clone)]
pub struct RepoMetricsRow {
    pub snapshot: RepoMetricsSnapshot,
    pub is_primary_upstream: bool,
}

/// One guarded mergeability refresh entry for
/// [`Store::batch_update_mergeability`].
#[derive(Debug, Clone)]
pub struct MergeabilityUpdate {
    pub number: i64,
    pub expected_head_oid: String,
    pub mergeability: Mergeability,
}

/// Detail level for [`Store::list_changes_paged`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChangeDetailLevel {
    Full {},
    Compact {},
}

/// Filter and pagination parameters for listing changes.
#[derive(Debug, Clone, Copy)]
pub struct ChangeListQuery {
    pub state: Option<ChangeStateKind>,
    pub offset: usize,
    pub limit: Option<usize>,
    pub detail: ChangeDetailLevel,
}

/// In-memory subscription map for one repository.
type SubMap = HashMap<u64, SyncSender<Event>>;

struct Inner {
    repos: HashMap<String, RepoState>,
    repo_revs: HashMap<String, u64>,
    rev_seq: u64,
    events: HashMap<String, Vec<Event>>,
    subs: HashMap<String, SubMap>,
    seq: i64,
    next_sub: u64,
}

impl Inner {
    fn bump_repo_rev(&mut self, key: &str) {
        self.rev_seq = self.rev_seq.wrapping_add(1).max(1);
        self.repo_revs.insert(key.to_string(), self.rev_seq);
    }
}

/// Thread-safe coordination store.
///
/// Lock ordering invariant (deadlock-free): always acquire a per-repo persist
/// lock (`persist_lock`) BEFORE acquiring `inner` when a mutation writes to
/// disk, and release `inner` BEFORE streaming JSON to disk so no repository's
/// I/O can block readers or other repositories.
pub struct Store {
    root: PathBuf,
    inner: RwLock<Inner>,
    persist_locks: Vec<Arc<Mutex<()>>>,
    journal_counts: Mutex<HashMap<String, usize>>,
    /// In-memory deferred metric deltas (e.g. per-fetch `git_fetches`) merged
    /// into reads and flushed opportunistically on durable `.runtime.json`
    /// writes so hot read-only Git authorizations never fsync.
    pending_metrics: Mutex<HashMap<String, RepoMetrics>>,
    tmp_counter: atomic::AtomicU64,
    sse_dropped_events: atomic::AtomicU64,
    webhooks: crate::webhook::WebhookDispatcher,
}

/// Fixed number of persist-lock stripes; per-repo mutation locks are hashed
/// into this many buckets so arbitrary/bogus repo keys can never grow the
/// lock table without bound.
const PERSIST_LOCK_STRIPES: usize = 256;

fn new_persist_locks() -> Vec<Arc<Mutex<()>>> {
    (0..PERSIST_LOCK_STRIPES)
        .map(|_| Arc::new(Mutex::new(())))
        .collect()
}

impl Store {
    /// Open (or create) the store under `data_dir` and load every state file.
    pub fn open(data_dir: impl AsRef<Path>) -> CpResult<Self> {
        let root = data_dir.as_ref().to_path_buf();
        let base = root.join("cp-state");
        let runtime_base = root.join("cp-runtime");
        create_private_dir_all(&base)?;
        if runtime_base.exists() {
            tighten_private_dir(&runtime_base)?;
        }
        let (repos, journal_counts) = load_all(&base, &runtime_base)?;
        Ok(Self {
            root,
            inner: RwLock::new(Inner {
                repos,
                repo_revs: HashMap::new(),
                rev_seq: 1,
                events: HashMap::new(),
                subs: HashMap::new(),
                seq: 0,
                next_sub: 0,
            }),
            persist_locks: new_persist_locks(),
            journal_counts: Mutex::new(journal_counts),
            pending_metrics: Mutex::new(HashMap::new()),
            tmp_counter: atomic::AtomicU64::new(0),
            sse_dropped_events: atomic::AtomicU64::new(0),
            webhooks: crate::webhook::WebhookDispatcher::new(),
        })
    }

    /// Number of SSE events dropped because a subscriber's 32-slot channel was full.
    #[must_use]
    pub fn sse_dropped_events(&self) -> u64 {
        self.sse_dropped_events.load(atomic::Ordering::Relaxed)
    }

    /// Snapshot `(delivered, failed, dropped)` outbound webhook counters.
    #[must_use]
    pub fn webhook_stats(&self) -> (u64, u64, u64) {
        self.webhooks.stats()
    }

    /// Root data directory.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.root
    }

    fn state_path(&self, owner: &str, name: &str) -> PathBuf {
        self.root
            .join("cp-state")
            .join(owner)
            .join(format!("{name}.json"))
    }

    fn journal_path(&self, owner: &str, name: &str) -> PathBuf {
        self.root
            .join("cp-state")
            .join(owner)
            .join(format!("{name}.changes.jsonl"))
    }

    fn runtime_path(&self, owner: &str, name: &str) -> PathBuf {
        self.root
            .join("cp-runtime")
            .join(owner)
            .join(format!("{name}.json"))
    }

    fn persist_lock(&self, key: &str) -> Arc<Mutex<()>> {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for b in key.as_bytes() {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        let idx = (hash as usize) % self.persist_locks.len().max(1);
        Arc::clone(&self.persist_locks[idx])
    }

    fn write_json_atomic<T: serde::Serialize>(&self, path: &Path, value: &T) -> CpResult<()> {
        let dir = path
            .parent()
            .ok_or_else(|| CpError::storage("state path has no parent"))?;
        create_private_dir_all(dir)?;
        if let Some(parent) = dir.parent()
            && (parent == self.root.join("cp-state") || parent == self.root.join("cp-runtime"))
        {
            tighten_private_dir(parent)?;
        }
        let n = self.tmp_counter.fetch_add(1, atomic::Ordering::Relaxed);
        let tmp_name = format!(
            "state-{}-{}-{n}.tmp",
            std::process::id(),
            timex::unix_nanos()
        );
        let tmp = dir.join(tmp_name);
        let write_res = (|| -> CpResult<()> {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let f = opts.open(&tmp)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            let mut w = BufWriter::with_capacity(64 * 1024, f);
            serde_json::to_writer(&mut w, value)?;
            w.flush()?;
            let file = w
                .into_inner()
                .map_err(|e| CpError::storage(format!("flush buffer: {}", e.into_error())))?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        sync_parent_dir(dir);
        Ok(())
    }

    fn append_wal_record(&self, owner: &str, name: &str, record: &RepoWalRecord) -> CpResult<()> {
        let jp = self.journal_path(owner, name);
        let dir = jp
            .parent()
            .ok_or_else(|| CpError::storage("journal path has no parent"))?;
        create_private_dir_all(dir)?;
        let existed = jp.exists();
        let mut opts = fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&jp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if !existed || (f.metadata()?.permissions().mode() & 0o077) != 0 {
                f.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
        }
        let mut line = serde_json::to_vec(record)?;
        line.push(b'\n');
        let mut sink = FileWalSink { file: &mut f };
        append_wal_line(&mut sink, &line)?;
        if !existed {
            sync_parent_dir(dir);
        }
        Ok(())
    }

    fn write_state_file(&self, snap: &StateSnapshot) -> CpResult<()> {
        let st = &snap.0;
        let sp = self.state_path(&st.config.owner, &st.config.name);
        self.write_json_atomic(&sp, st)?;
        let jp = self.journal_path(&st.config.owner, &st.config.name);
        if jp.is_file() {
            let _ = fs::remove_file(&jp);
            if let Some(dir) = jp.parent() {
                sync_parent_dir(dir);
            }
        }
        self.journal_counts
            .lock()
            .expect("journal_counts poisoned")
            .insert(st.config.full_name(), 0);
        Ok(())
    }

    fn write_runtime_file(
        &self,
        owner: &str,
        name: &str,
        sidecar: &RuntimeSidecar,
    ) -> CpResult<()> {
        let rp = self.runtime_path(owner, name);
        // The sidecar carries fencing epochs, peer heartbeats, and durable
        // counters; fsync file + directory so a crash cannot regress them.
        self.write_json_atomic(&rp, sidecar)
    }

    // -- repos -------------------------------------------------------------

    /// Create a repository and persist its initial state.
    pub fn create_repo(&self, mut cfg: RepoConfig) -> CpResult<RepoConfig> {
        cfg.normalize()
            .map_err(|e| CpError::Invalid(e.to_string()))?;
        let key = cfg.full_name();
        let io_lock = self.persist_lock(&key);
        let _io = io_lock.lock().expect("persist lock poisoned");
        let st = RepoState {
            config: cfg.clone(),
            ref_epoch: 1,
            next_change_number: 1,
            changes: Vec::new(),
            leases: Vec::new(),
            attestations: Vec::new(),
            artifacts: Vec::new(),
            shadow: None,
            peer: None,
            shadow_history: Vec::new(),
            drift_ledger: Vec::new(),
            alerted_pr_notes: std::collections::BTreeMap::new(),
            alerted_pr_heads: std::collections::BTreeMap::new(),
            approvals: Vec::new(),
            metrics: RepoMetrics::default(),
            spawn_quorum_term: 0,
            spawn_task_epochs: std::collections::BTreeMap::new(),
            spawn_task_bundle_hashes: std::collections::BTreeMap::new(),
            journal_gen: 0,
            webhooks: Vec::new(),
            reviews: Vec::new(),
            comments: Vec::new(),
        };
        {
            let inner = self.inner.read().expect("store lock poisoned");
            if inner.repos.contains_key(&key) {
                return Err(CpError::AlreadyExists(format!("repository {key}")));
            }
        }
        let snap = take_state_snapshot(st);
        self.write_state_file(&snap)?;
        let mut inner = self.inner.write().expect("store lock poisoned");
        if inner.repos.contains_key(&key) {
            return Err(CpError::AlreadyExists(format!("repository {key}")));
        }
        inner.repos.insert(key.clone(), snap.0);
        inner.bump_repo_rev(&key);
        self.publish_locked(
            &mut inner,
            &key,
            "repo.created",
            Self::redact_repo_config_event_payload(&cfg)?,
        );
        Ok(cfg)
    }

    fn redact_repo_config_event_payload(cfg: &RepoConfig) -> CpResult<serde_json::Value> {
        let mut safe = cfg.clone();
        safe.github_webhook_secret.clear();
        Ok(serde_json::to_value(&safe)?)
    }

    /// Fetch a repository config.
    pub fn get_repo(&self, owner: &str, name: &str) -> CpResult<RepoConfig> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        inner
            .repos
            .get(&key)
            .map(|st| st.config.clone())
            .ok_or(CpError::NotFound(key))
    }

    /// Lightweight lookup of a repository's pinned DP node id without cloning
    /// the full `RepoConfig` on every routed Data Plane RPC.
    #[must_use]
    pub fn repo_dp_node_id(&self, owner: &str, name: &str) -> Option<String> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        inner
            .repos
            .get(&key)
            .map(|st| st.config.data_plane_node_id.clone())
    }

    /// Monotonic per-repository revision bumped on every durable repo/change/shadow
    /// state mutation (used to stamp pre-encoded HTTP read caches).
    #[must_use]
    pub fn repo_revision(&self, owner: &str, name: &str) -> Option<u64> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        inner
            .repos
            .contains_key(&key)
            .then(|| inner.repo_revs.get(&key).copied().unwrap_or(1))
    }

    /// Lightweight `(repo_rev, default_branch)` lookup without cloning `RepoConfig`.
    #[must_use]
    pub fn repo_rev_and_branch(&self, owner: &str, name: &str) -> Option<(u64, String)> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner.repos.get(&key)?;
        let rev = inner.repo_revs.get(&key).copied().unwrap_or(1);
        Some((rev, st.config.default_branch.clone()))
    }

    /// Fetch `(repo_rev, base_oid, head_oid)` for a change without cloning its
    /// `touched_paths` / `deleted_paths` arrays.
    pub fn get_change_diff_coords(
        &self,
        owner: &str,
        name: &str,
        number: i64,
    ) -> CpResult<(u64, String, String)> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        let rev = inner.repo_revs.get(&key).copied().unwrap_or(1);
        let c = st
            .changes
            .iter()
            .find(|c| c.number == number)
            .ok_or_else(|| CpError::NotFound(format!("change #{number}")))?;
        Ok((rev, c.base_oid.clone(), c.head_oid.clone()))
    }

    /// List all repositories sorted by full name.
    #[must_use]
    pub fn list_repos(&self) -> Vec<RepoConfig> {
        let inner = self.inner.read().expect("store lock poisoned");
        let mut out: Vec<RepoConfig> = inner.repos.values().map(|st| st.config.clone()).collect();
        out.sort_by_key(|a| a.full_name());
        out
    }

    /// Persist-first repo mutation helper: clones current `RepoState` under a
    /// brief read lock, applies `mutate` on the candidate, writes and fsyncs
    /// the new snapshot to disk BEFORE updating in-memory state or publishing
    /// SSE events, preventing RAM/disk split-brain on I/O failure (`ENOSPC`).
    fn commit_snapshot_locked(
        &self,
        key: &str,
        candidate: RepoState,
        events: Vec<(&'static str, serde_json::Value)>,
    ) -> CpResult<()> {
        let snapshot = take_state_snapshot(candidate);
        self.write_state_file(&snapshot)?;
        let mut inner = self.inner.write().expect("store lock poisoned");
        inner.repos.insert(key.to_string(), snapshot.0);
        inner.bump_repo_rev(key);
        for (kind, payload) in events {
            self.publish_locked(&mut inner, key, kind, payload);
        }
        Ok(())
    }

    fn ensure_repo_exists(&self, key: &str) -> CpResult<()> {
        let inner = self.inner.read().expect("store lock poisoned");
        if inner.repos.contains_key(key) {
            Ok(())
        } else {
            Err(CpError::NotFound(key.to_string()))
        }
    }

    fn commit_repo_mutation<R, F>(&self, key: &str, mutate: F) -> CpResult<R>
    where
        F: FnOnce(&mut RepoState) -> CpResult<(R, bool, Vec<(&'static str, serde_json::Value)>)>,
    {
        // Early existence check before taking a persist lock / cloning state:
        // bogus repo keys must fail fast without touching lock or state tables.
        self.ensure_repo_exists(key)?;
        let io_lock = self.persist_lock(key);
        let _io = io_lock.lock().expect("persist lock poisoned");
        let mut candidate = {
            let inner = self.inner.read().expect("store lock poisoned");
            inner
                .repos
                .get(key)
                .ok_or_else(|| CpError::NotFound(key.to_string()))?
                .clone()
        };
        let (result, dirty, events) = mutate(&mut candidate)?;
        if !dirty {
            return Ok(result);
        }
        self.commit_snapshot_locked(key, candidate, events)?;
        Ok(result)
    }

    /// Persist-first O(1) WAL mutation helper. Prepares a [`RepoWalOp`] under a
    /// brief read lock without cloning `RepoState`, appends and fsyncs one
    /// JSONL line (or compacts into a full snapshot at
    /// `JOURNAL_COMPACT_THRESHOLD` / on explicit compaction), then applies the
    /// op to RAM and publishes SSE events.
    fn commit_wal_op<R, F>(&self, key: &str, prepare: F) -> CpResult<R>
    where
        F: FnOnce(&RepoState) -> CpResult<(R, WalDecision, Vec<(&'static str, serde_json::Value)>)>,
    {
        self.ensure_repo_exists(key)?;
        let io_lock = self.persist_lock(key);
        let _io = io_lock.lock().expect("persist lock poisoned");
        self.commit_wal_op_locked(key, prepare)
    }

    fn commit_wal_op_locked<R, F>(&self, key: &str, prepare: F) -> CpResult<R>
    where
        F: FnOnce(&RepoState) -> CpResult<(R, WalDecision, Vec<(&'static str, serde_json::Value)>)>,
    {
        let pending_wal = self
            .journal_counts
            .lock()
            .expect("journal_counts poisoned")
            .get(key)
            .copied()
            .unwrap_or(0);
        let (result, decision, events, owner, name, journal_gen) = {
            let inner = self.inner.read().expect("store lock poisoned");
            let st = inner
                .repos
                .get(key)
                .ok_or_else(|| CpError::NotFound(key.to_string()))?;
            let (result, decision, events) = prepare(st)?;
            (
                result,
                decision,
                events,
                st.config.owner.clone(),
                st.config.name.clone(),
                st.journal_gen,
            )
        };
        let (op, force_compact) = match decision {
            WalDecision::Noop {} => return Ok(result),
            WalDecision::Append { op } => (op, false),
            WalDecision::Compact { op } => (op, true),
        };
        if force_compact || pending_wal + 1 >= JOURNAL_COMPACT_THRESHOLD {
            let mut candidate = {
                let inner = self.inner.read().expect("store lock poisoned");
                inner
                    .repos
                    .get(key)
                    .ok_or_else(|| CpError::NotFound(key.to_string()))?
                    .clone()
            };
            apply_wal_op(&mut candidate, op)?;
            let _ = prune_expired_closed_changes(&mut candidate, timex::now().unix_seconds(), None);
            self.commit_snapshot_locked(key, candidate, events)?;
            return Ok(result);
        }
        let record = RepoWalRecord {
            v: WAL_FORMAT_VERSION,
            r#gen: journal_gen,
            op,
        };
        self.append_wal_record(&owner, &name, &record)?;
        {
            let mut inner = self.inner.write().expect("store lock poisoned");
            if let Some(st) = inner.repos.get_mut(key) {
                if let Err(e) = apply_wal_op(st, record.op) {
                    timex::log_line(format!("store wal live apply {key} failed: {e}"));
                }
                inner.bump_repo_rev(key);
            }
            for (kind, payload) in events {
                self.publish_locked(&mut inner, key, kind, payload);
            }
        }
        self.journal_counts
            .lock()
            .expect("journal_counts poisoned")
            .insert(key.to_string(), pending_wal + 1);
        Ok(result)
    }

    /// Apply a partial [`RepoPatch`] atomically (#21).
    ///
    /// All validation and disk persistence run on a cloned candidate *before*
    /// live in-memory state is swapped, so invalid patches or disk errors
    /// leave both disk and RAM unchanged.
    pub fn update_repo(&self, owner: &str, name: &str, patch: &RepoPatch) -> CpResult<RepoConfig> {
        let key = repo_key(owner, name);
        self.commit_repo_mutation(&key, |st| {
            // Immutable identity: a supplied owner/name must match the URL.
            if let Some(new_owner) = &patch.owner
                && new_owner != owner
            {
                return Err(CpError::Invalid(format!(
                    "owner is immutable: URL owner {owner:?} but patch supplies {new_owner:?}"
                )));
            }
            if let Some(new_name) = &patch.name
                && new_name != name
            {
                return Err(CpError::Invalid(format!(
                    "name is immutable: URL name {name:?} but patch supplies {new_name:?}"
                )));
            }

            let old = st.config.clone();
            let mut candidate = old.clone();
            apply_repo_patch(&mut candidate, patch)?;

            if candidate.default_branch.trim().is_empty() {
                return Err(CpError::Invalid(
                    "default_branch must be non-empty".to_owned(),
                ));
            }
            validate_repo_mode_transition(old.mode, candidate.mode, &candidate.upstream_url)
                .map_err(CpError::Invalid)?;
            candidate
                .normalize()
                .map_err(|e| CpError::Invalid(e.to_string()))?;

            st.config = candidate.clone();
            if candidate.mode == RepoModeKind::Primary {
                st.shadow = None;
            }
            let payload = Self::redact_repo_config_event_payload(&candidate)?;
            Ok((candidate, true, vec![("repo.updated", payload)]))
        })
    }

    /// Restore a previously captured repository config after a downstream
    /// Data Plane `ensure_repo` failure (rollback symmetry with
    /// [`Store::create_repo`] / [`Store::delete_repo`]).
    pub(crate) fn restore_repo_config(
        &self,
        cfg: &RepoConfig,
        shadow: Option<&ShadowStatus>,
    ) -> CpResult<()> {
        let key = repo_key(&cfg.owner, &cfg.name);
        self.commit_repo_mutation(&key, |st| {
            st.config = cfg.clone();
            st.shadow = shadow.cloned();
            let payload = Self::redact_repo_config_event_payload(cfg)?;
            Ok(((), true, vec![("repo.updated", payload)]))
        })
    }

    // -- metrics -----------------------------------------------------------

    fn take_pending_metrics(&self, key: &str) -> RepoMetrics {
        self.pending_metrics
            .lock()
            .expect("pending metrics poisoned")
            .remove(key)
            .unwrap_or_default()
    }

    fn restore_pending_metrics(&self, key: &str, delta: RepoMetrics) {
        if delta == RepoMetrics::default() {
            return;
        }
        if !self
            .inner
            .read()
            .expect("store lock poisoned")
            .repos
            .contains_key(key)
        {
            return;
        }
        let mut pending = self
            .pending_metrics
            .lock()
            .expect("pending metrics poisoned");
        add_metrics(pending.entry(key.to_string()).or_default(), &delta);
    }

    /// Non-blocking additive counter increment kept in memory and merged into
    /// every metrics read and the next durable `.runtime.json` write. Used on
    /// hot read-only Git authorization paths so each fetch never fsyncs.
    pub fn bump_metrics_deferred(
        &self,
        owner: &str,
        name: &str,
        apply: impl FnOnce(&mut RepoMetrics),
    ) -> CpResult<()> {
        let key = repo_key(owner, name);
        {
            let inner = self.inner.read().expect("store lock poisoned");
            if !inner.repos.contains_key(&key) {
                return Err(CpError::NotFound(key));
            }
        }
        let mut pending = self
            .pending_metrics
            .lock()
            .expect("pending metrics poisoned");
        apply(pending.entry(key).or_default());
        Ok(())
    }

    fn prepare_runtime_write(
        &self,
        key: &str,
        build: impl FnOnce(&RepoState, &mut RepoMetrics) -> (u64, Option<PeerStatus>),
    ) -> CpResult<PreparedRuntimeWrite> {
        let drained = self.take_pending_metrics(key);
        let computed = (|| -> CpResult<(RepoMetrics, RuntimeSidecar)> {
            let inner = self.inner.read().expect("store lock poisoned");
            let st = inner
                .repos
                .get(key)
                .ok_or_else(|| CpError::NotFound(key.to_string()))?;
            let mut m = st.metrics.clone();
            add_metrics(&mut m, &drained);
            let (ref_epoch, peer) = build(st, &mut m);
            let sc = RuntimeSidecar {
                ref_epoch,
                peer,
                metrics: m.clone(),
            };
            Ok((m, sc))
        })();
        match computed {
            Ok((next_metrics, sidecar)) => Ok(PreparedRuntimeWrite {
                next_metrics,
                sidecar,
                drained,
            }),
            Err(e) => {
                self.restore_pending_metrics(key, drained);
                Err(e)
            }
        }
    }

    fn commit_runtime_sidecar(
        &self,
        owner: &str,
        name: &str,
        write: PreparedRuntimeWrite,
        publish: Option<(&'static str, serde_json::Value)>,
    ) -> CpResult<()> {
        let key = repo_key(owner, name);
        if let Err(e) = self.write_runtime_file(owner, name, &write.sidecar) {
            self.restore_pending_metrics(&key, write.drained);
            return Err(e);
        }
        let mut inner = self.inner.write().expect("store lock poisoned");
        if let Some(st) = inner.repos.get_mut(&key) {
            st.metrics = write.next_metrics;
            st.peer = write.sidecar.peer.clone();
            st.ref_epoch = write.sidecar.ref_epoch;
        }
        if let Some((kind, payload)) = publish {
            self.publish_locked(&mut inner, &key, kind, payload);
        }
        Ok(())
    }

    /// Apply one or more counter increments to a repo and persist ONLY the tiny
    /// `.runtime.json` sidecar atomically BEFORE mutating in-memory state.
    pub fn bump_metrics(
        &self,
        owner: &str,
        name: &str,
        apply: impl FnOnce(&mut RepoMetrics),
    ) -> CpResult<()> {
        let key = repo_key(owner, name);
        let io_lock = self.persist_lock(&key);
        let _io = io_lock.lock().expect("persist lock poisoned");
        let write = self.prepare_runtime_write(&key, |st, m| {
            apply(m);
            (st.ref_epoch, st.peer.clone())
        })?;
        self.commit_runtime_sidecar(owner, name, write, None)
    }

    /// Explicitly flush any deferred in-memory metric deltas to the durable
    /// runtime sidecar (opportunistic piggybacking happens on other writes).
    pub fn flush_metrics(&self, owner: &str, name: &str) -> CpResult<()> {
        self.bump_metrics(owner, name, |_| {})
    }

    /// Build lightweight per-repo metrics rows without cloning changes or
    /// shadow history (O(repos + changes count), zero multi-MiB heap churn).
    #[must_use]
    pub fn metrics_rows(&self) -> Vec<RepoMetricsRow> {
        let inner = self.inner.read().expect("store lock poisoned");
        let pending = self
            .pending_metrics
            .lock()
            .expect("pending metrics poisoned");
        let mut out: Vec<RepoMetricsRow> = inner
            .repos
            .iter()
            .map(|(key, st)| {
                let mut open_changes = 0u64;
                let mut merged_changes = 0u64;
                for c in &st.changes {
                    match c.state {
                        ChangeStateKind::Open | ChangeStateKind::Queued => open_changes += 1,
                        ChangeStateKind::Merged => merged_changes += 1,
                        ChangeStateKind::Closed => {}
                    }
                }
                let is_primary_upstream = st.config.mode == RepoModeKind::Primary
                    && !st.config.upstream_url.trim().is_empty();
                let mut counters = st.metrics.clone();
                if let Some(delta) = pending.get(key) {
                    add_metrics(&mut counters, delta);
                }
                RepoMetricsRow {
                    snapshot: RepoMetricsSnapshot {
                        repo: st.config.full_name(),
                        mode: st.config.mode,
                        counters,
                        open_changes,
                        merged_changes,
                        peer: st.peer.clone(),
                    },
                    is_primary_upstream,
                }
            })
            .collect();
        out.sort_by(|a, b| a.snapshot.repo.cmp(&b.snapshot.repo));
        out
    }

    /// Unregister a repository and delete ONLY its CP state documents
    /// (`cp-state/<owner>/<repo>.json` and `.runtime.json`). The Data Plane
    /// bare ODB directory on disk is intentionally never touched. Unlinks
    /// durable state BEFORE removing in-memory state so a failed unlink never
    /// causes a deleted repository to reappear on restart.
    pub fn delete_repo(&self, owner: &str, name: &str) -> CpResult<String> {
        let key = repo_key(owner, name);
        let io_lock = self.persist_lock(&key);
        let _io = io_lock.lock().expect("persist lock poisoned");
        {
            let inner = self.inner.read().expect("store lock poisoned");
            if !inner.repos.contains_key(&key) {
                return Err(CpError::NotFound(key));
            }
        }
        let state_file = self.state_path(owner, name);
        if state_file.is_file() {
            fs::remove_file(&state_file)?;
        }
        let journal_file = self.journal_path(owner, name);
        if journal_file.is_file() {
            let _ = fs::remove_file(&journal_file);
        }
        let runtime_file = self.runtime_path(owner, name);
        if runtime_file.is_file() {
            let _ = fs::remove_file(&runtime_file);
        }
        {
            let mut inner = self.inner.write().expect("store lock poisoned");
            inner.repos.remove(&key);
            inner.repo_revs.remove(&key);
            inner.rev_seq = inner.rev_seq.wrapping_add(1).max(1);
            inner.events.remove(&key);
            inner.subs.remove(&key);
        }
        self.journal_counts
            .lock()
            .expect("journal_counts poisoned")
            .remove(&key);
        self.pending_metrics
            .lock()
            .expect("pending metrics poisoned")
            .remove(&key);
        Ok(key)
    }

    // -- protected-path approvals (#29) ------------------------------------

    /// Persist a newly issued one-time approval (pruning expired/consumed ones).
    pub fn add_approval(&self, approval: ProtectedApproval) -> CpResult<()> {
        let key = repo_key(&approval.owner, &approval.name);
        self.commit_wal_op(&key, |_st| {
            Ok((
                (),
                WalDecision::Append {
                    op: RepoWalOp::AddApproval { approval },
                },
                Vec::new(),
            ))
        })
    }

    /// Atomically consume the matching approval so it can never be replayed.
    /// Returns true exactly when a matching live approval was consumed.
    pub fn consume_approval(
        &self,
        owner: &str,
        name: &str,
        ref_name: &str,
        head_oid: &str,
        token_sha256: &str,
        now_unix: i64,
    ) -> CpResult<bool> {
        let key = repo_key(owner, name);
        self.commit_repo_mutation(&key, |st| {
            let mut consumed = false;
            for a in &mut st.approvals {
                if !a.consumed
                    && a.token_sha256 == token_sha256
                    && a.ref_name == ref_name
                    && a.head_oid == head_oid
                    && !a.expires_at.is_expired_at(now_unix)
                {
                    a.consumed = true;
                    consumed = true;
                    break;
                }
            }
            if consumed {
                prune_approvals(&mut st.approvals);
            }
            Ok((consumed, consumed, Vec::new()))
        })
    }

    /// List approvals for a repo (metadata only; digests are not secrets).
    #[must_use]
    pub fn list_approvals(&self, owner: &str, name: &str) -> Vec<ProtectedApproval> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        inner
            .repos
            .get(&key)
            .map(|st| st.approvals.clone())
            .unwrap_or_default()
    }

    // -- ref epochs --------------------------------------------------------

    /// Mint the next monotonic fencing epoch (persisted before RAM update).
    pub fn next_ref_epoch(&self, owner: &str, name: &str) -> CpResult<u64> {
        let key = repo_key(owner, name);
        let io_lock = self.persist_lock(&key);
        let _io = io_lock.lock().expect("persist lock poisoned");
        let write =
            self.prepare_runtime_write(&key, |st, _m| (st.ref_epoch + 1, st.peer.clone()))?;
        let epoch = write.sidecar.ref_epoch;
        self.commit_runtime_sidecar(owner, name, write, None)?;
        Ok(epoch)
    }

    /// Raise the epoch to at least `term` (Quorum failover, persisted first).
    pub fn advance_ref_epoch(&self, owner: &str, name: &str, term: u64) -> CpResult<u64> {
        let key = repo_key(owner, name);
        let io_lock = self.persist_lock(&key);
        let _io = io_lock.lock().expect("persist lock poisoned");
        let (current, epoch) = {
            let inner = self.inner.read().expect("store lock poisoned");
            let st = inner
                .repos
                .get(&key)
                .ok_or_else(|| CpError::NotFound(key.clone()))?;
            (st.ref_epoch, st.ref_epoch.max(term))
        };
        if epoch == current {
            return Ok(epoch);
        }
        let write = self.prepare_runtime_write(&key, |st, _m| (epoch, st.peer.clone()))?;
        self.commit_runtime_sidecar(owner, name, write, None)?;
        Ok(epoch)
    }

    /// Read the current fencing epoch.
    pub fn current_ref_epoch(&self, owner: &str, name: &str) -> CpResult<u64> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        inner
            .repos
            .get(&key)
            .map(|st| st.ref_epoch)
            .ok_or(CpError::NotFound(key))
    }

    // -- Spawn controller fencing ------------------------------------------

    /// Advance the Spawn failover term to at least `term`. Unlike
    /// [`Store::advance_ref_epoch`], this is driven solely by verified quorum
    /// failovers and never by DP ref-mutation churn.
    pub fn advance_spawn_quorum_term(&self, owner: &str, name: &str, term: u64) -> CpResult<u64> {
        let key = repo_key(owner, name);
        self.commit_repo_mutation(&key, |st| {
            let dirty = term > st.spawn_quorum_term;
            if dirty {
                st.spawn_quorum_term = term;
            }
            Ok((st.spawn_quorum_term, dirty, Vec::new()))
        })
    }

    /// The fencing floor for one Spawn task: the controller failover term and
    /// the task's own highest accepted lease epoch, whichever is greater.
    pub fn spawn_fencing_floor(&self, owner: &str, name: &str, task_slug: &str) -> CpResult<u64> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner.repos.get(&key).ok_or(CpError::NotFound(key))?;
        Ok(st
            .spawn_quorum_term
            .max(st.spawn_task_epochs.get(task_slug).copied().unwrap_or(0)))
    }

    /// Read the per-task recorded epoch and accepted bundle SHA-256.
    pub fn spawn_task_bundle_fencing(
        &self,
        owner: &str,
        name: &str,
        task_slug: &str,
    ) -> CpResult<(u64, String)> {
        validate_spawn_task_slug(task_slug)?;
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner.repos.get(&key).ok_or(CpError::NotFound(key))?;
        Ok((
            st.spawn_task_epochs.get(task_slug).copied().unwrap_or(0),
            st.spawn_task_bundle_hashes
                .get(task_slug)
                .cloned()
                .unwrap_or_default(),
        ))
    }

    /// Durably record the accepted `(epoch, bundle_sha256)` watermark for one
    /// Spawn task. Conflicting equal-epoch replays are rejected; an identical
    /// replay at the same epoch is a no-op.
    pub fn record_spawn_task_bundle_epoch(
        &self,
        owner: &str,
        name: &str,
        task_slug: &str,
        epoch: u64,
        bundle_sha256: &str,
    ) -> CpResult<u64> {
        validate_spawn_task_slug(task_slug)?;
        let key = repo_key(owner, name);
        let hash = bundle_sha256.trim().to_ascii_lowercase();
        self.commit_wal_op(&key, |st| {
            let prev = st.spawn_task_epochs.get(task_slug).copied().unwrap_or(0);
            if epoch < prev {
                return Err(CpError::Invalid(format!(
                    "stale spawn bundle replay epoch {epoch} < recorded {prev}"
                )));
            }
            let prev_hash = st
                .spawn_task_bundle_hashes
                .get(task_slug)
                .map(String::as_str)
                .unwrap_or("");
            if epoch == prev && !prev_hash.is_empty() && prev_hash != hash {
                return Err(CpError::Invalid(format!(
                    "conflicting spawn bundle replay at epoch {epoch}"
                )));
            }
            let epoch_changed = epoch > prev;
            let hash_changed = !hash.is_empty() && prev_hash != hash;
            let would_grow = epoch_changed && !st.spawn_task_epochs.contains_key(task_slug);
            let will_prune = st.spawn_task_epochs.len() + usize::from(would_grow)
                > MAX_SPAWN_TASK_EPOCHS_PER_REPO;
            if !epoch_changed && !hash_changed && !will_prune {
                return Ok((prev.max(epoch), WalDecision::Noop {}, Vec::new()));
            }
            let op = RepoWalOp::RecordSpawnTaskEpoch {
                task_slug: task_slug.to_string(),
                epoch,
                bundle_sha256: hash,
            };
            let decision = if will_prune {
                WalDecision::Compact { op }
            } else {
                WalDecision::Append { op }
            };
            Ok((prev.max(epoch), decision, Vec::new()))
        })
    }

    /// Roll back a pre-persisted Spawn fencing record after a failed DP
    /// bundle ingest. Only restores when the current record still matches the
    /// attempted `(epoch, hash)`; a concurrently accepted newer record wins.
    pub fn rollback_spawn_task_bundle_epoch(
        &self,
        owner: &str,
        name: &str,
        task_slug: &str,
        attempted: (u64, &str),
        prev: (u64, &str),
    ) -> CpResult<()> {
        validate_spawn_task_slug(task_slug)?;
        let key = repo_key(owner, name);
        let (attempted_epoch, attempted_hash) = attempted;
        let (prev_epoch, prev_hash) = prev;
        let attempted_hash = attempted_hash.trim().to_ascii_lowercase();
        let prev_hash = prev_hash.trim().to_ascii_lowercase();
        self.commit_repo_mutation(&key, |st| {
            let cur_epoch = st.spawn_task_epochs.get(task_slug).copied().unwrap_or(0);
            let cur_hash = st
                .spawn_task_bundle_hashes
                .get(task_slug)
                .cloned()
                .unwrap_or_default();
            if cur_epoch != attempted_epoch || cur_hash != attempted_hash {
                return Ok(((), false, Vec::new()));
            }
            let mut dirty = false;
            if prev_epoch == 0 {
                if st.spawn_task_epochs.remove(task_slug).is_some() {
                    dirty = true;
                }
            } else if st.spawn_task_epochs.get(task_slug).copied() != Some(prev_epoch) {
                st.spawn_task_epochs
                    .insert(task_slug.to_string(), prev_epoch);
                dirty = true;
            }
            if prev_hash.is_empty() {
                if st.spawn_task_bundle_hashes.remove(task_slug).is_some() {
                    dirty = true;
                }
            } else if st
                .spawn_task_bundle_hashes
                .get(task_slug)
                .map(String::as_str)
                != Some(prev_hash.as_str())
            {
                st.spawn_task_bundle_hashes
                    .insert(task_slug.to_string(), prev_hash.clone());
                dirty = true;
            }
            Ok(((), dirty, Vec::new()))
        })
    }

    // -- changes -----------------------------------------------------------

    /// Insert or update a change, assigning a number / change id as needed.
    /// Archived (`Closed` and `Merged`) changes are compacted before storage so
    /// historical path lists do not bloat state files; the returned [`Change`]
    /// keeps its full fields so immediate callers (such as lease auto-release)
    /// still observe them. Persists to the O(1) generation-tagged WAL (or
    /// periodic full snapshot) BEFORE committing in-memory state so disk
    /// failures never cause RAM/disk split-brain.
    pub fn upsert_change(&self, owner: &str, name: &str, c: Change) -> CpResult<Change> {
        let key = repo_key(owner, name);
        let io_lock = self.persist_lock(&key);
        let _io = io_lock.lock().expect("persist lock poisoned");
        self.upsert_change_locked(&key, c)
    }

    /// Persist-lock guarded change upsert for user/hook-initiated mutations.
    ///
    /// Re-locates the matching existing change on the latest persisted state,
    /// enforces ownership (`auth`), and preserves the existing author/number
    /// before applying. Returns `(saved, prior)` where `prior` is the matched
    /// pre-mutation snapshot (used for rollback and CAS decisions).
    pub fn upsert_change_authorized(
        &self,
        owner: &str,
        name: &str,
        c: Change,
        auth: &ChangeMutationAuth,
    ) -> CpResult<(Change, Option<Change>)> {
        self.upsert_change_authorized_with(owner, name, c, auth, |_| {})
    }

    /// Same as [`Store::upsert_change_authorized`] but applies `finalize` to
    /// the change after its authoritative number is resolved and before the
    /// single persist (used to stamp `refs/changes/<n>/head` without a second
    /// consecutive WAL fsync).
    pub fn upsert_change_authorized_with(
        &self,
        owner: &str,
        name: &str,
        mut c: Change,
        auth: &ChangeMutationAuth,
        finalize: impl FnOnce(&mut Change),
    ) -> CpResult<(Change, Option<Change>)> {
        let key = repo_key(owner, name);
        let io_lock = self.persist_lock(&key);
        let _io = io_lock.lock().expect("persist lock poisoned");
        let prior = {
            let inner = self.inner.read().expect("store lock poisoned");
            let st = inner
                .repos
                .get(&key)
                .ok_or_else(|| CpError::NotFound(key.clone()))?;
            match find_matching_change_idx(&st.changes, &c) {
                Some(i) => {
                    let existing = &st.changes[i];
                    if !auth.can_mutate(existing) {
                        return Err(CpError::Forbidden(format!(
                            "change {} is owned by another principal; only its author or a maintainer may update it",
                            existing.change_id
                        )));
                    }
                    c.author = existing.author.clone();
                    c.number = existing.number;
                    Some(existing.clone())
                }
                None => {
                    if c.number <= 0 {
                        c.number = st.next_change_number;
                    }
                    None
                }
            }
        };
        finalize(&mut c);
        let saved = self.upsert_change_locked(&key, c)?;
        Ok((saved, prior))
    }

    /// Atomically update an existing change only when `guard` still holds for
    /// the latest persisted snapshot. Prevents stale-snapshot train/land
    /// upserts from resurrecting a concurrently Closed/Merged change.
    pub fn update_change_if<G, M>(
        &self,
        owner: &str,
        name: &str,
        number: i64,
        guard: G,
        mutate: M,
    ) -> CpResult<Option<Change>>
    where
        G: FnOnce(&Change) -> bool,
        M: FnOnce(&mut Change),
    {
        let key = repo_key(owner, name);
        let io_lock = self.persist_lock(&key);
        let _io = io_lock.lock().expect("persist lock poisoned");
        let updated = {
            let inner = self.inner.read().expect("store lock poisoned");
            let st = inner
                .repos
                .get(&key)
                .ok_or_else(|| CpError::NotFound(key.clone()))?;
            let Some(existing) = st.changes.iter().find(|c| c.number == number) else {
                return Ok(None);
            };
            if !guard(existing) {
                return Ok(None);
            }
            let mut next = existing.clone();
            mutate(&mut next);
            next
        };
        let saved = self.upsert_change_locked(&key, updated)?;
        Ok(Some(saved))
    }

    /// Batched guarded mergeability refresh: applies all matching updates in a
    /// single snapshot write instead of one WAL fsync per open change.
    pub fn batch_update_mergeability(
        &self,
        owner: &str,
        name: &str,
        updates: Vec<MergeabilityUpdate>,
        base_oid: &str,
        updated_at: &graft_core::model::Timestamp,
    ) -> CpResult<usize> {
        if updates.is_empty() {
            return Ok(0);
        }
        let key = repo_key(owner, name);
        self.commit_repo_mutation(&key, |st| {
            let mut events: Vec<(&'static str, serde_json::Value)> = Vec::new();
            let mut applied = 0usize;
            for u in updates {
                let Some(existing) = st.changes.iter_mut().find(|c| c.number == u.number) else {
                    continue;
                };
                if !matches!(
                    existing.state,
                    ChangeStateKind::Open | ChangeStateKind::Queued
                ) || existing.head_oid != u.expected_head_oid
                {
                    continue;
                }
                existing.base_oid = base_oid.to_string();
                existing.mergeability = u.mergeability;
                existing.updated_at = updated_at.clone();
                events.push(("change.updated", serde_json::to_value(&*existing)?));
                applied += 1;
            }
            Ok((applied, applied > 0, events))
        })
    }

    fn upsert_change_locked(&self, key: &str, c: Change) -> CpResult<Change> {
        self.commit_wal_op_locked(key, |st| {
            let plan = plan_change_upsert(st, c)?;
            let payload = serde_json::to_value(&plan.returned)?;
            let op = RepoWalOp::UpsertChange {
                next_change_number: plan.next_change_number,
                change: Box::new(plan.stored),
            };
            Ok((
                plan.returned,
                WalDecision::Append { op },
                vec![(plan.event_kind, payload)],
            ))
        })
    }

    /// Prune expired `Closed`/`Merged` changes according to either
    /// `override_window_secs` or `RepoConfig::closed_change_retention_seconds`
    /// (#15), atomically compacting the state snapshot and clearing WAL when
    /// any records are removed. Never prunes `Open`/`Queued` changes and never
    /// decrements `next_change_number`.
    pub fn compact_closed_changes(
        &self,
        owner: &str,
        name: &str,
        override_window_secs: Option<u64>,
    ) -> CpResult<usize> {
        let key = repo_key(owner, name);
        let now_unix = timex::now().unix_seconds();
        self.commit_repo_mutation(&key, |st| {
            let pruned = prune_expired_closed_changes(st, now_unix, override_window_secs);
            Ok((pruned, pruned > 0, Vec::new()))
        })
    }

    /// Batch-upsert open shadow PRs and apply confirmed disappearance outcomes
    /// (`close_gh_pr_nums` for 404/deleted PRs and `evicted_gh_pr_nums` for
    /// still-open PRs evicted from the bounded page) in one atomic
    /// persist-before-commit state write. Leases belonging to newly closed,
    /// Apply a batch of change upserts (typically from shadow sync) in a single
    /// persist-first WAL append, avoiding a full-snapshot rewrite and emitting
    /// events only for actually modified records. Leases covering closed,
    /// merged, or window-evicted PRs are released atomically before closed
    /// changes are compacted. Any open `gh-pr-*` change not explicitly closed
    /// or evicted remains `Open` with its leases intact.
    pub fn sync_changes_batch(
        &self,
        owner: &str,
        name: &str,
        upserts: Vec<Change>,
        close_gh_pr_nums: Option<&HashSet<i64>>,
        evicted_gh_pr_nums: Option<&HashSet<i64>>,
    ) -> CpResult<()> {
        self.sync_changes_batch_inner(
            owner,
            name,
            upserts,
            close_gh_pr_nums,
            evicted_gh_pr_nums,
            false,
        )
    }

    /// Like [`Store::sync_changes_batch`], reconciling GitHub-sync change
    /// numbers against the latest committed store state in-place under the
    /// persist lock without cloning the full change history.
    pub fn sync_changes_batch_github(
        &self,
        owner: &str,
        name: &str,
        upserts: Vec<Change>,
        close_gh_pr_nums: Option<&HashSet<i64>>,
        evicted_gh_pr_nums: Option<&HashSet<i64>>,
    ) -> CpResult<()> {
        self.sync_changes_batch_inner(
            owner,
            name,
            upserts,
            close_gh_pr_nums,
            evicted_gh_pr_nums,
            true,
        )
    }

    fn sync_changes_batch_inner(
        &self,
        owner: &str,
        name: &str,
        mut upserts: Vec<Change>,
        close_gh_pr_nums: Option<&HashSet<i64>>,
        evicted_gh_pr_nums: Option<&HashSet<i64>>,
        reconcile_github: bool,
    ) -> CpResult<()> {
        let key = repo_key(owner, name);
        self.commit_wal_op(&key, |st| {
            if reconcile_github {
                reconcile_github_sync_numbers(&st.changes, &mut upserts);
            }
            let (decision, events) =
                plan_sync_changes_batch(st, upserts, close_gh_pr_nums, evicted_gh_pr_nums)?;
            Ok(((), decision, events))
        })
    }

    /// Snapshot only the open `gh-pr-*` changes, existing changes matching
    /// `open_pr_nums`, and the set of occupied change numbers under a single
    /// read lock, avoiding cloning thousands of archived historical changes.
    pub fn github_sync_view(
        &self,
        owner: &str,
        name: &str,
        open_pr_nums: &HashSet<i64>,
    ) -> CpResult<GithubSyncView> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        let mut existing_by_change_id = HashMap::with_capacity(open_pr_nums.len());
        let mut existing_by_num = HashMap::with_capacity(open_pr_nums.len());
        let mut occupied_numbers = HashSet::with_capacity(st.changes.len());
        for c in &st.changes {
            occupied_numbers.insert(c.number);
            let pr_num = gh_pr_number(&c.change_id);
            if pr_num.is_some_and(|n| open_pr_nums.contains(&n)) {
                existing_by_change_id.insert(c.change_id.clone(), c.clone());
            }
            if c.state == ChangeStateKind::Open
                && let Some(n) = pr_num
            {
                existing_by_num.insert(n, c.clone());
            }
        }
        Ok(GithubSyncView {
            existing_by_change_id,
            existing_by_num,
            occupied_numbers,
        })
    }

    /// Get one change by number.
    pub fn get_change(&self, owner: &str, name: &str, number: i64) -> CpResult<Change> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        st.changes
            .iter()
            .find(|c| c.number == number)
            .cloned()
            .ok_or_else(|| CpError::NotFound(format!("change #{number}")))
    }

    /// Look up a change by its stable `change_id` (empty ids never match).
    pub fn get_change_by_change_id(
        &self,
        owner: &str,
        name: &str,
        change_id: &str,
    ) -> CpResult<Option<Change>> {
        if change_id.is_empty() {
            return Ok(None);
        }
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        Ok(st
            .changes
            .iter()
            .find(|c| c.change_id == change_id)
            .cloned())
    }

    /// Delete one change record by number (used to roll back a newly created
    /// `Queued` change whose virtual ref failed to apply).
    pub fn delete_change(&self, owner: &str, name: &str, number: i64) -> CpResult<bool> {
        let key = repo_key(owner, name);
        self.commit_repo_mutation(&key, |st| {
            let before = st.changes.len();
            st.changes.retain(|c| c.number != number);
            if st.changes.len() == before {
                return Ok((false, false, Vec::new()));
            }
            Ok((
                true,
                true,
                vec![("change.deleted", serde_json::json!({"number": number}))],
            ))
        })
    }

    /// List only active (`Open` | `Queued`) changes sorted by number without
    /// cloning historical `Closed` / `Merged` records.
    pub fn list_active_changes(&self, owner: &str, name: &str) -> CpResult<Vec<Change>> {
        self.list_active_changes_paged(owner, name, 0, None)
    }

    /// Paginated active (`Open` | `Queued`) change listing that slices before
    /// cloning so large active queues avoid unnecessary allocations.
    pub fn list_active_changes_paged(
        &self,
        owner: &str,
        name: &str,
        offset: usize,
        limit: Option<usize>,
    ) -> CpResult<Vec<Change>> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        let mut refs: Vec<&Change> = st
            .changes
            .iter()
            .filter(|c| matches!(c.state, ChangeStateKind::Open | ChangeStateKind::Queued))
            .collect();
        refs.sort_by_key(|c| c.number);
        let iter = refs.into_iter().skip(offset);
        let out: Vec<Change> = match limit {
            Some(lim) => iter.take(lim).cloned().collect(),
            None => iter.cloned().collect(),
        };
        Ok(out)
    }

    /// Close stale open `graft-peer` divergence changes (`peer-diverged-*`) on
    /// `branch`, optionally keeping `keep_number`. No-op (zero disk write) when
    /// none match.
    pub fn close_stale_peer_diverged_changes(
        &self,
        owner: &str,
        name: &str,
        branch: &str,
        keep_number: Option<i64>,
        reason: &str,
    ) -> CpResult<usize> {
        let key = repo_key(owner, name);
        self.commit_repo_mutation(&key, |st| {
            let now = timex::now();
            let mut events = Vec::new();
            for c in &mut st.changes {
                if !matches!(c.state, ChangeStateKind::Open | ChangeStateKind::Queued) {
                    continue;
                }
                if keep_number.is_some_and(|k| c.number == k) {
                    continue;
                }
                if c.author.login == "graft-peer"
                    && c.change_id.starts_with("peer-diverged-")
                    && c.target_branch == branch
                {
                    c.state = ChangeStateKind::Closed;
                    c.mergeability.reason = reason.to_string();
                    c.updated_at = now.clone();
                    compact_archived_change(c);
                    events.push((
                        "change.closed",
                        serde_json::json!({"number": c.number, "reason": reason}),
                    ));
                }
            }
            let count = events.len();
            Ok((count, count > 0, events))
        })
    }

    /// List changes, optionally filtered by state, sorted by number.
    pub fn list_changes(
        &self,
        owner: &str,
        name: &str,
        state_filter: Option<ChangeStateKind>,
    ) -> CpResult<Vec<Change>> {
        self.list_changes_paged(
            owner,
            name,
            ChangeListQuery {
                state: state_filter,
                offset: 0,
                limit: None,
                detail: ChangeDetailLevel::Full {},
            },
        )
    }

    /// List changes with optional state filter, pagination, and compact
    /// projection (strips large `touched_paths` / `deleted_paths` arrays).
    pub fn list_changes_paged(
        &self,
        owner: &str,
        name: &str,
        query: ChangeListQuery,
    ) -> CpResult<Vec<Change>> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        let mut refs: Vec<&Change> = st
            .changes
            .iter()
            .filter(|c| query.state.is_none_or(|s| c.state == s))
            .collect();
        refs.sort_by_key(|c| c.number);
        let iter = refs.into_iter().skip(query.offset);
        let slice: Vec<&Change> = match query.limit {
            Some(lim) => iter.take(lim).collect(),
            None => iter.collect(),
        };
        let mut out = Vec::with_capacity(slice.len());
        for c in slice {
            let item = match query.detail {
                ChangeDetailLevel::Compact {} => compact_change_clone(c),
                ChangeDetailLevel::Full {} => c.clone(),
            };
            out.push(item);
        }
        Ok(out)
    }

    // -- leases ------------------------------------------------------------

    /// Acquire (or renew for the same holder) a scope lease.
    ///
    /// A conflicting active lease returns [`CpError::LeaseConflict`] carrying
    /// the conflicting lease.
    pub fn claim_lease(
        &self,
        owner: &str,
        name: &str,
        mut req: Lease,
        ttl: Duration,
    ) -> CpResult<Lease> {
        if !req.scope_kind.is_valid() {
            return Err(CpError::invalid("invalid lease scope"));
        }
        if req.scope_kind == LeaseScopeKind::Issue {
            req.scope_value = normalize_issue_scope(&req.scope_value)
                .ok_or_else(|| CpError::invalid("invalid lease scope"))?;
        } else if req.scope_value.trim().is_empty() {
            return Err(CpError::invalid("invalid lease scope"));
        }
        let ttl = if ttl.is_zero() {
            Duration::from_secs(2 * 60 * 60)
        } else {
            ttl.min(Duration::from_secs(MAX_LEASE_TTL_SECS))
        };
        let key = repo_key(owner, name);
        self.commit_wal_op(&key, |st| {
            let now = timex::now();
            let mut active_count = 0usize;
            for existing in &st.leases {
                if !timex::after(&existing.expires_at, &now) {
                    continue;
                }
                active_count += 1;
                if !scopes_overlap(
                    existing.scope_kind,
                    &existing.scope_value,
                    req.scope_kind,
                    &req.scope_value,
                ) {
                    continue;
                }
                if same_holder(&existing.holder, &req.holder) {
                    let mut renewed = existing.clone();
                    renewed.expires_at = expiry(ttl);
                    let payload = serde_json::to_value(&renewed)?;
                    return Ok((
                        renewed.clone(),
                        WalDecision::Append {
                            op: RepoWalOp::ClaimLease {
                                lease: renewed,
                                prune_before: now,
                            },
                        },
                        vec![("lease.renewed", payload)],
                    ));
                }
                return Err(CpError::LeaseConflict(Box::new(existing.clone())));
            }
            if active_count >= MAX_ACTIVE_LEASES_PER_REPO {
                return Err(CpError::invalid("active lease limit reached"));
            }
            let mut nanos = timex::unix_nanos();
            let mut id = format!("lease-{nanos}");
            while st.leases.iter().any(|l| l.id == id) {
                nanos += 1;
                id = format!("lease-{nanos}");
            }
            req.id = id;
            req.acquired_at = now.clone();
            req.expires_at = expiry(ttl);
            let payload = serde_json::to_value(&req)?;
            Ok((
                req.clone(),
                WalDecision::Append {
                    op: RepoWalOp::ClaimLease {
                        lease: req,
                        prune_before: now,
                    },
                },
                vec![("lease.acquired", payload)],
            ))
        })
    }

    /// List currently-active leases.
    pub fn list_leases(&self, owner: &str, name: &str) -> CpResult<Vec<Lease>> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        let now = timex::now();
        Ok(st
            .leases
            .iter()
            .filter(|l| timex::after(&l.expires_at, &now))
            .cloned()
            .collect())
    }

    /// Fetch a lease by id regardless of expiry. The caller (hook enforcement)
    /// distinguishes missing / expired / holder-mismatch itself so each reject
    /// carries a precise reason.
    pub fn get_lease(&self, owner: &str, name: &str, lease_id: &str) -> CpResult<Lease> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        st.leases
            .iter()
            .find(|l| l.id == lease_id)
            .cloned()
            .ok_or_else(|| CpError::NotFound(format!("lease {lease_id}")))
    }

    /// Release a lease by id, enforcing holder ownership for non-maintainers.
    pub fn release_lease_with_auth(
        &self,
        owner: &str,
        name: &str,
        lease_id: &str,
        auth: LeaseReleaseAuth<'_>,
    ) -> CpResult<()> {
        let key = repo_key(owner, name);
        self.commit_wal_op(&key, |st| {
            let existing = st
                .leases
                .iter()
                .find(|l| l.id == lease_id)
                .ok_or_else(|| CpError::NotFound(format!("lease {lease_id}")))?;
            if let LeaseReleaseAuth::Principal {
                caller,
                can_override: false,
            } = auth
                && !same_holder(&existing.holder, caller)
            {
                return Err(CpError::Forbidden(format!(
                    "lease {lease_id} is held by another principal"
                )));
            }
            let payload = serde_json::to_value(existing)?;
            Ok((
                (),
                WalDecision::Append {
                    op: RepoWalOp::ReleaseLease {
                        lease_id: lease_id.to_string(),
                    },
                },
                vec![("lease.released", payload)],
            ))
        })
    }

    /// Renew an active lease held by `caller` (#31).
    ///
    /// Missing or expired leases map to [`CpError::NotFound`] (HTTP 404); a
    /// lease held by another principal maps to [`CpError::Forbidden`] (403).
    /// A non-positive `ttl_seconds` selects the 7200-second default.
    pub fn renew_lease(
        &self,
        owner: &str,
        name: &str,
        lease_id: &str,
        caller: &Principal,
        ttl_seconds: i64,
    ) -> CpResult<Lease> {
        let ttl_secs = if ttl_seconds <= 0 {
            2 * 60 * 60
        } else {
            (ttl_seconds.max(1) as u64).min(MAX_LEASE_TTL_SECS)
        };
        let key = repo_key(owner, name);
        self.commit_wal_op(&key, |st| {
            let now = timex::now();
            let existing = st
                .leases
                .iter()
                .find(|l| l.id == lease_id)
                .ok_or_else(|| CpError::NotFound(format!("lease {lease_id}")))?;
            if !timex::after(&existing.expires_at, &now) {
                return Err(CpError::NotFound(format!("lease {lease_id} expired")));
            }
            if !same_holder(&existing.holder, caller) {
                return Err(CpError::Forbidden(format!(
                    "lease {lease_id} is held by another principal"
                )));
            }
            let mut renewed = existing.clone();
            renewed.expires_at = expiry(Duration::from_secs(ttl_secs));
            let payload = serde_json::to_value(&renewed)?;
            let op = RepoWalOp::RenewLease {
                lease_id: renewed.id.clone(),
                expires_at: renewed.expires_at.clone(),
            };
            Ok((
                renewed,
                WalDecision::Append { op },
                vec![("lease.renewed", payload)],
            ))
        })
    }

    /// Release every active lease owned by `change.author` that is scoped to
    /// the change's issue number or overlaps one of its touched paths (#31).
    ///
    /// Leases held by other principals are never touched. Each released lease
    /// is persisted once and broadcasts `lease.released`.
    pub fn auto_release_for_change(
        &self,
        owner: &str,
        name: &str,
        change: &Change,
    ) -> CpResult<Vec<Lease>> {
        let key = repo_key(owner, name);
        self.commit_repo_mutation(&key, |st| {
            let now = timex::now();
            let matching: Vec<Lease> = st
                .leases
                .iter()
                .filter(|l| lease_matches_change(l, change, &now))
                .cloned()
                .collect();
            if matching.is_empty() {
                return Ok((Vec::new(), false, Vec::new()));
            }
            let ids: HashSet<&str> = matching.iter().map(|l| l.id.as_str()).collect();
            st.leases.retain(|l| !ids.contains(l.id.as_str()));
            let mut events = Vec::with_capacity(matching.len());
            for lease in &matching {
                events.push(("lease.released", serde_json::to_value(lease)?));
            }
            Ok((matching, true, events))
        })
    }

    /// Find active leases that contend with an issue claim and touched paths.
    pub fn check_lease_contention(
        &self,
        owner: &str,
        name: &str,
        claim_issue: &str,
        paths: &[String],
        holder: &Principal,
    ) -> CpResult<Vec<Lease>> {
        let leases = self.list_leases(owner, name)?;
        let claim = normalize_issue_scope(claim_issue);
        let mut conflicts = Vec::new();
        for l in leases {
            if same_holder(&l.holder, holder) {
                continue;
            }
            if l.scope_kind == LeaseScopeKind::Issue
                && let (Some(claim), Some(scope)) =
                    (claim.as_deref(), normalize_issue_scope(&l.scope_value))
                && scope == claim
            {
                conflicts.push(l);
                continue;
            }
            if l.scope_kind == LeaseScopeKind::PathPrefix
                && paths
                    .iter()
                    .any(|p| path_prefix_overlaps(&l.scope_value, p))
            {
                conflicts.push(l);
            }
        }
        Ok(conflicts)
    }

    // -- attestations ------------------------------------------------------

    /// Record an exact-head attestation, deriving an id and base-failure flag.
    pub fn add_attestation(
        &self,
        owner: &str,
        name: &str,
        mut att: Attestation,
    ) -> CpResult<Attestation> {
        if !att.verdict.is_valid() || att.check_id.is_empty() || att.head_oid.is_empty() {
            return Err(CpError::invalid("invalid attestation"));
        }
        let key = repo_key(owner, name);
        self.commit_wal_op(&key, |st| {
            // Server-side authority: never trust a client-supplied timestamp
            // (especially future-dated values pinning the latest verdict).
            att.recorded_at = timex::now();
            if att.id.is_empty() {
                let preimage = format!(
                    "{}|{}|{}|{}|{}",
                    att.check_id,
                    att.base_oid,
                    att.head_oid,
                    att.policy_hash,
                    att.recorded_at.to_rfc3339_nano_utc()
                );
                let digest = Sha256::digest(preimage.as_bytes());
                att.id = format!("att-{}", hex_encode(&digest.as_slice()[..8]));
            }
            if att.verdict == graft_core::model::AttestationVerdictKind::Fail
                && !att.base_oid.is_empty()
                && att.base_oid != att.head_oid
                && let Some(latest_base) =
                    latest_attestation_locked(&st.attestations, &att.base_oid, &att.check_id)
                && latest_base.verdict == graft_core::model::AttestationVerdictKind::Fail
            {
                att.base_also_failed = true;
            }
            let payload = serde_json::to_value(&att)?;
            Ok((
                att.clone(),
                WalDecision::Append {
                    op: RepoWalOp::AddAttestation { attestation: att },
                },
                vec![("attestation.recorded", payload)],
            ))
        })
    }

    /// Persist-lock guarded attestation update with an authorization check run
    /// against the exact attestation snapshot being mutated (closes TOCTOU).
    pub fn update_attestation_checked<F>(
        &self,
        owner: &str,
        name: &str,
        id: &str,
        expected_head_oid: Option<&str>,
        patch: AttestationPatch,
        authorize: F,
    ) -> CpResult<Attestation>
    where
        F: FnOnce(&Attestation) -> CpResult<()>,
    {
        let trimmed_id = id.trim();
        if trimmed_id.is_empty() {
            return Err(CpError::invalid("attestation id is required"));
        }
        let key = repo_key(owner, name);
        self.commit_wal_op(&key, |st| {
            let cur = st
                .attestations
                .iter()
                .rev()
                .find(|a| {
                    a.id == trimmed_id && expected_head_oid.is_none_or(|head| a.head_oid == head)
                })
                .ok_or_else(|| CpError::NotFound(format!("check-run {trimmed_id}")))?;
            authorize(cur)?;
            let base_failed = !cur.base_oid.is_empty()
                && cur.base_oid != cur.head_oid
                && latest_attestation_locked(&st.attestations, &cur.base_oid, &cur.check_id)
                    .is_some_and(|b| b.verdict == graft_core::model::AttestationVerdictKind::Fail);
            let mut updated = cur.clone();
            if let Some(verdict) = patch.verdict {
                updated.verdict = verdict;
                updated.base_also_failed =
                    verdict == graft_core::model::AttestationVerdictKind::Fail && base_failed;
            }
            if let Some(summary) = patch.summary {
                updated.summary = summary;
            }
            if let Some(duration_ms) = patch.duration_ms {
                updated.duration_ms = duration_ms;
            }
            if let Some(artifact_digest) = patch.artifact_digest {
                updated.artifact_digest = artifact_digest;
            }
            if let Some(policy_hash) = patch.policy_hash {
                updated.policy_hash = policy_hash;
            }
            // Preserve `recorded_at` so patching a historical check-run never
            // leapfrogs a newer failing run in `list_attestations` or the #32 gate.
            let payload = serde_json::to_value(&updated)?;
            Ok((
                updated.clone(),
                WalDecision::Append {
                    op: RepoWalOp::UpdateAttestation {
                        attestation: updated,
                    },
                },
                vec![("attestation.updated", payload)],
            ))
        })
    }

    /// Latest attestation per check for a head (and optional base).
    pub fn list_attestations(
        &self,
        owner: &str,
        name: &str,
        head_oid: &str,
        base_oid: &str,
    ) -> CpResult<Vec<Attestation>> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        let mut by_check: HashMap<String, Attestation> = HashMap::new();
        for a in &st.attestations {
            if !head_oid.is_empty() && a.head_oid != head_oid {
                continue;
            }
            if !base_oid.is_empty() && !a.base_oid.is_empty() && a.base_oid != base_oid {
                continue;
            }
            match by_check.get(&a.check_id) {
                Some(prev)
                    if timex::cmp(&prev.recorded_at, &a.recorded_at)
                        == std::cmp::Ordering::Greater => {}
                _ => {
                    by_check.insert(a.check_id.clone(), a.clone());
                }
            }
        }
        let mut out: Vec<Attestation> = by_check.into_values().collect();
        out.sort_by(|a, b| a.check_id.cmp(&b.check_id));
        Ok(out)
    }

    /// Return every recorded attestation in append order (collection view).
    pub fn list_all_attestations(&self, owner: &str, name: &str) -> CpResult<Vec<Attestation>> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner.repos.get(&key).ok_or(CpError::NotFound(key))?;
        Ok(st.attestations.clone())
    }

    /// Latest attestation per `check_id` matching ALL THREE of
    /// `(head_oid, base_oid, policy_hash)` exactly (#32 proof gate).
    ///
    /// Attestations bound to any other base, head or policy hash are ignored,
    /// so a stale proof can never satisfy the live gate.
    pub fn latest_attestations_exact(
        &self,
        owner: &str,
        name: &str,
        head_oid: &str,
        base_oid: &str,
        policy_hash: &str,
    ) -> CpResult<Vec<Attestation>> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        let mut by_check: HashMap<String, Attestation> = HashMap::new();
        for a in &st.attestations {
            if a.head_oid != head_oid || a.base_oid != base_oid || a.policy_hash != policy_hash {
                continue;
            }
            match by_check.get(&a.check_id) {
                Some(prev)
                    if timex::cmp(&prev.recorded_at, &a.recorded_at)
                        == std::cmp::Ordering::Greater => {}
                _ => {
                    by_check.insert(a.check_id.clone(), a.clone());
                }
            }
        }
        let mut out: Vec<Attestation> = by_check.into_values().collect();
        out.sort_by(|a, b| a.check_id.cmp(&b.check_id));
        Ok(out)
    }

    /// Batched [`Store::latest_attestations_exact`]: resolves many exact
    /// `(head_oid, base_oid, policy_hash)` triples in one pass over the
    /// repository attestations with a single read lock.
    pub fn latest_attestations_exact_batch(
        &self,
        owner: &str,
        name: &str,
        queries: &[(String, String, String)],
    ) -> CpResult<Vec<Vec<Attestation>>> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        if queries.is_empty() {
            return Ok(Vec::new());
        }
        if st.attestations.is_empty() {
            return Ok(vec![Vec::new(); queries.len()]);
        }
        let mut index: HashMap<(&str, &str, &str), Vec<usize>> = HashMap::new();
        for (i, (head, base, hash)) in queries.iter().enumerate() {
            index
                .entry((head.as_str(), base.as_str(), hash.as_str()))
                .or_default()
                .push(i);
        }
        let mut by_query: Vec<HashMap<String, Attestation>> =
            (0..queries.len()).map(|_| HashMap::new()).collect();
        for a in &st.attestations {
            let Some(indices) = index.get(&(
                a.head_oid.as_str(),
                a.base_oid.as_str(),
                a.policy_hash.as_str(),
            )) else {
                continue;
            };
            for &i in indices {
                let by_check = &mut by_query[i];
                let replace = !matches!(
                    by_check.get(&a.check_id),
                    Some(prev)
                        if timex::cmp(&prev.recorded_at, &a.recorded_at)
                            == std::cmp::Ordering::Greater
                );
                if replace {
                    by_check.insert(a.check_id.clone(), a.clone());
                }
            }
        }
        Ok(by_query
            .into_iter()
            .map(|m| {
                let mut out: Vec<Attestation> = m.into_values().collect();
                out.sort_by(|a, b| a.check_id.cmp(&b.check_id));
                out
            })
            .collect())
    }

    // -- artifacts ---------------------------------------------------------

    /// Record artifact metadata (the byte blob lives in the Data Plane CAS).
    pub fn add_artifact(&self, owner: &str, name: &str, meta: ArtifactMeta) -> CpResult<()> {
        let key = repo_key(owner, name);
        self.commit_wal_op(&key, |_st| {
            let payload = serde_json::to_value(&meta)?;
            Ok((
                (),
                WalDecision::Append {
                    op: RepoWalOp::AddArtifact { artifact: meta },
                },
                vec![("artifact.stored", payload)],
            ))
        })
    }

    /// List artifact metadata, newest-last (append order).
    pub fn list_artifacts(&self, owner: &str, name: &str) -> CpResult<Vec<ArtifactMeta>> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner.repos.get(&key).ok_or(CpError::NotFound(key))?;
        Ok(st.artifacts.clone())
    }

    // -- shadow ------------------------------------------------------------

    /// Replace the current shadow status via O(1) WAL append.
    pub fn update_shadow(&self, owner: &str, name: &str, status: ShadowStatus) -> CpResult<()> {
        let key = repo_key(owner, name);
        self.commit_wal_op(&key, |_st| {
            let payload = serde_json::to_value(&status)?;
            Ok((
                (),
                WalDecision::Append {
                    op: RepoWalOp::UpdateShadow {
                        status: Box::new(status),
                    },
                },
                vec![("shadow.synced", payload)],
            ))
        })
    }

    /// Read the persisted shadow status only, returning `None` when no sync
    /// has ever run (or the snapshot was cleared on a Primary cutover). The
    /// HTTP `/shadow/status` route maps `None` to 404.
    pub fn stored_shadow(&self, owner: &str, name: &str) -> CpResult<Option<ShadowStatus>> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        Ok(st.shadow.clone())
    }

    /// Read shadow status, synthesizing a default when none exists.
    pub fn get_shadow(&self, owner: &str, name: &str) -> CpResult<ShadowStatus> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        match &st.shadow {
            Some(s) => Ok(s.clone()),
            None => Ok(ShadowStatus::empty_for(&st.config)),
        }
    }

    /// Read the durable PeerReconcile status, if any has been persisted.
    pub fn get_peer_status(&self, owner: &str, name: &str) -> CpResult<Option<PeerStatus>> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        Ok(st.peer.clone())
    }

    /// Atomically persist the PeerReconcile status into the tiny `.runtime.json`
    /// sidecar and broadcast it.
    pub fn update_peer_status(&self, owner: &str, name: &str, status: PeerStatus) -> CpResult<()> {
        self.update_peer_status_and_metrics(owner, name, status, |_| {})
    }

    /// Atomically update both PeerReconcile status and durable counters in a
    /// single `.runtime.json` write (~600B) BEFORE updating in-memory state.
    pub fn update_peer_status_and_metrics(
        &self,
        owner: &str,
        name: &str,
        status: PeerStatus,
        apply_metrics: impl FnOnce(&mut RepoMetrics),
    ) -> CpResult<()> {
        let key = repo_key(owner, name);
        let io_lock = self.persist_lock(&key);
        let _io = io_lock.lock().expect("persist lock poisoned");
        let payload = serde_json::to_value(&status)?;
        let write = self.prepare_runtime_write(&key, |st, m| {
            apply_metrics(m);
            (st.ref_epoch, Some(status.clone()))
        })?;
        self.commit_runtime_sidecar(owner, name, write, Some(("peer.status", payload)))
    }

    /// Atomically commit the end-of-tick shadow status, rolling snapshot,
    /// bounded drift ledger, and `shadow_sync_ok` counter via O(1) WAL append
    /// BEFORE updating RAM, avoiding full-state snapshot rewrites every tick.
    pub fn finalize_shadow_sync(
        &self,
        owner: &str,
        name: &str,
        status: ShadowStatus,
        snap: ShadowSnapshot,
        active_alerts: &BTreeMap<i64, Vec<String>>,
        evicted_open_prs: &HashSet<i64>,
    ) -> CpResult<()> {
        let key = repo_key(owner, name);
        self.ensure_repo_exists(&key)?;
        let io_lock = self.persist_lock(&key);
        let _io = io_lock.lock().expect("persist lock poisoned");
        let payload = serde_json::to_value(&status)?;
        let drained = self.take_pending_metrics(&key);
        let op = RepoWalOp::FinalizeShadowSync {
            status: Box::new(status),
            snap,
            active_alerts: active_alerts.iter().map(|(k, v)| (*k, v.clone())).collect(),
            evicted_open_prs: evicted_open_prs.iter().copied().collect(),
            drained_metrics: drained.clone(),
        };
        if let Err(e) = self.commit_wal_op_locked(&key, |_st| {
            Ok((
                (),
                WalDecision::Append { op },
                vec![("shadow.synced", payload)],
            ))
        }) {
            self.restore_pending_metrics(&key, drained);
            return Err(e);
        }
        // The authoritative WAL record (or compacted snapshot) is already
        // durable and committed in RAM; mirror into the non-authoritative
        // runtime sidecar best-effort so a sidecar fault can never leave RAM
        // stale relative to `cp-state`.
        let sidecar = {
            let inner = self.inner.read().expect("store lock poisoned");
            inner.repos.get(&key).map(RuntimeSidecar::from_state)
        };
        if let Some(sidecar) = sidecar
            && let Err(e) = self.write_runtime_file(owner, name, &sidecar)
        {
            timex::log_line(format!("runtime sidecar write {owner}/{name} failed: {e}"));
        }
        Ok(())
    }

    /// Build the rolling shadow report.
    pub fn get_shadow_report(&self, owner: &str, name: &str) -> CpResult<ShadowReport> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner.repos.get(&key).ok_or(CpError::NotFound(key))?;

        let observation_basis = if matches!(st.config.mode, RepoModeKind::ShadowReadOnly) {
            ShadowObservationBasis::PassiveShadowCorrelation {}
        } else {
            ShadowObservationBasis::ActiveEnforcement {}
        };
        let mut rep = ShadowReport {
            repo: st.config.full_name(),
            observation_basis,
            samples_count: st.shadow_history.len() as i64,
            window_start: None,
            window_end: None,
            avg_sync_duration_ms: 0,
            etag_hit_count: 0,
            etag_hit_rate: 0.0,
            latest_disk_bytes: 0,
            hidden_ref_count: 0,
            total_alerted_prs: 0,
            confirmed_followups: st.drift_ledger.len() as i64,
            classified_followup_count: 0,
            predicted_hits: 0,
            false_positives: 0,
            prediction_hit_rate: 0.0,
            prediction_hit_rate_all_followups: 0.0,
            observed_pre_merge_resolution_count: 0,
            observed_pre_merge_resolution_rate: 0.0,
            early_interception_count: 0,
            early_interception_rate: 0.0,
            resolved_before_merge_count: 0,
            closed_without_merge_count: 0,
            main_regression_confirmed_count: 0,
            merged_after_fix_count: 0,
            merged_unchanged_count: 0,
            legacy_followup_count: 0,
            recent_snapshots: Vec::new(),
            drift_ledger: st.drift_ledger.clone(),
        };

        for rec in &st.drift_ledger {
            let kind = rec.resolved_outcome();
            match kind {
                DriftOutcome::ConflictResolved {} => rep.resolved_before_merge_count += 1,
                DriftOutcome::ClosedWithoutMerge {} => rep.closed_without_merge_count += 1,
                DriftOutcome::MainRegressionConfirmed {} => {
                    rep.main_regression_confirmed_count += 1
                }
                DriftOutcome::MergedAfterFix {} => rep.merged_after_fix_count += 1,
                DriftOutcome::MergedUnchanged {} => rep.merged_unchanged_count += 1,
                DriftOutcome::ClosedOrMergedLegacy {} => rep.legacy_followup_count += 1,
            }
            if kind.is_predicted_hit() {
                rep.predicted_hits += 1;
            }
            if kind.is_false_positive() {
                rep.false_positives += 1;
            }
            if kind.is_early_interception() {
                rep.observed_pre_merge_resolution_count += 1;
            }
        }
        let classified = rep.predicted_hits + rep.false_positives;
        rep.classified_followup_count = classified;
        if classified > 0 {
            rep.prediction_hit_rate = rep.predicted_hits as f64 / classified as f64;
        }
        let total_reconciled = st.drift_ledger.len() as i64;
        if total_reconciled > 0 {
            rep.prediction_hit_rate_all_followups =
                rep.predicted_hits as f64 / total_reconciled as f64;
            rep.observed_pre_merge_resolution_rate =
                rep.observed_pre_merge_resolution_count as f64 / total_reconciled as f64;
        }
        // Only credit causal early interception when Graft actively enforces
        // or notifies PRs; a `shadow_read_only` observer has zero outbound
        // effect on upstream PR authors.
        if matches!(
            observation_basis,
            ShadowObservationBasis::ActiveEnforcement {}
        ) {
            rep.early_interception_count = rep.observed_pre_merge_resolution_count;
            rep.early_interception_rate = rep.observed_pre_merge_resolution_rate;
        }

        if st.shadow_history.is_empty() {
            return Ok(rep);
        }
        rep.window_start = Some(st.shadow_history[0].synced_at.clone());
        rep.window_end = Some(
            st.shadow_history[st.shadow_history.len() - 1]
                .synced_at
                .clone(),
        );
        let last = st.shadow_history.last().expect("non-empty");
        rep.latest_disk_bytes = last.repo_disk_bytes;
        rep.hidden_ref_count = last.hidden_ref_count;

        let mut total_dur: i64 = 0;
        let mut alerted_unique: std::collections::BTreeSet<i64> = std::collections::BTreeSet::new();
        for snap in &st.shadow_history {
            total_dur += snap.sync_duration_ms;
            if snap.etag_hit {
                rep.etag_hit_count += 1;
            }
            for pr in &snap.alerted_prs {
                alerted_unique.insert(*pr);
            }
        }
        let n = st.shadow_history.len() as i64;
        rep.avg_sync_duration_ms = total_dur / n;
        rep.etag_hit_rate = rep.etag_hit_count as f64 / n as f64;
        rep.total_alerted_prs = alerted_unique.len() as i64;

        let start = if st.shadow_history.len() > 30 {
            st.shadow_history.len() - 30
        } else {
            0
        };
        rep.recent_snapshots = st.shadow_history[start..].to_vec();
        Ok(rep)
    }

    // -- events / subscriptions -------------------------------------------

    /// Append an event to the in-memory history and fan it out to subscribers.
    /// This is the public emit entry point used by auxiliary flows.
    pub fn emit(&self, repo_key: &str, typ: &str, data: serde_json::Value) -> Event {
        let mut inner = self.inner.write().expect("store lock poisoned");
        self.publish_locked(&mut inner, repo_key, typ, data)
    }

    /// Return buffered events for a repo with sequence strictly greater than
    /// `since` (used by `?since=` replay on the SSE endpoint).
    #[must_use]
    pub fn events_since(&self, owner: &str, name: &str, since: i64) -> Vec<Event> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        inner
            .events
            .get(&key)
            .map(|hist| hist.iter().filter(|e| e.seq > since).cloned().collect())
            .unwrap_or_default()
    }

    /// Subscribe to live events for a repository.
    ///
    /// Returns a bounded receiver and a subscription id passed to
    /// [`Store::unsubscribe`]. The channel capacity is 32, mirroring Go.
    #[must_use]
    pub fn subscribe(&self, owner: &str, name: &str) -> (std::sync::mpsc::Receiver<Event>, u64) {
        let key = repo_key(owner, name);
        let (tx, rx) = std::sync::mpsc::sync_channel(32);
        let mut inner = self.inner.write().expect("store lock poisoned");
        let id = inner.next_sub;
        inner.next_sub += 1;
        inner.subs.entry(key).or_default().insert(id, tx);
        (rx, id)
    }

    /// Remove a subscription and drop its sender.
    pub fn unsubscribe(&self, owner: &str, name: &str, id: u64) {
        let key = repo_key(owner, name);
        let mut inner = self.inner.write().expect("store lock poisoned");
        if let Some(map) = inner.subs.get_mut(&key) {
            map.remove(&id);
        }
    }

    // -- internal helpers --------------------------------------------------

    fn publish_locked(
        &self,
        inner: &mut Inner,
        repo_key: &str,
        typ: &str,
        data: serde_json::Value,
    ) -> Event {
        inner.seq += 1;
        let ev = Event {
            seq: inner.seq,
            kind: typ.to_string(),
            repo: repo_key.to_string(),
            at: timex::now(),
            data: Some(data),
        };
        let hist = inner.events.entry(repo_key.to_string()).or_default();
        hist.push(ev.clone());
        if hist.len() > 200 {
            let drain = hist.len() - 200;
            hist.drain(0..drain);
        }
        if let Some(subs) = inner.subs.get(repo_key) {
            for tx in subs.values() {
                // Non-blocking drop on a full buffer, counted for observability.
                if let Err(std::sync::mpsc::TrySendError::Full(_)) = tx.try_send(ev.clone()) {
                    self.sse_dropped_events
                        .fetch_add(1, atomic::Ordering::Relaxed);
                }
            }
        }
        if let Some(st) = inner.repos.get(repo_key)
            && !st.webhooks.is_empty()
        {
            self.webhooks.enqueue(&st.webhooks, &ev);
        }
        ev
    }

    /// List configured webhooks for a repository (secrets are redacted).
    pub fn list_webhooks(
        &self,
        owner: &str,
        name: &str,
    ) -> CpResult<Vec<crate::webhook::WebhookView>> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        Ok(st
            .webhooks
            .iter()
            .map(crate::webhook::WebhookView::from)
            .collect())
    }

    /// Register a repository webhook (validated URL, bounded count, redacted response).
    pub fn add_webhook(
        &self,
        owner: &str,
        name: &str,
        url: &str,
        events: Vec<String>,
        secret: String,
        state: crate::webhook::WebhookState,
    ) -> CpResult<crate::webhook::WebhookView> {
        let parsed = crate::webhook::validate_webhook_url(url)?;
        let mut clean_events = Vec::with_capacity(events.len());
        for raw in events {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(CpError::invalid("webhook events entries cannot be empty"));
            }
            clean_events.push(trimmed.to_string());
        }
        let key = repo_key(owner, name);
        self.commit_repo_mutation(&key, |st| {
            if st.webhooks.len() >= crate::webhook::MAX_WEBHOOKS_PER_REPO {
                return Err(CpError::invalid(format!(
                    "maximum {} webhooks per repository reached",
                    crate::webhook::MAX_WEBHOOKS_PER_REPO
                )));
            }
            let now = timex::now();
            let preimage = format!(
                "{}|{}|{}|{}",
                key,
                parsed.raw,
                now.to_rfc3339_nano_utc(),
                st.webhooks.len()
            );
            let digest = Sha256::digest(preimage.as_bytes());
            let id = format!("wh-{}", hex_encode(&digest.as_slice()[..8]));
            let cfg = crate::webhook::WebhookConfig {
                id,
                url: parsed.raw.clone(),
                events: clean_events,
                secret,
                state,
                created_at: now,
            };
            let view = crate::webhook::WebhookView::from(&cfg);
            st.webhooks.push(cfg);
            Ok((view, true, Vec::new()))
        })
    }

    /// Delete a repository webhook by ID.
    pub fn delete_webhook(&self, owner: &str, name: &str, id: &str) -> CpResult<()> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(CpError::invalid("webhook id is required"));
        }
        let key = repo_key(owner, name);
        self.commit_repo_mutation(&key, |st| {
            let before = st.webhooks.len();
            st.webhooks.retain(|w| w.id != trimmed);
            if st.webhooks.len() == before {
                return Err(CpError::NotFound(format!("webhook {trimmed}")));
            }
            Ok(((), true, Vec::new()))
        })
    }

    /// List reviews submitted on change `number` (#20).
    pub fn list_reviews(
        &self,
        owner: &str,
        name: &str,
        number: i64,
    ) -> CpResult<Vec<graft_core::model::PullReview>> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        if !st.changes.iter().any(|c| c.number == number) {
            return Err(CpError::NotFound(format!("change #{number}")));
        }
        Ok(st
            .reviews
            .iter()
            .filter(|r| r.change_number == number)
            .cloned()
            .collect())
    }

    /// Persist a pull request review and emit `review.submitted` (#20).
    pub fn add_review(
        &self,
        owner: &str,
        name: &str,
        number: i64,
        mut review: graft_core::model::PullReview,
    ) -> CpResult<graft_core::model::PullReview> {
        let key = repo_key(owner, name);
        self.commit_wal_op(&key, |st| {
            let ch = st
                .changes
                .iter()
                .find(|c| c.number == number)
                .ok_or_else(|| CpError::NotFound(format!("change #{number}")))?;
            if review.commit_id.is_empty() {
                review.commit_id = ch.head_oid.clone();
            }
            review.change_number = number;
            if review.submitted_at.is_zero() {
                review.submitted_at = timex::now();
            }
            if review.id.is_empty() {
                let preimage = format!(
                    "{}|{}|{}|{}|{}|{}",
                    key,
                    number,
                    review.author.login,
                    review.state.as_str(),
                    review.submitted_at.to_rfc3339_nano_utc(),
                    st.reviews.len()
                );
                let digest = Sha256::digest(preimage.as_bytes());
                review.id = format!("rev-{}", hex_encode(&digest.as_slice()[..8]));
            }
            let payload = serde_json::to_value(&review)?;
            Ok((
                review.clone(),
                WalDecision::Append {
                    op: RepoWalOp::AddReview { review },
                },
                vec![("review.submitted", payload)],
            ))
        })
    }

    /// List conversation and inline comments on change `number` (#20).
    pub fn list_comments(
        &self,
        owner: &str,
        name: &str,
        number: i64,
        path_filter: Option<&str>,
    ) -> CpResult<Vec<graft_core::model::PullComment>> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        if !st.changes.iter().any(|c| c.number == number) {
            return Err(CpError::NotFound(format!("change #{number}")));
        }
        Ok(st
            .comments
            .iter()
            .filter(|c| c.change_number == number && path_filter.is_none_or(|p| c.path == p))
            .cloned()
            .collect())
    }

    /// Persist a pull request comment and emit `comment.created` (#20).
    pub fn add_comment(
        &self,
        owner: &str,
        name: &str,
        number: i64,
        mut comment: graft_core::model::PullComment,
    ) -> CpResult<graft_core::model::PullComment> {
        let key = repo_key(owner, name);
        self.commit_wal_op(&key, |st| {
            let ch = st
                .changes
                .iter()
                .find(|c| c.number == number)
                .ok_or_else(|| CpError::NotFound(format!("change #{number}")))?;
            if comment.commit_id.is_empty() && !comment.path.is_empty() {
                comment.commit_id = ch.head_oid.clone();
            }
            comment.change_number = number;
            let now = timex::now();
            if comment.created_at.is_zero() {
                comment.created_at = now.clone();
            }
            comment.updated_at = now;
            if comment.id.is_empty() {
                let preimage = format!(
                    "{}|{}|{}|{}|{}|{}",
                    key,
                    number,
                    comment.author.login,
                    comment.path,
                    comment.created_at.to_rfc3339_nano_utc(),
                    st.comments.len()
                );
                let digest = Sha256::digest(preimage.as_bytes());
                comment.id = format!("cmt-{}", hex_encode(&digest.as_slice()[..8]));
            }
            let payload = serde_json::to_value(&comment)?;
            Ok((
                comment.clone(),
                WalDecision::Append {
                    op: RepoWalOp::AddComment { comment },
                },
                vec![("comment.created", payload)],
            ))
        })
    }

    /// Delete a pull request comment by ID with author-or-maintainer authorization (#20).
    pub fn delete_comment_with_auth(
        &self,
        owner: &str,
        name: &str,
        number: i64,
        id: &str,
        auth: LeaseReleaseAuth<'_>,
    ) -> CpResult<()> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(CpError::invalid("comment id is required"));
        }
        let key = repo_key(owner, name);
        self.commit_repo_mutation(&key, |st| {
            if !st.changes.iter().any(|c| c.number == number) {
                return Err(CpError::NotFound(format!("change #{number}")));
            }
            let pos = st
                .comments
                .iter()
                .position(|c| c.change_number == number && c.id == trimmed)
                .ok_or_else(|| CpError::NotFound(format!("comment {trimmed}")))?;
            if let LeaseReleaseAuth::Principal {
                caller,
                can_override,
            } = auth
            {
                let is_owner =
                    !caller.login.is_empty() && st.comments[pos].author.login == caller.login;
                if !is_owner && !can_override {
                    return Err(CpError::Forbidden(
                        "only the comment author or a maintainer may delete this comment"
                            .to_string(),
                    ));
                }
            }
            let removed = st.comments.remove(pos);
            let payload = serde_json::json!({
                "id": removed.id,
                "change_number": number,
            });
            Ok(((), true, vec![("comment.deleted", payload)]))
        })
    }
}

// -- free helpers ---------------------------------------------------------

/// Best-effort parent directory fsync so newly created or renamed state/WAL
/// directory entries survive sudden host power loss.
fn tighten_private_dir(dir: &Path) -> CpResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir)?.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(mode & 0o700))?;
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn create_private_dir_all(dir: &Path) -> CpResult<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    tighten_private_dir(dir)
}

fn sync_parent_dir(dir: &Path) {
    if let Ok(df) = fs::File::open(dir) {
        let _ = df.sync_all();
    }
}

/// Strip bulky per-file analysis arrays from archived (`Closed` and `Merged`)
/// changes so historical PR records stay compact while preserving counts,
/// OIDs, titles, authors, and mergeability verdicts.
fn compact_archived_change(c: &mut Change) {
    if matches!(c.state, ChangeStateKind::Closed | ChangeStateKind::Merged) {
        c.touched_paths.clear();
        c.touched_paths.shrink_to_fit();
        c.deleted_paths.clear();
        c.deleted_paths.shrink_to_fit();
        c.blast_modules.clear();
        c.blast_modules.shrink_to_fit();
        c.core_paths.clear();
        c.core_paths.shrink_to_fit();
        c.hotspot_hits.clear();
        c.hotspot_hits.shrink_to_fit();
        c.protected_hits.clear();
        c.protected_hits.shrink_to_fit();
    }
}

fn compact_change_clone(c: &Change) -> Change {
    Change {
        number: c.number,
        change_id: c.change_id.clone(),
        title: c.title.clone(),
        source_ref: c.source_ref.clone(),
        target_branch: c.target_branch.clone(),
        base_oid: c.base_oid.clone(),
        head_oid: c.head_oid.clone(),
        state: c.state,
        draft: c.draft,
        author: c.author.clone(),
        claim_issue: c.claim_issue.clone(),
        touched_paths: Vec::new(),
        deleted_paths: Vec::new(),
        blast_modules: c.blast_modules.clone(),
        core_paths: c.core_paths.clone(),
        hotspot_hits: c.hotspot_hits.clone(),
        protected_hits: c.protected_hits.clone(),
        mergeability: c.mergeability.clone(),
        train_position: c.train_position,
        speculative_tree_oid: c.speculative_tree_oid.clone(),
        speculative_commit_oid: c.speculative_commit_oid.clone(),
        train_evicted_head_oid: c.train_evicted_head_oid.clone(),
        merged_commit_oid: c.merged_commit_oid.clone(),
        upstream_url: c.upstream_url.clone(),
        upstream_pr_number: c.upstream_pr_number,
        updated_at: c.updated_at.clone(),
    }
}

/// Deduplicate and bound alert note lists to prevent megabyte drift records.
fn bound_alerts(alerts: &mut Vec<String>) {
    let mut seen: HashSet<String> = HashSet::new();
    alerts.retain(|a| seen.insert(a.clone()));
    if alerts.len() > MAX_DRIFT_ALERTS_PER_RECORD {
        alerts.truncate(MAX_DRIFT_ALERTS_PER_RECORD);
    }
    alerts.shrink_to_fit();
}

fn bound_tail<T>(vec: &mut Vec<T>, max_len: usize) {
    if vec.len() > max_len {
        let drain = vec.len() - max_len;
        vec.drain(0..drain);
    }
}

/// Validate a canonical Spawn task slug: bounded to 256 bytes, `[A-Za-z0-9._-]`
/// only, no leading/trailing dot, and no `..` traversal segment.
pub(crate) fn validate_spawn_task_slug(task_slug: &str) -> CpResult<()> {
    if task_slug.len() > MAX_SPAWN_TASK_SLUG_LEN {
        return Err(CpError::invalid(format!(
            "spawn task slug must be at most {MAX_SPAWN_TASK_SLUG_LEN} bytes (got {})",
            task_slug.len()
        )));
    }
    if task_slug.is_empty()
        || task_slug.starts_with('.')
        || task_slug.ends_with('.')
        || task_slug.contains("..")
        || !task_slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CpError::invalid(
            "spawn task slug must match [A-Za-z0-9._-] with no '..' or leading/trailing '.'",
        ));
    }
    Ok(())
}

/// Slugs referenced by retained `spawn-{slug}` changes are never evicted from
/// `spawn_task_epochs`, preserving fencing continuity for tracked tasks.
fn protected_spawn_task_slugs(changes: &[Change]) -> HashSet<String> {
    let mut slugs = HashSet::new();
    for c in changes {
        if let Some(slug) = c.change_id.strip_prefix("spawn-")
            && !slug.is_empty()
        {
            slugs.insert(slug.to_string());
        }
        if let Some(rest) = c.source_ref.strip_prefix("refs/changes/spawn-")
            && let Some(slug) = rest.strip_suffix("/head")
            && !slug.is_empty()
        {
            slugs.insert(slug.to_string());
        }
    }
    slugs
}

/// Cap `epochs` at `max_entries` by evicting the lowest-epoch inactive slugs
/// (ties broken deterministically by slug). Protected slugs are always kept,
/// even when that means the cap cannot be reached. Returns true when at least
/// one entry was evicted.
fn bound_spawn_task_epochs(
    epochs: &mut BTreeMap<String, u64>,
    protected: &HashSet<String>,
    max_entries: usize,
) -> bool {
    if epochs.len() <= max_entries {
        return false;
    }
    let excess = epochs.len() - max_entries;
    let mut victims: Vec<(u64, String)> = epochs
        .iter()
        .filter(|(slug, _)| !protected.contains(*slug))
        .map(|(slug, &epoch)| (epoch, slug.clone()))
        .collect();
    victims.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut removed = false;
    for (_, slug) in victims.into_iter().take(excess) {
        if epochs.remove(&slug).is_some() {
            removed = true;
        }
    }
    removed
}

fn prune_spawn_task_epochs(
    st: &mut RepoState,
    max_entries: usize,
    extra_protected: Option<&str>,
) -> usize {
    let before = st.spawn_task_epochs.len();
    let mut protected = protected_spawn_task_slugs(&st.changes);
    if let Some(slug) = extra_protected {
        protected.insert(slug.to_string());
    }
    bound_spawn_task_epochs(&mut st.spawn_task_epochs, &protected, max_entries);
    st.spawn_task_bundle_hashes
        .retain(|slug, _| st.spawn_task_epochs.contains_key(slug));
    before.saturating_sub(st.spawn_task_epochs.len())
}

fn prune_approvals(approvals: &mut Vec<ProtectedApproval>) {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    approvals.retain(|a| !a.consumed && !a.expires_at.is_expired_at(now_unix));
    bound_tail(approvals, MAX_APPROVALS_PER_REPO);
}

/// Prune `Closed`/`Merged` changes whose `updated_at` is strictly older than
/// `now_unix - window_secs` (#15). Active (`Open`/`Queued`) changes and zero
/// timestamps are never pruned; `next_change_number` stays strictly monotonic.
fn prune_expired_closed_changes(
    st: &mut RepoState,
    now_unix: i64,
    override_window_secs: Option<u64>,
) -> usize {
    let window_secs = override_window_secs
        .filter(|&w| w > 0)
        .unwrap_or(st.config.closed_change_retention_seconds);
    if window_secs == 0 {
        return 0;
    }
    let cutoff = now_unix.saturating_sub(i64::try_from(window_secs).unwrap_or(i64::MAX));
    let mut pruned_numbers: HashSet<i64> = HashSet::new();
    st.changes.retain(|c| {
        let is_archived = matches!(c.state, ChangeStateKind::Closed | ChangeStateKind::Merged);
        let expired =
            is_archived && !c.updated_at.is_zero() && c.updated_at.unix_seconds() < cutoff;
        if expired {
            pruned_numbers.insert(c.number);
            false
        } else {
            true
        }
    });
    if !pruned_numbers.is_empty() {
        st.alerted_pr_notes
            .retain(|num, _| !pruned_numbers.contains(num));
        st.alerted_pr_heads
            .retain(|num, _| !pruned_numbers.contains(num));
        st.reviews
            .retain(|r| !pruned_numbers.contains(&r.change_number));
        st.comments
            .retain(|c| !pruned_numbers.contains(&c.change_number));
    }
    pruned_numbers.len()
}

/// Compact legacy bloated state in place during `Store::open`.
fn compact_repo_state(st: &mut RepoState) {
    for c in &mut st.changes {
        compact_archived_change(c);
    }
    let now_unix = timex::now().unix_seconds();
    let _ = prune_expired_closed_changes(st, now_unix, None);
    let _ = prune_spawn_task_epochs(st, MAX_SPAWN_TASK_EPOCHS_PER_REPO, None);
    for rec in &mut st.drift_ledger {
        bound_alerts(&mut rec.previous_alerts);
    }
    for notes in st.alerted_pr_notes.values_mut() {
        bound_alerts(notes);
    }
    prune_approvals(&mut st.approvals);
    bound_tail(&mut st.attestations, MAX_ATTESTATIONS_PER_REPO);
    bound_tail(&mut st.artifacts, MAX_ARTIFACTS_PER_REPO);
}

/// Lifecycle transition guard: `Merged` is absorbing (only same-state updates
/// pass); `Closed` may only be explicitly reopened to `Open`, never jump
/// directly to `Merged`/`Queued` (which would allow implicit resurrection or a
/// double land).
fn validate_change_transition(existing: &Change, incoming: &Change) -> CpResult<()> {
    let allowed = match (existing.state, incoming.state) {
        (ChangeStateKind::Merged, ChangeStateKind::Merged) => true,
        (ChangeStateKind::Merged, _) => false,
        (ChangeStateKind::Closed, ChangeStateKind::Closed | ChangeStateKind::Open) => true,
        (ChangeStateKind::Closed, _) => false,
        _ => true,
    };
    if !allowed {
        return Err(CpError::invalid(format!(
            "change #{} in state {} cannot transition to {}",
            existing.number,
            existing.state.as_str(),
            incoming.state.as_str()
        )));
    }
    Ok(())
}

/// Shared pure upsert planner used by the WAL preview and both locked apply
/// paths so normalization, matching, transition checks, and numbering can
/// never drift between them.
struct ChangeUpsertPlan {
    returned: Change,
    stored: Change,
    next_change_number: i64,
    matched_index: Option<usize>,
    event_kind: &'static str,
}

fn plan_change_upsert(st: &RepoState, mut c: Change) -> CpResult<ChangeUpsertPlan> {
    if c.updated_at.is_zero() {
        c.updated_at = timex::now();
    }
    if c.target_branch.is_empty() {
        c.target_branch = st.config.default_branch.clone();
    }
    if let Some(i) = find_matching_change_idx(&st.changes, &c) {
        validate_change_transition(&st.changes[i], &c)?;
        c.number = st.changes[i].number;
        if c.change_id.is_empty() {
            c.change_id = st.changes[i].change_id.clone();
        } else if !st.changes[i].change_id.is_empty() && c.change_id != st.changes[i].change_id {
            return Err(CpError::invalid(format!(
                "conflicting change_id/number identity for change #{}: existing {:?}, incoming {:?}",
                st.changes[i].number, st.changes[i].change_id, c.change_id
            )));
        } else if c.change_id != st.changes[i].change_id
            && st
                .changes
                .iter()
                .enumerate()
                .any(|(j, e)| j != i && e.change_id == c.change_id)
        {
            return Err(CpError::invalid(format!(
                "change_id {:?} is already in use by another change",
                c.change_id
            )));
        }
        let mut stored = c.clone();
        compact_archived_change(&mut stored);
        return Ok(ChangeUpsertPlan {
            returned: c,
            stored,
            next_change_number: st.next_change_number,
            matched_index: Some(i),
            event_kind: "change.updated",
        });
    }
    let mut next_num = st.next_change_number;
    if c.number <= 0 {
        c.number = next_num;
        next_num += 1;
    } else if c.number >= next_num {
        next_num = c.number + 1;
    }
    if c.change_id.is_empty() {
        loop {
            let candidate = format!("chg-{}", c.number);
            if !st.changes.iter().any(|e| e.change_id == candidate) {
                c.change_id = candidate;
                break;
            }
            if c.number == i64::MAX {
                return Err(CpError::invalid("unable to allocate a unique change_id"));
            }
            c.number += 1;
            if c.number >= next_num {
                next_num = c.number.saturating_add(1);
            }
        }
    } else if st.changes.iter().any(|e| e.change_id == c.change_id) {
        return Err(CpError::invalid(format!(
            "change_id {:?} is already in use by another change",
            c.change_id
        )));
    }
    let mut stored = c.clone();
    compact_archived_change(&mut stored);
    Ok(ChangeUpsertPlan {
        returned: c,
        stored,
        next_change_number: next_num,
        matched_index: None,
        event_kind: "change.created",
    })
}

fn apply_change_upsert_locked(
    st: &mut RepoState,
    c: Change,
) -> CpResult<(Change, Change, &'static str)> {
    let plan = plan_change_upsert(st, c)?;
    if let Some(i) = plan.matched_index {
        st.changes[i] = plan.stored.clone();
    } else {
        st.changes.push(plan.stored.clone());
        st.next_change_number = st.next_change_number.max(plan.next_change_number);
    }
    Ok((plan.returned, plan.stored, plan.event_kind))
}

/// Reconcile GitHub-sync `change_id`s and server change numbers against the
/// committed store slice in O(N + U) time using a single borrowed index.
pub(crate) fn reconcile_github_sync_numbers(current: &[Change], upserts: &mut [Change]) {
    let mut by_change_id: HashMap<&str, i64> = HashMap::with_capacity(current.len());
    let mut used: HashSet<i64> = HashSet::with_capacity(current.len());
    let mut max_num: i64 = 0;
    for c in current {
        if !c.change_id.is_empty() {
            by_change_id.entry(c.change_id.as_str()).or_insert(c.number);
            used.insert(c.number);
            max_num = max_num.max(c.number);
        }
    }
    let mut assigned: HashSet<i64> = HashSet::with_capacity(upserts.len());
    let mut next_number = max_num.saturating_add(1).max(1);
    for c in upserts {
        if !c.change_id.is_empty()
            && let Some(&existing_num) = by_change_id.get(c.change_id.as_str())
        {
            c.number = existing_num;
            assigned.insert(c.number);
            continue;
        }
        if c.number <= 0 || used.contains(&c.number) || !assigned.insert(c.number) {
            while used.contains(&next_number) || assigned.contains(&next_number) {
                next_number = next_number.saturating_add(1);
            }
            c.number = next_number;
            assigned.insert(next_number);
            used.insert(next_number);
            next_number = next_number.saturating_add(1);
        } else {
            used.insert(c.number);
        }
    }
}

/// Borrowed overlay over `&[Change]` used to plan a `SyncChangesBatch` WAL op
/// under a read lock without cloning untouched historical changes.
struct BatchOverlay<'a> {
    base: &'a [Change],
    default_branch: &'a str,
    by_num: HashMap<i64, usize>,
    base_by_cid: HashMap<&'a str, usize>,
    overlay_by_cid: HashMap<String, usize>,
    modified: HashMap<usize, Change>,
    appended: Vec<Change>,
    next_change_number: i64,
}

impl<'a> BatchOverlay<'a> {
    fn new(st: &'a RepoState) -> Self {
        let mut by_num = HashMap::with_capacity(st.changes.len());
        let mut base_by_cid = HashMap::with_capacity(st.changes.len());
        for (idx, c) in st.changes.iter().enumerate() {
            by_num.entry(c.number).or_insert(idx);
            if !c.change_id.is_empty() {
                base_by_cid.entry(c.change_id.as_str()).or_insert(idx);
            }
        }
        Self {
            base: &st.changes,
            default_branch: &st.config.default_branch,
            by_num,
            base_by_cid,
            overlay_by_cid: HashMap::new(),
            modified: HashMap::new(),
            appended: Vec::new(),
            next_change_number: st.next_change_number,
        }
    }

    fn total_len(&self) -> usize {
        self.base.len() + self.appended.len()
    }

    fn get(&self, idx: usize) -> &Change {
        if let Some(m) = self.modified.get(&idx) {
            m
        } else if idx < self.base.len() {
            &self.base[idx]
        } else {
            &self.appended[idx - self.base.len()]
        }
    }

    fn find_matching(&self, c: &Change) -> Option<usize> {
        if c.number > 0
            && let Some(&i) = self.by_num.get(&c.number)
        {
            return Some(i);
        }
        if !c.change_id.is_empty() {
            if let Some(&i) = self.overlay_by_cid.get(&c.change_id) {
                return Some(i);
            }
            if let Some(&i) = self.base_by_cid.get(c.change_id.as_str()) {
                return Some(i);
            }
        }
        if c.number == 0 && c.change_id.is_empty() && !c.source_ref.is_empty() {
            return (0..self.total_len()).find(|&i| {
                let e = self.get(i);
                e.source_ref == c.source_ref
                    && matches!(e.state, ChangeStateKind::Open | ChangeStateKind::Queued)
            });
        }
        None
    }

    fn cid_in_use(&self, cid: &str, skip_idx: Option<usize>) -> bool {
        if let Some(&i) = self.overlay_by_cid.get(cid)
            && Some(i) != skip_idx
            && self.get(i).change_id == cid
        {
            return true;
        }
        if let Some(&i) = self.base_by_cid.get(cid)
            && Some(i) != skip_idx
            && self.get(i).change_id == cid
        {
            return true;
        }
        false
    }

    fn plan_upsert(
        &mut self,
        mut c: Change,
        now: &graft_core::model::Timestamp,
    ) -> CpResult<(Change, Option<Change>, &'static str, bool)> {
        if c.updated_at.is_zero() {
            c.updated_at = now.clone();
        }
        if c.target_branch.is_empty() {
            c.target_branch = self.default_branch.to_string();
        }
        if let Some(i) = self.find_matching(&c) {
            let existing = self.get(i).clone();
            let was_active = matches!(
                existing.state,
                ChangeStateKind::Open | ChangeStateKind::Queued
            );
            validate_change_transition(&existing, &c)?;
            c.number = existing.number;
            if c.change_id.is_empty() {
                c.change_id = existing.change_id.clone();
            } else if !existing.change_id.is_empty() && c.change_id != existing.change_id {
                return Err(CpError::invalid(format!(
                    "conflicting change_id/number identity for change #{}: existing {:?}, incoming {:?}",
                    existing.number, existing.change_id, c.change_id
                )));
            } else if c.change_id != existing.change_id && self.cid_in_use(&c.change_id, Some(i)) {
                return Err(CpError::invalid(format!(
                    "change_id {:?} is already in use by another change",
                    c.change_id
                )));
            }
            let mut stored = c.clone();
            compact_archived_change(&mut stored);
            if stored == existing {
                return Ok((c, None, "change.updated", was_active));
            }
            if !stored.change_id.is_empty() {
                self.overlay_by_cid.insert(stored.change_id.clone(), i);
            }
            self.modified.insert(i, stored.clone());
            return Ok((c, Some(stored), "change.updated", was_active));
        }
        if c.number <= 0 {
            c.number = self.next_change_number;
            self.next_change_number += 1;
        } else if c.number >= self.next_change_number {
            self.next_change_number = c.number + 1;
        }
        if c.change_id.is_empty() {
            loop {
                let candidate = format!("chg-{}", c.number);
                if !self.cid_in_use(&candidate, None) {
                    c.change_id = candidate;
                    break;
                }
                if c.number == i64::MAX {
                    return Err(CpError::invalid("unable to allocate a unique change_id"));
                }
                c.number += 1;
                if c.number >= self.next_change_number {
                    self.next_change_number = c.number.saturating_add(1);
                }
            }
        } else if self.cid_in_use(&c.change_id, None) {
            return Err(CpError::invalid(format!(
                "change_id {:?} is already in use by another change",
                c.change_id
            )));
        }
        let mut stored = c.clone();
        compact_archived_change(&mut stored);
        let idx = self.total_len();
        self.by_num.insert(stored.number, idx);
        if !stored.change_id.is_empty() {
            self.overlay_by_cid.insert(stored.change_id.clone(), idx);
        }
        self.appended.push(stored.clone());
        Ok((c, Some(stored), "change.created", false))
    }
}

type BatchEvents = Vec<(&'static str, serde_json::Value)>;

fn plan_sync_changes_batch(
    st: &RepoState,
    upserts: Vec<Change>,
    close_gh_pr_nums: Option<&HashSet<i64>>,
    evicted_gh_pr_nums: Option<&HashSet<i64>>,
) -> CpResult<(WalDecision, BatchEvents)> {
    let now = timex::now();
    let mut overlay = BatchOverlay::new(st);
    let mut events: BatchEvents = Vec::new();
    let mut archived_for_leases: Vec<Change> = Vec::new();
    let mut wal_upserts: Vec<Change> = Vec::new();
    for c in upserts {
        let (saved, changed_stored, event_kind, was_active) = overlay.plan_upsert(c, &now)?;
        if let Some(stored) = changed_stored {
            wal_upserts.push(stored);
            events.push((event_kind, serde_json::to_value(&saved)?));
            if was_active
                && matches!(
                    saved.state,
                    ChangeStateKind::Closed | ChangeStateKind::Merged
                )
            {
                archived_for_leases.push(saved);
            }
        }
    }
    let mut wal_closed_prs: Vec<i64> = Vec::new();
    let mut wal_evicted_prs: Vec<i64> = Vec::new();
    if close_gh_pr_nums.is_some() || evicted_gh_pr_nums.is_some() {
        for idx in 0..overlay.total_len() {
            let existing = overlay.get(idx);
            if existing.state != ChangeStateKind::Open || !existing.change_id.starts_with("gh-pr-")
            {
                continue;
            }
            let Some(pr_num) = gh_pr_number(&existing.change_id) else {
                continue;
            };
            if evicted_gh_pr_nums.is_some_and(|s| s.contains(&pr_num)) {
                archived_for_leases.push(existing.clone());
                wal_evicted_prs.push(pr_num);
            } else if close_gh_pr_nums.is_some_and(|s| s.contains(&pr_num)) {
                let mut closed = existing.clone();
                closed.state = ChangeStateKind::Closed;
                closed.updated_at = now.clone();
                events.push(("change.updated", serde_json::to_value(&closed)?));
                archived_for_leases.push(closed);
                wal_closed_prs.push(pr_num);
            }
        }
    }
    let mut released_lease_ids: Vec<String> = Vec::new();
    let mut seen_lease_ids: HashSet<String> = HashSet::new();
    for archived in &archived_for_leases {
        for lease in &st.leases {
            if !seen_lease_ids.contains(&lease.id) && lease_matches_change(lease, archived, &now) {
                seen_lease_ids.insert(lease.id.clone());
                released_lease_ids.push(lease.id.clone());
                events.push(("lease.released", serde_json::to_value(lease)?));
            }
        }
    }
    if wal_upserts.is_empty()
        && wal_closed_prs.is_empty()
        && wal_evicted_prs.is_empty()
        && released_lease_ids.is_empty()
    {
        return Ok((WalDecision::Noop {}, Vec::new()));
    }
    let closed_at = if wal_closed_prs.is_empty() {
        graft_core::model::Timestamp::default()
    } else {
        now
    };
    Ok((
        WalDecision::Append {
            op: RepoWalOp::SyncChangesBatch {
                next_change_number: overlay.next_change_number,
                upserts: wal_upserts,
                close_gh_pr_nums: wal_closed_prs,
                evicted_gh_pr_nums: wal_evicted_prs,
                closed_at,
                released_lease_ids,
            },
        },
        events,
    ))
}

/// Extract the GitHub PR number embedded in a `gh-pr-<n>` change id.
fn gh_pr_number(change_id: &str) -> Option<i64> {
    change_id.strip_prefix("gh-pr-")?.parse::<i64>().ok()
}

fn find_matching_change_idx(changes: &[Change], c: &Change) -> Option<usize> {
    // Prefer the authoritative server-assigned number; a caller-supplied
    // change_id must never redirect an update onto a different change.
    if c.number > 0
        && let Some(i) = changes.iter().position(|e| e.number == c.number)
    {
        return Some(i);
    }
    if !c.change_id.is_empty()
        && let Some(i) = changes.iter().position(|e| e.change_id == c.change_id)
    {
        return Some(i);
    }
    if c.number == 0 && c.change_id.is_empty() && !c.source_ref.is_empty() {
        return changes.iter().position(|e| {
            e.source_ref == c.source_ref
                && matches!(e.state, ChangeStateKind::Open | ChangeStateKind::Queued)
        });
    }
    None
}

fn classify_reconciled_drift(
    change: Option<&Change>,
    alerted_head_oid: &str,
    snap_base_oid: &str,
    attestations: &[Attestation],
) -> (DriftOutcome, String) {
    let Some(c) = change else {
        return (DriftOutcome::ClosedOrMergedLegacy {}, String::new());
    };
    let resolved_head = c.head_oid.clone();
    let kind = match c.state {
        ChangeStateKind::Open | ChangeStateKind::Queued => DriftOutcome::ConflictResolved {},
        ChangeStateKind::Closed => DriftOutcome::ClosedWithoutMerge {},
        ChangeStateKind::Merged => {
            let has_failure = attestations.iter().any(|a| {
                a.verdict == AttestationVerdictKind::Fail
                    && ((!resolved_head.is_empty() && a.head_oid == resolved_head)
                        || (!snap_base_oid.is_empty() && a.head_oid == snap_base_oid))
            });
            if has_failure {
                DriftOutcome::MainRegressionConfirmed {}
            } else if alerted_head_oid.is_empty() || resolved_head.is_empty() {
                // Pre-#37 active alerts (or unknown head OIDs) cannot prove
                // whether the PR was revised before merging; never fabricate a
                // false positive.
                DriftOutcome::ClosedOrMergedLegacy {}
            } else if alerted_head_oid != resolved_head {
                DriftOutcome::MergedAfterFix {}
            } else {
                DriftOutcome::MergedUnchanged {}
            }
        }
    };
    (kind, resolved_head)
}

fn apply_shadow_snapshot_locked(
    st: &mut RepoState,
    snap: ShadowSnapshot,
    active_alerts: &BTreeMap<i64, Vec<String>>,
    evicted_open_prs: &HashSet<i64>,
) {
    let changes_by_num: HashMap<i64, &Change> = st.changes.iter().map(|c| (c.number, c)).collect();

    let prev_keys: Vec<i64> = st.alerted_pr_notes.keys().copied().collect();
    for pr_num in prev_keys {
        if active_alerts.contains_key(&pr_num) {
            continue;
        }
        if evicted_open_prs.contains(&pr_num) {
            st.alerted_pr_notes.remove(&pr_num);
            st.alerted_pr_heads.remove(&pr_num);
            continue;
        }
        let mut prev_alerts = st.alerted_pr_notes.remove(&pr_num).unwrap_or_default();
        bound_alerts(&mut prev_alerts);
        let alerted_head_oid = st.alerted_pr_heads.remove(&pr_num).unwrap_or_default();
        let (outcome_kind, resolved_head_oid) = classify_reconciled_drift(
            changes_by_num.get(&pr_num).copied(),
            &alerted_head_oid,
            &snap.base_oid,
            &st.attestations,
        );
        st.drift_ledger.push(DriftHitRecord {
            observed_at: snap.synced_at.clone(),
            pr_number: pr_num,
            base_oid: snap.base_oid.clone(),
            previous_alerts: prev_alerts,
            outcome: outcome_kind.as_wire_str().to_string(),
            outcome_kind: Some(outcome_kind),
            alerted_head_oid,
            resolved_head_oid,
        });
    }
    for (pr_num, notes) in active_alerts {
        let mut bounded = notes.clone();
        bound_alerts(&mut bounded);
        st.alerted_pr_notes.insert(*pr_num, bounded);
        st.alerted_pr_heads.entry(*pr_num).or_insert_with(|| {
            changes_by_num
                .get(pr_num)
                .map(|c| c.head_oid.clone())
                .unwrap_or_default()
        });
    }
    st.alerted_pr_heads
        .retain(|pr_num, _| st.alerted_pr_notes.contains_key(pr_num));

    st.shadow_history.push(snap);
    if st.shadow_history.len() > 500 {
        let drain = st.shadow_history.len() - 500;
        st.shadow_history.drain(0..drain);
    }
    if st.drift_ledger.len() > 500 {
        let drain = st.drift_ledger.len() - 500;
        st.drift_ledger.drain(0..drain);
    }
}

/// Copy every `Some` field of `patch` onto `candidate`. Identity fields are
/// intentionally not applied here (the caller validates them against the URL).
fn apply_repo_patch(candidate: &mut RepoConfig, patch: &RepoPatch) -> CpResult<()> {
    if let Some(desc) = &patch.description {
        candidate.description = desc.trim().chars().take(240).collect();
    }
    if let Some(branch) = &patch.default_branch {
        candidate.default_branch = branch.trim().to_owned();
    }
    if let Some(mode) = patch.mode {
        candidate.mode = mode;
    }
    if let Some(upstream) = &patch.upstream_url {
        candidate.upstream_url = upstream.trim().to_owned();
    }
    if let Some(bundle) = &patch.bundle_uri {
        candidate.bundle_uri = bundle.trim().to_owned();
    }
    if let Some(access) = patch.bundle_access {
        candidate.bundle_access = access;
    }
    if let Some(secret) = &patch.github_webhook_secret {
        candidate.github_webhook_secret = secret.trim().to_owned();
    }
    if let Some(github_repo) = &patch.github_repo {
        let trimmed = github_repo.trim();
        if !trimmed.is_empty() && !graft_core::model::is_valid_github_repo_slug(trimmed) {
            return Err(CpError::Invalid(
                "github_repo must be a valid owner/repo slug ([A-Za-z0-9._-] segments, no '..')"
                    .to_string(),
            ));
        }
        candidate.github_repo = trimmed.to_owned();
    }
    if let Some(prefixes) = &patch.hide_ref_prefixes {
        candidate.hide_ref_prefixes = prefixes.clone();
    }
    if let Some(paths) = &patch.hotspot_paths {
        candidate.hotspot_paths = paths.clone();
    }
    if let Some(checks) = &patch.required_checks {
        candidate.required_checks = checks
            .iter()
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty())
            .collect();
    }
    if let Some(globs) = &patch.scan_exclude_globs {
        let mut normalized: Vec<String> = Vec::with_capacity(globs.len());
        for raw in globs {
            if raw.contains('\0') || raw.contains('\r') || raw.contains('\n') {
                return Err(CpError::Invalid(
                    "scan_exclude_globs entries must not contain NUL, CR, or LF characters"
                        .to_string(),
                ));
            }
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                normalized.push(trimmed.to_owned());
            }
        }
        normalized.sort();
        normalized.dedup();
        candidate.scan_exclude_globs = normalized;
    }
    if let Some(reject) = patch.reject_ai_trailer {
        candidate.reject_ai_trailer = reject;
    }
    if let Some(enforcement) = patch.lease_enforcement {
        candidate.lease_enforcement = enforcement;
    }
    if let Some(node) = &patch.data_plane_node_id {
        candidate.data_plane_node_id = node.trim().to_owned();
    }
    if let Some(retention) = patch.closed_change_retention_seconds {
        candidate.closed_change_retention_seconds = retention;
    }
    Ok(())
}

fn repo_key(owner: &str, name: &str) -> String {
    format!("{owner}/{name}")
}

fn expiry(ttl: Duration) -> graft_core::model::Timestamp {
    let future = std::time::SystemTime::now() + ttl;
    let secs = future
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    graft_core::model::Timestamp::from_unix_seconds(secs as i64)
}

fn latest_attestation_locked(
    all: &[Attestation],
    head_oid: &str,
    check_id: &str,
) -> Option<Attestation> {
    let mut best: Option<Attestation> = None;
    for a in all {
        if a.head_oid != head_oid || a.check_id != check_id {
            continue;
        }
        let replace = match &best {
            None => true,
            // Later-write wins on equal timestamps so a newer Fail always
            // supersedes an equal-timestamp older Pass.
            Some(b) => timex::cmp(&a.recorded_at, &b.recorded_at) != std::cmp::Ordering::Less,
        };
        if replace {
            best = Some(a.clone());
        }
    }
    best
}

/// Canonicalize an issue scope by trimming whitespace and any leading `#`
/// prefix. Returns `None` for empty scopes so they can never collide.
fn normalize_issue_scope(raw: &str) -> Option<String> {
    let normalized = raw
        .trim()
        .trim_start_matches(|c: char| c == '#' || c.is_whitespace())
        .trim();
    (!normalized.is_empty()).then(|| normalized.to_string())
}

fn scopes_overlap(k1: LeaseScopeKind, v1: &str, k2: LeaseScopeKind, v2: &str) -> bool {
    if k1 != k2 {
        return false;
    }
    if k1 == LeaseScopeKind::Issue {
        return match (normalize_issue_scope(v1), normalize_issue_scope(v2)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
    }
    // Segment-boundary overlap (#31): `api` must not collide with `apiclient`.
    path_prefix_overlaps(v1, v2)
}

/// Whether an active lease should be auto-released when `change` lands/closes.
/// The holder must be the change author; issue leases match the bare or `#`
/// prefixed number, path leases use the boundary-safe overlap helper.
fn lease_matches_change(
    lease: &Lease,
    change: &Change,
    now: &graft_core::model::Timestamp,
) -> bool {
    if !timex::after(&lease.expires_at, now) {
        return false;
    }
    if !same_holder(&lease.holder, &change.author) {
        return false;
    }
    match lease.scope_kind {
        LeaseScopeKind::Issue => {
            let Some(scope) = normalize_issue_scope(&lease.scope_value) else {
                return false;
            };
            if scope == change.number.to_string() {
                return true;
            }
            normalize_issue_scope(&change.claim_issue).is_some_and(|claim| scope == claim)
        }
        LeaseScopeKind::PathPrefix => change
            .touched_paths
            .iter()
            .any(|p| path_prefix_overlaps(&lease.scope_value, p)),
    }
}

trait WalSink {
    fn current_len(&mut self) -> std::io::Result<u64>;
    fn write_line(&mut self, line: &[u8]) -> std::io::Result<()>;
    fn truncate_to(&mut self, len: u64) -> std::io::Result<()>;
    fn sync(&mut self) -> std::io::Result<()>;
}

struct FileWalSink<'a> {
    file: &'a mut fs::File,
}

impl WalSink for FileWalSink<'_> {
    fn current_len(&mut self) -> std::io::Result<u64> {
        self.file.metadata().map(|m| m.len())
    }

    fn write_line(&mut self, line: &[u8]) -> std::io::Result<()> {
        self.file.write_all(line)
    }

    fn truncate_to(&mut self, len: u64) -> std::io::Result<()> {
        self.file.set_len(len)
    }

    fn sync(&mut self) -> std::io::Result<()> {
        self.file.sync_all()
    }
}

/// Append one WAL line and fsync it; on any write/sync failure, best-effort
/// truncate the file back to its pre-write length so a partial record can
/// never remain at the tail.
fn append_wal_line<S: WalSink>(sink: &mut S, line: &[u8]) -> std::io::Result<()> {
    let pre_len = sink.current_len()?;
    let res = sink.write_line(line).and_then(|()| sink.sync());
    if let Err(e) = res {
        let _ = sink.truncate_to(pre_len);
        let _ = sink.sync();
        return Err(e);
    }
    Ok(())
}

pub(crate) fn same_holder(a: &Principal, b: &Principal) -> bool {
    if a.login != b.login {
        return false;
    }
    if !a.agent_id.is_empty() || !b.agent_id.is_empty() {
        // Matches Go: when either side names an agent, agent id + session id
        // must agree (machine id is intentionally not part of the equality).
        return a.agent_id == b.agent_id && a.session_id == b.session_id;
    }
    true
}

fn push_bounded<T>(vec: &mut Vec<T>, item: T, max_len: usize) {
    vec.push(item);
    bound_tail(vec, max_len);
}

fn apply_wal_op(st: &mut RepoState, op: RepoWalOp) -> CpResult<()> {
    match op {
        RepoWalOp::UpsertChange {
            next_change_number,
            change,
        } => {
            apply_change_upsert_locked(st, *change)?;
            st.next_change_number = st.next_change_number.max(next_change_number);
        }
        RepoWalOp::ClaimLease {
            lease,
            prune_before,
        } => {
            if !prune_before.is_zero() {
                st.leases
                    .retain(|l| timex::after(&l.expires_at, &prune_before));
            }
            if let Some(existing) = st.leases.iter_mut().find(|l| l.id == lease.id) {
                *existing = lease;
            } else {
                st.leases.push(lease);
            }
        }
        RepoWalOp::RenewLease {
            lease_id,
            expires_at,
        } => {
            if let Some(existing) = st.leases.iter_mut().find(|l| l.id == lease_id) {
                existing.expires_at = expires_at;
            }
        }
        RepoWalOp::ReleaseLease { lease_id } => {
            if let Some(pos) = st.leases.iter().position(|l| l.id == lease_id) {
                st.leases.remove(pos);
            }
        }
        RepoWalOp::AddAttestation { attestation } => {
            push_bounded(&mut st.attestations, attestation, MAX_ATTESTATIONS_PER_REPO);
        }
        RepoWalOp::UpdateAttestation { attestation } => {
            if let Some(pos) = st
                .attestations
                .iter()
                .rposition(|a| a.id == attestation.id && a.head_oid == attestation.head_oid)
            {
                st.attestations[pos] = attestation;
            }
        }
        RepoWalOp::AddReview { review } => {
            push_bounded(&mut st.reviews, review, MAX_REVIEWS_PER_REPO);
        }
        RepoWalOp::AddComment { comment } => {
            push_bounded(&mut st.comments, comment, MAX_COMMENTS_PER_REPO);
        }
        RepoWalOp::AddArtifact { artifact } => {
            push_bounded(&mut st.artifacts, artifact, MAX_ARTIFACTS_PER_REPO);
        }
        RepoWalOp::AddApproval { approval } => {
            prune_approvals(&mut st.approvals);
            push_bounded(&mut st.approvals, approval, MAX_APPROVALS_PER_REPO);
        }
        RepoWalOp::RecordSpawnTaskEpoch {
            task_slug,
            epoch,
            bundle_sha256,
        } => {
            if epoch > st.spawn_task_epochs.get(&task_slug).copied().unwrap_or(0) {
                st.spawn_task_epochs.insert(task_slug.clone(), epoch);
            }
            if !bundle_sha256.is_empty() {
                st.spawn_task_bundle_hashes
                    .insert(task_slug.clone(), bundle_sha256);
            }
            if st.spawn_task_epochs.len() > MAX_SPAWN_TASK_EPOCHS_PER_REPO {
                let _ =
                    prune_spawn_task_epochs(st, MAX_SPAWN_TASK_EPOCHS_PER_REPO, Some(&task_slug));
            }
        }
        RepoWalOp::SyncChangesBatch {
            next_change_number,
            upserts,
            close_gh_pr_nums,
            evicted_gh_pr_nums,
            closed_at,
            released_lease_ids,
        } => {
            for c in upserts {
                apply_change_upsert_locked(st, c)?;
            }
            st.next_change_number = st.next_change_number.max(next_change_number);
            if !close_gh_pr_nums.is_empty() || !evicted_gh_pr_nums.is_empty() {
                let close_set: HashSet<i64> = close_gh_pr_nums.into_iter().collect();
                let evict_set: HashSet<i64> = evicted_gh_pr_nums.into_iter().collect();
                let mut evicted_indices: Vec<usize> = Vec::new();
                for (idx, existing) in st.changes.iter_mut().enumerate() {
                    if existing.state != ChangeStateKind::Open
                        || !existing.change_id.starts_with("gh-pr-")
                    {
                        continue;
                    }
                    let Some(pr_num) = gh_pr_number(&existing.change_id) else {
                        continue;
                    };
                    if evict_set.contains(&pr_num) {
                        evicted_indices.push(idx);
                    } else if close_set.contains(&pr_num) {
                        existing.state = ChangeStateKind::Closed;
                        existing.updated_at = closed_at.clone();
                        compact_archived_change(existing);
                    }
                }
                for idx in evicted_indices.into_iter().rev() {
                    st.changes.remove(idx);
                }
            }
            if !released_lease_ids.is_empty() {
                let rel: HashSet<&str> = released_lease_ids.iter().map(String::as_str).collect();
                st.leases.retain(|l| !rel.contains(l.id.as_str()));
            }
        }
        RepoWalOp::UpdateShadow { status } => {
            st.shadow = Some(*status);
        }
        RepoWalOp::FinalizeShadowSync {
            status,
            snap,
            active_alerts,
            evicted_open_prs,
            drained_metrics,
        } => {
            add_metrics(&mut st.metrics, &drained_metrics);
            st.shadow = Some(*status);
            let alerts_map: BTreeMap<i64, Vec<String>> = active_alerts.into_iter().collect();
            let evicted_set: HashSet<i64> = evicted_open_prs.into_iter().collect();
            apply_shadow_snapshot_locked(st, snap, &alerts_map, &evicted_set);
            st.metrics.shadow_sync_ok += 1;
        }
    }
    Ok(())
}

fn parse_wal_record(trimmed: &str, jp: &Path) -> CpResult<RepoWalRecord> {
    if let Ok(rec) = serde_json::from_str::<RepoWalRecord>(trimmed) {
        if rec.v != WAL_FORMAT_VERSION {
            return Err(CpError::Corrupt(format!(
                "unsupported WAL version {} in {}",
                rec.v,
                jp.display()
            )));
        }
        return Ok(rec);
    }
    let legacy = serde_json::from_str::<ChangeWalEntry>(trimmed)
        .map_err(|e| CpError::Corrupt(format!("corrupt WAL record in {}: {e}", jp.display())))?;
    Ok(RepoWalRecord {
        v: WAL_FORMAT_VERSION,
        r#gen: legacy.r#gen,
        op: RepoWalOp::UpsertChange {
            next_change_number: legacy.next_change_number,
            change: Box::new(legacy.change),
        },
    })
}

fn replay_change_wal(jp: &Path, st: &mut RepoState) -> CpResult<usize> {
    let Ok(file) = fs::OpenOptions::new().read(true).write(true).open(jp) else {
        return Ok(0);
    };
    let mut replayed = 0usize;
    let mut valid_offset: u64 = 0;
    let mut consumed_offset: u64 = 0;
    let mut partial_tail = false;
    {
        let mut reader = BufReader::new(&file);
        let mut buf: Vec<u8> = Vec::new();
        loop {
            buf.clear();
            let n = std::io::BufRead::read_until(&mut reader, b'\n', &mut buf).map_err(|e| {
                CpError::Corrupt(format!("failed reading WAL {}: {e}", jp.display()))
            })?;
            if n == 0 {
                break;
            }
            consumed_offset = consumed_offset.saturating_add(n as u64);
            // A non-newline-terminated trailing line is a crash-truncated
            // partial write and is safely discarded. A complete
            // (newline-terminated) invalid UTF-8 or malformed JSON record is
            // real corruption: fail closed instead of discarding it and any
            // fsynced records that follow.
            if !buf.ends_with(b"\n") {
                partial_tail = true;
                break;
            }
            let line = std::str::from_utf8(&buf).map_err(|e| {
                CpError::Corrupt(format!("corrupt UTF-8 WAL record in {}: {e}", jp.display()))
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                valid_offset = consumed_offset;
                continue;
            }
            let rec = parse_wal_record(trimmed, jp)?;
            valid_offset = consumed_offset;
            if rec.r#gen != st.journal_gen {
                continue;
            }
            apply_wal_op(st, rec.op).map_err(|e| {
                CpError::Corrupt(format!("corrupt WAL record in {}: {e}", jp.display()))
            })?;
            replayed += 1;
        }
    }
    if partial_tail {
        let file_len = fs::metadata(jp).map(|m| m.len()).unwrap_or(valid_offset);
        if file_len > valid_offset
            && let Ok(f) = fs::OpenOptions::new().write(true).open(jp)
            && f.set_len(valid_offset).is_ok()
        {
            let _ = f.sync_all();
        }
    }
    Ok(replayed)
}

fn load_all(
    base: &Path,
    runtime_base: &Path,
) -> CpResult<(HashMap<String, RepoState>, HashMap<String, usize>)> {
    let mut repos = HashMap::new();
    let mut journal_counts = HashMap::new();
    let owners = match fs::read_dir(base) {
        Ok(it) => it,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((repos, journal_counts)),
        Err(e) => return Err(e.into()),
    };
    for owner_entry in owners {
        let owner_entry = owner_entry?;
        if !owner_entry.file_type()?.is_dir() {
            continue;
        }
        let owner_dir = owner_entry.path();
        let owner_name = owner_entry.file_name();
        let files = match fs::read_dir(&owner_dir) {
            Ok(it) => it,
            Err(_) => continue,
        };
        for f in files {
            let f = f?;
            if !f.file_type()?.is_file() {
                continue;
            }
            let name = f.file_name();
            let name = name.to_string_lossy();
            if !name.ends_with(".json") {
                continue;
            }
            let sp = f.path();
            // Fast path: stream directly into `RepoState` without building a
            // giant `serde_json::Value` DOM (~5x lower startup peak heap).
            // Fall back to `Value` + `normalize_go_json` only for legacy Go
            // state files that use null slices or empty enum tags.
            let direct = fs::File::open(&sp).ok().and_then(|file| {
                let reader = BufReader::with_capacity(64 * 1024, file);
                serde_json::from_reader::<_, RepoState>(reader).ok()
            });
            let mut st: RepoState = match direct {
                Some(s) => s,
                None => {
                    let raw = fs::read(&sp)?;
                    let mut value: serde_json::Value =
                        serde_json::from_slice(&raw).map_err(|e| {
                            CpError::Corrupt(format!("corrupt state {}: {e}", sp.display()))
                        })?;
                    normalize_go_json(&mut value);
                    serde_json::from_value(value).map_err(|e| {
                        CpError::Corrupt(format!("corrupt state {}: {e}", sp.display()))
                    })?
                }
            };
            if st.next_change_number <= 0 {
                st.next_change_number = 1;
            }
            let stem = name.strip_suffix(".json").unwrap_or(name.as_ref());
            let jp = owner_dir.join(format!("{stem}.changes.jsonl"));
            let replayed = if jp.is_file() {
                replay_change_wal(&jp, &mut st)?
            } else {
                0
            };
            // Overlay crash-durable runtime sidecar (monotonic counters + peer
            // status + monotonic ref_epoch) if present in `cp-runtime/<owner>/<name>.json`.
            // Fail closed on corrupt/unreadable sidecars so `ref_epoch` can never
            // regress; only a missing sidecar (`NotFound`) is skipped.
            let rp = runtime_base.join(&owner_name).join(f.file_name());
            match fs::read(&rp) {
                Ok(rraw) => {
                    let sidecar = serde_json::from_slice::<RuntimeSidecar>(&rraw).map_err(|e| {
                        CpError::Corrupt(format!("corrupt runtime sidecar {}: {e}", rp.display()))
                    })?;
                    merge_monotonic_metrics(&mut st.metrics, &sidecar.metrics);
                    if let Some(sc_peer) = sidecar.peer.as_ref() {
                        let newer = st.peer.as_ref().is_none_or(|cur| {
                            timex::after(&sc_peer.last_sync_at, &cur.last_sync_at)
                        });
                        if newer {
                            st.peer = Some(sc_peer.clone());
                        }
                    }
                    st.ref_epoch = st.ref_epoch.max(sidecar.ref_epoch);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(CpError::Corrupt(format!(
                        "unreadable runtime sidecar {}: {e}",
                        rp.display()
                    )));
                }
            }
            compact_repo_state(&mut st);
            let key = st.config.full_name();
            if replayed > 0 {
                journal_counts.insert(key.clone(), replayed);
            }
            repos.insert(key, st);
        }
    }
    Ok((repos, journal_counts))
}

fn add_metrics(dst: &mut RepoMetrics, delta: &RepoMetrics) {
    dst.git_fetches = dst.git_fetches.saturating_add(delta.git_fetches);
    dst.git_pushes = dst.git_pushes.saturating_add(delta.git_pushes);
    dst.changes_queued = dst.changes_queued.saturating_add(delta.changes_queued);
    dst.lands_ok = dst.lands_ok.saturating_add(delta.lands_ok);
    dst.lands_failed = dst.lands_failed.saturating_add(delta.lands_failed);
    dst.train_executes = dst.train_executes.saturating_add(delta.train_executes);
    dst.peer_reconcile_ok = dst
        .peer_reconcile_ok
        .saturating_add(delta.peer_reconcile_ok);
    dst.peer_reconcile_failed = dst
        .peer_reconcile_failed
        .saturating_add(delta.peer_reconcile_failed);
    dst.peer_pushes = dst.peer_pushes.saturating_add(delta.peer_pushes);
    dst.peer_fast_forwards = dst
        .peer_fast_forwards
        .saturating_add(delta.peer_fast_forwards);
    dst.peer_diverged = dst.peer_diverged.saturating_add(delta.peer_diverged);
    dst.shadow_sync_ok = dst.shadow_sync_ok.saturating_add(delta.shadow_sync_ok);
    dst.shadow_sync_failed = dst
        .shadow_sync_failed
        .saturating_add(delta.shadow_sync_failed);
    dst.quarantine_rejected = dst
        .quarantine_rejected
        .saturating_add(delta.quarantine_rejected);
    dst.staging_cleanup_failed = dst
        .staging_cleanup_failed
        .saturating_add(delta.staging_cleanup_failed);
    dst.bundle_budget_skipped = dst
        .bundle_budget_skipped
        .saturating_add(delta.bundle_budget_skipped);
    dst.bundle_bytes_reclaimed = dst
        .bundle_bytes_reclaimed
        .saturating_add(delta.bundle_bytes_reclaimed);
}

fn merge_monotonic_metrics(dst: &mut RepoMetrics, sidecar: &RepoMetrics) {
    dst.git_fetches = dst.git_fetches.max(sidecar.git_fetches);
    dst.git_pushes = dst.git_pushes.max(sidecar.git_pushes);
    dst.changes_queued = dst.changes_queued.max(sidecar.changes_queued);
    dst.lands_ok = dst.lands_ok.max(sidecar.lands_ok);
    dst.lands_failed = dst.lands_failed.max(sidecar.lands_failed);
    dst.train_executes = dst.train_executes.max(sidecar.train_executes);
    dst.peer_reconcile_ok = dst.peer_reconcile_ok.max(sidecar.peer_reconcile_ok);
    dst.peer_reconcile_failed = dst.peer_reconcile_failed.max(sidecar.peer_reconcile_failed);
    dst.peer_pushes = dst.peer_pushes.max(sidecar.peer_pushes);
    dst.peer_fast_forwards = dst.peer_fast_forwards.max(sidecar.peer_fast_forwards);
    dst.peer_diverged = dst.peer_diverged.max(sidecar.peer_diverged);
    dst.shadow_sync_ok = dst.shadow_sync_ok.max(sidecar.shadow_sync_ok);
    dst.shadow_sync_failed = dst.shadow_sync_failed.max(sidecar.shadow_sync_failed);
    dst.quarantine_rejected = dst.quarantine_rejected.max(sidecar.quarantine_rejected);
    dst.staging_cleanup_failed = dst
        .staging_cleanup_failed
        .max(sidecar.staging_cleanup_failed);
    dst.bundle_budget_skipped = dst.bundle_budget_skipped.max(sidecar.bundle_budget_skipped);
    dst.bundle_bytes_reclaimed = dst
        .bundle_bytes_reclaimed
        .max(sidecar.bundle_bytes_reclaimed);
}

#[cfg(test)]
impl Store {
    /// Append a bounded snapshot and reconcile the drift-prediction ledger.
    pub fn record_shadow_snapshot(
        &self,
        owner: &str,
        name: &str,
        snap: ShadowSnapshot,
        active_alerts: &BTreeMap<i64, Vec<String>>,
    ) -> CpResult<()> {
        let key = repo_key(owner, name);
        self.commit_repo_mutation(&key, |st| {
            apply_shadow_snapshot_locked(st, snap, active_alerts, &HashSet::new());
            Ok(((), true, Vec::new()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let mut p = std::env::temp_dir();
        let n = timex::unix_nanos();
        p.push(format!("graft-cp-store-{}-{n}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn create_and_get_repo_roundtrip() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        let cfg = RepoConfig::new("nwverse", "x", None);
        let created = store.create_repo(cfg).unwrap();
        assert_eq!(created.full_name(), "nwverse/x");
        let got = store.get_repo("nwverse", "x").unwrap();
        assert_eq!(got.default_branch, "main");
        assert!(store.get_repo("nwverse", "missing").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn change_numbering_and_upsert_match() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        store.create_repo(RepoConfig::new("o", "r", None)).unwrap();
        let c = Change {
            number: 0,
            change_id: String::new(),
            title: "t".into(),
            source_ref: "refs/heads/a".into(),
            target_branch: String::new(),
            base_oid: String::new(),
            head_oid: "h".into(),
            state: ChangeStateKind::Open,
            draft: false,
            author: Principal {
                kind: graft_core::model::PrincipalKind::Human,
                login: "a".into(),
                agent_id: String::new(),
                machine_id: String::new(),
                session_id: String::new(),
                role: None,
            },
            claim_issue: String::new(),
            touched_paths: vec![],
            deleted_paths: vec![],
            blast_modules: vec![],
            core_paths: vec![],
            hotspot_hits: vec![],
            protected_hits: vec![],
            mergeability: graft_core::model::Mergeability {
                kind: graft_core::model::MergeabilityKind::Unchecked,
                base_oid: String::new(),
                head_oid: String::new(),
                result_tree_oid: String::new(),
                conflict_paths: vec![],
                mechanical_only: false,
                reason: String::new(),
            },
            train_position: 0,
            speculative_tree_oid: String::new(),
            speculative_commit_oid: String::new(),
            train_evicted_head_oid: String::new(),
            merged_commit_oid: String::new(),
            upstream_url: String::new(),
            upstream_pr_number: 0,
            updated_at: graft_core::model::Timestamp::default(),
        };
        let saved = store.upsert_change("o", "r", c.clone()).unwrap();
        assert_eq!(saved.number, 1);
        assert_eq!(saved.change_id, "chg-1");
        // Same source ref open change matches and updates rather than inserts.
        let mut c2 = c;
        c2.title = "t2".into();
        let saved2 = store.upsert_change("o", "r", c2).unwrap();
        assert_eq!(saved2.number, 1);
        assert_eq!(store.list_changes("o", "r", None).unwrap().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn closed_change_compaction_drift_cap_runtime_sidecar_and_paging() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        store.create_repo(RepoConfig::new("o", "r", None)).unwrap();

        let make_change = |num: i64, state: ChangeStateKind, paths: Vec<String>| Change {
            number: num,
            change_id: format!("gh-pr-{num}"),
            title: format!("pr {num}"),
            source_ref: format!("refs/heads/p{num}"),
            target_branch: "main".into(),
            base_oid: "a".repeat(40),
            head_oid: "b".repeat(40),
            state,
            draft: false,
            author: Principal {
                kind: graft_core::model::PrincipalKind::Human,
                login: "dev".into(),
                agent_id: String::new(),
                machine_id: String::new(),
                session_id: String::new(),
                role: None,
            },
            claim_issue: String::new(),
            touched_paths: paths.clone(),
            deleted_paths: paths,
            blast_modules: vec!["mod".into()],
            core_paths: vec![],
            hotspot_hits: vec!["hot".into()],
            protected_hits: vec![],
            mergeability: graft_core::model::Mergeability {
                kind: graft_core::model::MergeabilityKind::Clean,
                base_oid: "a".repeat(40),
                head_oid: "b".repeat(40),
                result_tree_oid: "c".repeat(40),
                conflict_paths: vec![],
                mechanical_only: false,
                reason: String::new(),
            },
            train_position: 0,
            speculative_tree_oid: String::new(),
            speculative_commit_oid: String::new(),
            train_evicted_head_oid: String::new(),
            merged_commit_oid: String::new(),
            upstream_url: String::new(),
            upstream_pr_number: 0,
            updated_at: timex::now(),
        };

        // Open change retains paths; closed change compacts bulky arrays while
        // keeping its record and count intact.
        let open_paths: Vec<String> = (0..10).map(|i| format!("src/f{i}.rs")).collect();
        store
            .upsert_change(
                "o",
                "r",
                make_change(1, ChangeStateKind::Open, open_paths.clone()),
            )
            .unwrap();
        let closed_returned = store
            .upsert_change(
                "o",
                "r",
                make_change(2, ChangeStateKind::Closed, open_paths.clone()),
            )
            .unwrap();
        // Immediate caller still sees uncompacted paths for lease auto-release.
        assert_eq!(closed_returned.touched_paths.len(), 10);
        // Persisted/stored closed change is compacted.
        let stored_closed = store.get_change("o", "r", 2).unwrap();
        assert!(stored_closed.touched_paths.is_empty());
        assert!(stored_closed.deleted_paths.is_empty());
        assert!(stored_closed.hotspot_hits.is_empty());

        // Compact + paged listing strips paths from open changes too.
        let paged = store
            .list_changes_paged(
                "o",
                "r",
                ChangeListQuery {
                    state: None,
                    offset: 0,
                    limit: Some(1),
                    detail: ChangeDetailLevel::Compact {},
                },
            )
            .unwrap();
        assert_eq!(paged.len(), 1);
        assert_eq!(paged[0].number, 1);
        assert!(paged[0].touched_paths.is_empty());

        // Drift alerts are deduplicated and capped at MAX_DRIFT_ALERTS_PER_RECORD.
        let mut alerts = BTreeMap::new();
        alerts.insert(
            99,
            (0..50)
                .map(|i| format!("alert {}", i % 25))
                .collect::<Vec<_>>(),
        );
        let snap = ShadowSnapshot {
            synced_at: timex::now(),
            base_oid: "a".repeat(40),
            repo_disk_bytes: 0,
            hidden_ref_count: 0,
            open_pr_count: 1,
            conflict_pr_count: 0,
            overlap_pair_count: 0,
            hotspot_contention: 0,
            train_clean_count: 1,
            train_blocked_count: 0,
            etag_hit: false,
            pruned_pr_refs: 0,
            sync_duration_ms: 1,
            alerted_prs: vec![99],
        };
        store
            .record_shadow_snapshot("o", "r", snap.clone(), &alerts)
            .unwrap();
        store
            .record_shadow_snapshot("o", "r", snap, &BTreeMap::new())
            .unwrap();
        let rep = store.get_shadow_report("o", "r").unwrap();
        assert_eq!(rep.drift_ledger.len(), 1);
        assert_eq!(
            rep.drift_ledger[0].previous_alerts.len(),
            MAX_DRIFT_ALERTS_PER_RECORD
        );

        // Runtime sidecar persists metrics + peer status + ref_epoch across Store::open.
        store
            .bump_metrics("o", "r", |m| {
                m.git_fetches += 7;
                m.peer_reconcile_ok += 3;
            })
            .unwrap();
        let bumped_epoch = store.next_ref_epoch("o", "r").unwrap();
        assert_eq!(bumped_epoch, 2);
        assert_eq!(store.list_active_changes("o", "r").unwrap().len(), 1);

        // Superseding / closing stale peer-diverged changes leaves other open changes intact.
        let mut pdiv = make_change(3, ChangeStateKind::Open, vec!["a.rs".into()]);
        pdiv.change_id = "peer-diverged-abc123456789".into();
        pdiv.target_branch = "main".into();
        pdiv.author.login = "graft-peer".into();
        store.upsert_change("o", "r", pdiv).unwrap();
        assert_eq!(store.list_active_changes("o", "r").unwrap().len(), 2);
        let closed_n = store
            .close_stale_peer_diverged_changes("o", "r", "main", None, "resolved")
            .unwrap();
        assert_eq!(closed_n, 1);
        assert_eq!(store.list_active_changes("o", "r").unwrap().len(), 1);
        assert_eq!(
            store.get_change("o", "r", 3).unwrap().state,
            ChangeStateKind::Closed
        );

        let rows = store.metrics_rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].snapshot.open_changes, 1);
        assert_eq!(rows[0].snapshot.counters.git_fetches, 7);

        let reopened = Store::open(&dir).unwrap();
        let rows2 = reopened.metrics_rows();
        assert_eq!(rows2[0].snapshot.counters.git_fetches, 7);
        assert_eq!(rows2[0].snapshot.counters.peer_reconcile_ok, 3);
        assert_eq!(reopened.current_ref_epoch("o", "r").unwrap(), 2);
        assert_eq!(reopened.list_changes("o", "r", None).unwrap().len(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_persists_compacts_merged_and_ignores_stale_or_truncated_tail() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        store
            .create_repo(RepoConfig::new("o", "wal", None))
            .unwrap();

        let make_c = |state: ChangeStateKind, paths: Vec<String>| Change {
            number: 0,
            change_id: String::new(),
            title: "t".into(),
            author: Principal {
                kind: graft_core::model::PrincipalKind::Agent,
                login: "a".into(),
                agent_id: String::new(),
                machine_id: String::new(),
                session_id: String::new(),
                role: None,
            },
            claim_issue: String::new(),
            source_ref: String::new(),
            target_branch: "main".into(),
            base_oid: "0".repeat(40),
            head_oid: "1".repeat(40),
            state,
            draft: false,
            mergeability: graft_core::model::Mergeability {
                kind: graft_core::model::MergeabilityKind::Clean,
                base_oid: "0".repeat(40),
                head_oid: "1".repeat(40),
                result_tree_oid: "2".repeat(40),
                conflict_paths: Vec::new(),
                mechanical_only: false,
                reason: String::new(),
            },
            touched_paths: paths,
            deleted_paths: Vec::new(),
            blast_modules: vec!["core".into()],
            core_paths: Vec::new(),
            hotspot_hits: vec!["hot".into()],
            protected_hits: Vec::new(),
            train_position: 0,
            speculative_tree_oid: String::new(),
            speculative_commit_oid: String::new(),
            train_evicted_head_oid: String::new(),
            merged_commit_oid: String::new(),
            upstream_url: String::new(),
            upstream_pr_number: 0,
            updated_at: timex::now(),
        };

        // Merged changes compact on disk while keeping paths on immediate return.
        let merged_ret = store
            .upsert_change(
                "o",
                "wal",
                make_c(ChangeStateKind::Merged, vec!["src/a.rs".into()]),
            )
            .unwrap();
        assert_eq!(merged_ret.touched_paths.len(), 1);
        assert!(
            store
                .get_change("o", "wal", merged_ret.number)
                .unwrap()
                .touched_paths
                .is_empty()
        );
        let jp = dir.join("cp-state").join("o").join("wal.changes.jsonl");
        assert!(jp.is_file(), "upsert_change should write O(1) WAL file");

        // Append a stale-generation line and an incomplete crash-truncated line.
        let mut stale = make_c(ChangeStateKind::Open, vec!["stale.rs".into()]);
        stale.number = 999;
        stale.change_id = "chg-999".into();
        let stale_rec = ChangeWalEntry {
            r#gen: 999_999,
            next_change_number: 1000,
            change: stale,
        };
        let mut raw = fs::read(&jp).unwrap();
        raw.extend_from_slice(&serde_json::to_vec(&stale_rec).unwrap());
        raw.push(b'\n');
        raw.extend_from_slice(br#"{"gen":1,"next_change_number":50,"change":{"truncated"#);
        fs::write(&jp, raw).unwrap();

        let reopened = Store::open(&dir).unwrap();
        let list = reopened.list_changes("o", "wal", None).unwrap();
        assert_eq!(list.len(), 1);
        assert!(list[0].touched_paths.is_empty());

        // Reaching JOURNAL_COMPACT_THRESHOLD (1 replayed + 255 new) compacts WAL
        // back into the full JSON snapshot and deletes the WAL file.
        for _ in 0..(JOURNAL_COMPACT_THRESHOLD - 1) {
            reopened
                .upsert_change(
                    "o",
                    "wal",
                    make_c(ChangeStateKind::Open, vec!["src/x.rs".into()]),
                )
                .unwrap();
        }
        assert!(
            !jp.exists(),
            "WAL must be removed after automatic compaction"
        );
        let reopened2 = Store::open(&dir).unwrap();
        assert_eq!(
            reopened2.list_changes("o", "wal", None).unwrap().len(),
            JOURNAL_COMPACT_THRESHOLD
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_first_rollback_and_bounded_collections() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        store
            .create_repo(RepoConfig::new("o", "bound", None))
            .unwrap();

        // Bounded artifacts collection caps at MAX_ARTIFACTS_PER_REPO.
        for i in 0..(MAX_ARTIFACTS_PER_REPO + 5) {
            store
                .add_artifact(
                    "o",
                    "bound",
                    ArtifactMeta {
                        digest: format!("{i:064x}"),
                        filename: format!("f{i}.bin"),
                        content_type: "application/octet-stream".into(),
                        size_bytes: 1,
                        change_number: 0,
                        created_at: timex::now(),
                    },
                )
                .unwrap();
        }
        assert_eq!(
            store.list_artifacts("o", "bound").unwrap().len(),
            MAX_ARTIFACTS_PER_REPO
        );

        // Persist-first rollback: when the state directory is unwritable,
        // failed mutations must leave in-memory state unchanged and emit 0 SSE
        // events.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let owner_dir = dir.join("cp-state").join("o");
            let (rx, sub_id) = store.subscribe("o", "bound");
            let before_epoch = store.current_ref_epoch("o", "bound").unwrap();
            let before_leases = store.list_leases("o", "bound").unwrap().len();

            fs::set_permissions(&owner_dir, fs::Permissions::from_mode(0o500)).unwrap();
            let err_lease = store.claim_lease(
                "o",
                "bound",
                Lease {
                    id: String::new(),
                    scope_kind: LeaseScopeKind::Issue,
                    scope_value: "99".into(),
                    holder: Principal {
                        kind: graft_core::model::PrincipalKind::Agent,
                        login: "bot".into(),
                        agent_id: String::new(),
                        machine_id: String::new(),
                        session_id: String::new(),
                        role: None,
                    },
                    acquired_at: timex::now(),
                    expires_at: timex::now(),
                },
                Duration::from_secs(60),
            );
            let err_epoch = store.next_ref_epoch("o", "bound");
            fs::set_permissions(&owner_dir, fs::Permissions::from_mode(0o755)).unwrap();

            // Skip assertions only if running as root where 0o500 stays writable.
            if err_lease.is_err() {
                assert_eq!(
                    store.list_leases("o", "bound").unwrap().len(),
                    before_leases,
                    "failed claim_lease must not mutate RAM"
                );
                assert!(
                    rx.try_recv().is_err(),
                    "failed mutation must not emit SSE events"
                );
            }
            if err_epoch.is_err() {
                assert_eq!(
                    store.current_ref_epoch("o", "bound").unwrap(),
                    before_epoch,
                    "failed next_ref_epoch must not mutate RAM"
                );
            }
            store.unsubscribe("o", "bound", sub_id);
        }

        // D1 regression: runtime sidecar failure during finalize_shadow_sync
        // must NOT skip the RAM commit or lose updates on the next mutation.
        {
            let rt_dir = dir.join("cp-runtime");
            fs::create_dir_all(&rt_dir).unwrap();
            let blocker = rt_dir.join("o");
            if blocker.is_dir() {
                fs::remove_dir_all(&blocker).unwrap();
            }
            fs::write(&blocker, b"not-a-directory").unwrap();

            let mut status = store.get_shadow("o", "bound").unwrap();
            status.base_oid = "a".repeat(40);
            let snap = ShadowSnapshot {
                synced_at: timex::now(),
                base_oid: "a".repeat(40),
                open_pr_count: 1,
                conflict_pr_count: 0,
                overlap_pair_count: 0,
                hotspot_contention: 0,
                train_clean_count: 1,
                train_blocked_count: 0,
                repo_disk_bytes: 1024,
                hidden_ref_count: 0,
                pruned_pr_refs: 0,
                etag_hit: false,
                sync_duration_ms: 10,
                alerted_prs: Vec::new(),
            };
            store
                .finalize_shadow_sync(
                    "o",
                    "bound",
                    status,
                    snap.clone(),
                    &BTreeMap::new(),
                    &HashSet::new(),
                )
                .unwrap();
            // Subsequent mutation must preserve the finalized shadow + counter.
            store
                .record_shadow_snapshot("o", "bound", snap, &BTreeMap::new())
                .unwrap();
            assert!(store.stored_shadow("o", "bound").unwrap().is_some());
            assert_eq!(
                store.metrics_rows()[0].snapshot.counters.shadow_sync_ok,
                1,
                "shadow_sync_ok must not regress after subsequent mutation"
            );
            let _ = fs::remove_file(&blocker);
            let reopened = Store::open(&dir).unwrap();
            assert!(reopened.stored_shadow("o", "bound").unwrap().is_some());
            assert_eq!(
                reopened.metrics_rows()[0].snapshot.counters.shadow_sync_ok,
                1
            );
        }

        // D2 regression: lease TTL is clamped to MAX_LEASE_TTL_SECS.
        {
            let holder = Principal {
                kind: graft_core::model::PrincipalKind::Agent,
                login: "ttl-bot".into(),
                agent_id: String::new(),
                machine_id: String::new(),
                session_id: String::new(),
                role: None,
            };
            let lease = store
                .claim_lease(
                    "o",
                    "bound",
                    Lease {
                        id: String::new(),
                        scope_kind: LeaseScopeKind::Issue,
                        scope_value: "ttl-check".into(),
                        holder: holder.clone(),
                        acquired_at: timex::now(),
                        expires_at: timex::now(),
                    },
                    Duration::from_secs(365 * 24 * 60 * 60),
                )
                .unwrap();
            let max_expected = expiry(Duration::from_secs(MAX_LEASE_TTL_SECS + 5));
            assert!(
                !timex::after(&lease.expires_at, &max_expected),
                "lease TTL must be clamped to MAX_LEASE_TTL_SECS"
            );
            let renewed = store
                .renew_lease("o", "bound", &lease.id, &holder, i64::MAX)
                .unwrap();
            assert!(
                !timex::after(&renewed.expires_at, &max_expected),
                "renewed lease TTL must be clamped to MAX_LEASE_TTL_SECS"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn closed_change_time_retention_window_prunes_expired_and_preserves_open_and_recent() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        let mut cfg = RepoConfig::new("o", "ret", None);
        cfg.closed_change_retention_seconds = 3600;
        store.create_repo(cfg).unwrap();

        let old_ts = graft_core::model::Timestamp::parse("2020-01-01T00:00:00Z").unwrap();
        let recent_ts = timex::now();
        let mk = |title: &str, state: ChangeStateKind, ts: graft_core::model::Timestamp| Change {
            number: 0,
            change_id: String::new(),
            title: title.into(),
            source_ref: format!("refs/heads/{title}"),
            target_branch: "main".into(),
            base_oid: String::new(),
            head_oid: String::new(),
            state,
            draft: false,
            author: Principal {
                kind: graft_core::model::PrincipalKind::Human,
                login: "alice".into(),
                agent_id: String::new(),
                machine_id: String::new(),
                session_id: String::new(),
                role: None,
            },
            claim_issue: String::new(),
            touched_paths: Vec::new(),
            deleted_paths: Vec::new(),
            blast_modules: Vec::new(),
            core_paths: Vec::new(),
            hotspot_hits: Vec::new(),
            protected_hits: Vec::new(),
            mergeability: graft_core::model::Mergeability {
                kind: graft_core::model::MergeabilityKind::Unchecked,
                base_oid: String::new(),
                head_oid: String::new(),
                result_tree_oid: String::new(),
                conflict_paths: Vec::new(),
                mechanical_only: false,
                reason: String::new(),
            },
            train_position: 0,
            speculative_tree_oid: String::new(),
            speculative_commit_oid: String::new(),
            train_evicted_head_oid: String::new(),
            merged_commit_oid: String::new(),
            upstream_url: String::new(),
            upstream_pr_number: 0,
            updated_at: ts,
        };

        let c1 = store
            .upsert_change(
                "o",
                "ret",
                mk("old-closed", ChangeStateKind::Closed, old_ts.clone()),
            )
            .unwrap();
        let c2 = store
            .upsert_change(
                "o",
                "ret",
                mk("old-merged", ChangeStateKind::Merged, old_ts.clone()),
            )
            .unwrap();
        let c3 = store
            .upsert_change("o", "ret", mk("old-open", ChangeStateKind::Open, old_ts))
            .unwrap();
        let c4 = store
            .upsert_change(
                "o",
                "ret",
                mk("recent-closed", ChangeStateKind::Closed, recent_ts),
            )
            .unwrap();
        assert_eq!((c1.number, c2.number, c3.number, c4.number), (1, 2, 3, 4));

        let pruned = store.compact_closed_changes("o", "ret", None).unwrap();
        assert_eq!(pruned, 2);
        let remaining: Vec<i64> = store
            .list_changes("o", "ret", None)
            .unwrap()
            .into_iter()
            .map(|c| c.number)
            .collect();
        assert_eq!(remaining, vec![3, 4]);

        // Reopen store from disk: pruned records stay gone and numbering stays monotonic.
        drop(store);
        let reopened = Store::open(&dir).unwrap();
        let remaining2: Vec<i64> = reopened
            .list_changes("o", "ret", None)
            .unwrap()
            .into_iter()
            .map(|c| c.number)
            .collect();
        assert_eq!(remaining2, vec![3, 4]);
        let c5 = reopened
            .upsert_change(
                "o",
                "ret",
                mk("new-open", ChangeStateKind::Open, timex::now()),
            )
            .unwrap();
        assert_eq!(c5.number, 5);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn drift_reconciliation_prunes_heads_and_never_fabricates_false_positive_for_legacy_alerts() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        let mut cfg = RepoConfig::new("o", "drift", None);
        cfg.mode = RepoModeKind::ShadowReadOnly;
        cfg.closed_change_retention_seconds = 3600;
        store.create_repo(cfg).unwrap();

        let mk = |num: i64,
                  state: ChangeStateKind,
                  head: String,
                  updated_at: graft_core::model::Timestamp| Change {
            number: num,
            change_id: format!("c-{num}"),
            title: format!("pr-{num}"),
            source_ref: format!("refs/heads/pr-{num}"),
            target_branch: "main".into(),
            base_oid: String::new(),
            head_oid: head,
            state,
            draft: false,
            author: Principal {
                kind: graft_core::model::PrincipalKind::Human,
                login: "alice".into(),
                agent_id: String::new(),
                machine_id: String::new(),
                session_id: String::new(),
                role: None,
            },
            claim_issue: String::new(),
            touched_paths: Vec::new(),
            deleted_paths: Vec::new(),
            blast_modules: Vec::new(),
            core_paths: Vec::new(),
            hotspot_hits: Vec::new(),
            protected_hits: Vec::new(),
            mergeability: graft_core::model::Mergeability {
                kind: graft_core::model::MergeabilityKind::Unchecked,
                base_oid: String::new(),
                head_oid: String::new(),
                result_tree_oid: String::new(),
                conflict_paths: Vec::new(),
                mechanical_only: false,
                reason: String::new(),
            },
            train_position: 0,
            speculative_tree_oid: String::new(),
            speculative_commit_oid: String::new(),
            train_evicted_head_oid: String::new(),
            merged_commit_oid: String::new(),
            upstream_url: String::new(),
            upstream_pr_number: 0,
            updated_at,
        };

        let old_ts =
            graft_core::model::Timestamp::from_unix_seconds(timex::now().unix_seconds() - 7200);
        store
            .upsert_change(
                "o",
                "drift",
                mk(1, ChangeStateKind::Closed, "1".repeat(40), old_ts),
            )
            .unwrap();
        store
            .upsert_change(
                "o",
                "drift",
                mk(2, ChangeStateKind::Merged, "2".repeat(40), timex::now()),
            )
            .unwrap();

        // Simulate PR #1 with an active alerted head + PR #2 with a pre-#37 note (no head recorded).
        {
            let mut inner = store.inner.write().unwrap();
            let st = inner.repos.get_mut("o/drift").unwrap();
            st.alerted_pr_notes.insert(1, vec!["old alert".into()]);
            st.alerted_pr_heads.insert(1, "1".repeat(40));
            st.alerted_pr_notes.insert(2, vec!["legacy alert".into()]);
        }

        // Defect 1 closure: compact_closed_changes must prune alerted_pr_heads alongside notes.
        let pruned = store.compact_closed_changes("o", "drift", None).unwrap();
        assert_eq!(pruned, 1);
        {
            let inner = store.inner.read().unwrap();
            let st = inner.repos.get("o/drift").unwrap();
            assert!(!st.alerted_pr_notes.contains_key(&1));
            assert!(!st.alerted_pr_heads.contains_key(&1));
        }

        // Defect 2 closure: reconciling PR #2 (merged, no alerted_head_oid, no failed check)
        // must classify as ClosedOrMergedLegacy, NOT MergedUnchanged (false_positives == 0).
        let snap = ShadowSnapshot {
            synced_at: timex::now(),
            base_oid: "b".repeat(40),
            repo_disk_bytes: 0,
            hidden_ref_count: 0,
            open_pr_count: 0,
            conflict_pr_count: 0,
            overlap_pair_count: 0,
            hotspot_contention: 0,
            train_clean_count: 0,
            train_blocked_count: 0,
            etag_hit: false,
            pruned_pr_refs: 0,
            sync_duration_ms: 1,
            alerted_prs: vec![],
        };
        store
            .record_shadow_snapshot("o", "drift", snap, &BTreeMap::new())
            .unwrap();
        let rep = store.get_shadow_report("o", "drift").unwrap();
        assert_eq!(rep.confirmed_followups, 1);
        assert_eq!(rep.legacy_followup_count, 1);
        assert_eq!(rep.false_positives, 0);
        assert_eq!(rep.merged_unchanged_count, 0);
        assert_eq!(
            rep.drift_ledger[0].resolved_outcome(),
            DriftOutcome::ClosedOrMergedLegacy {}
        );
        assert_eq!(
            rep.observation_basis,
            ShadowObservationBasis::PassiveShadowCorrelation {}
        );
        assert_eq!(rep.classified_followup_count, 0);
        assert_eq!(rep.early_interception_count, 0);
        assert_eq!(rep.early_interception_rate, 0.0);

        // Passive shadow repo with mixed resolved + legacy entries must NEVER credit
        // causal early interception, and must expose all-followups denominator honestly.
        store
            .upsert_change(
                "o",
                "drift",
                mk(3, ChangeStateKind::Open, "3".repeat(40), timex::now()),
            )
            .unwrap();
        {
            let mut inner = store.inner.write().unwrap();
            let st = inner.repos.get_mut("o/drift").unwrap();
            st.alerted_pr_notes.insert(3, vec!["conflict alert".into()]);
            st.alerted_pr_heads.insert(3, "3".repeat(40));
        }
        let snap2 = ShadowSnapshot {
            synced_at: timex::now(),
            base_oid: "b".repeat(40),
            repo_disk_bytes: 0,
            hidden_ref_count: 0,
            open_pr_count: 1,
            conflict_pr_count: 0,
            overlap_pair_count: 0,
            hotspot_contention: 0,
            train_clean_count: 0,
            train_blocked_count: 0,
            etag_hit: false,
            pruned_pr_refs: 0,
            sync_duration_ms: 1,
            alerted_prs: vec![],
        };
        store
            .record_shadow_snapshot("o", "drift", snap2, &BTreeMap::new())
            .unwrap();
        let rep2 = store.get_shadow_report("o", "drift").unwrap();
        assert_eq!(rep2.confirmed_followups, 2);
        assert_eq!(rep2.classified_followup_count, 1);
        assert_eq!(rep2.legacy_followup_count, 1);
        assert!((rep2.prediction_hit_rate - 1.0).abs() < 1e-9);
        assert!((rep2.prediction_hit_rate_all_followups - 0.5).abs() < 1e-9);
        assert_eq!(rep2.observed_pre_merge_resolution_count, 1);
        assert!((rep2.observed_pre_merge_resolution_rate - 0.5).abs() < 1e-9);
        assert_eq!(rep2.early_interception_count, 0);
        assert_eq!(rep2.early_interception_rate, 0.0);

        // Switching to Primary switches observation_basis to ActiveEnforcement and
        // credits causal early interception.
        {
            let mut inner = store.inner.write().unwrap();
            inner.repos.get_mut("o/drift").unwrap().config.mode = RepoModeKind::Primary;
        }
        let rep_active = store.get_shadow_report("o", "drift").unwrap();
        assert_eq!(
            rep_active.observation_basis,
            ShadowObservationBasis::ActiveEnforcement {}
        );
        assert_eq!(rep_active.early_interception_count, 1);
        assert!((rep_active.early_interception_rate - 0.5).abs() < 1e-9);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_spawn_task_bundle_epoch_rejects_overlong_slug() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        store
            .create_repo(RepoConfig::new("o", "spawn-len", None))
            .unwrap();

        let at_limit = "a".repeat(MAX_SPAWN_TASK_SLUG_LEN);
        assert_eq!(
            store
                .record_spawn_task_bundle_epoch("o", "spawn-len", &at_limit, 3, "sha-at")
                .unwrap(),
            3
        );
        let over_limit = "a".repeat(MAX_SPAWN_TASK_SLUG_LEN + 1);
        let err = store
            .record_spawn_task_bundle_epoch("o", "spawn-len", &over_limit, 4, "sha-over")
            .expect_err("slug over 256 bytes must be rejected");
        assert!(
            matches!(err, CpError::Invalid(_)),
            "unexpected error: {err:?}"
        );
        assert_eq!(
            store
                .spawn_fencing_floor("o", "spawn-len", &over_limit)
                .unwrap(),
            0
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spawn_task_epochs_cap_evicts_lowest_epoch_inactive_entries() {
        let max = MAX_SPAWN_TASK_EPOCHS_PER_REPO;
        let mut epochs = BTreeMap::new();
        for i in 0..(max + 10) {
            epochs.insert(format!("task-{i:05}"), i as u64 + 1);
        }
        let mut protected = HashSet::new();
        protected.insert("task-00000".to_string());
        protected.insert("task-00100".to_string());

        assert!(bound_spawn_task_epochs(&mut epochs, &protected, max));
        assert_eq!(epochs.len(), max);
        assert!(epochs.contains_key("task-00000"));
        assert!(epochs.contains_key("task-00100"));
        assert!(!epochs.contains_key("task-00001"));
        assert!(!epochs.contains_key("task-00010"));
        assert!(epochs.contains_key(&format!("task-{:05}", max + 9)));

        // All-protected maps are preserved even when that exceeds the cap.
        let all: HashSet<String> = epochs.keys().cloned().collect();
        assert!(!bound_spawn_task_epochs(&mut epochs, &all, max - 1));
        assert_eq!(epochs.len(), max);
    }

    #[test]
    fn record_spawn_task_bundle_epoch_bounds_growth_past_high_water_mark() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        store
            .create_repo(RepoConfig::new("o", "spawn-cap", None))
            .unwrap();
        let max = MAX_SPAWN_TASK_EPOCHS_PER_REPO;
        {
            let mut inner = store.inner.write().unwrap();
            let st = inner.repos.get_mut("o/spawn-cap").unwrap();
            for i in 0..max {
                st.spawn_task_epochs
                    .insert(format!("old-{i:05}"), i as u64 + 100);
            }
            let mut active = crate::controlplane::zero_change();
            active.change_id = "spawn-old-00000".into();
            active.source_ref = "refs/changes/spawn-old-00000/head".into();
            st.changes.push(active);
        }

        // Recording one more slug evicts the lowest-epoch inactive entry and
        // keeps both the active spawn-* slug and the just-recorded slug.
        store
            .record_spawn_task_bundle_epoch("o", "spawn-cap", "fresh", 1, "sha-fresh")
            .unwrap();
        let epochs = {
            let inner = store.inner.read().unwrap();
            inner
                .repos
                .get("o/spawn-cap")
                .unwrap()
                .spawn_task_epochs
                .clone()
        };
        assert_eq!(epochs.len(), max);
        assert_eq!(epochs.get("fresh"), Some(&1));
        assert_eq!(epochs.get("old-00000"), Some(&100));
        assert!(!epochs.contains_key("old-00001"));
        assert!(epochs.contains_key(&format!("old-{:05}", max - 1)));

        // The bounded state persists across reopen/compaction.
        drop(store);
        let reopened = Store::open(&dir).unwrap();
        let epochs2 = {
            let inner = reopened.inner.read().unwrap();
            inner
                .repos
                .get("o/spawn-cap")
                .unwrap()
                .spawn_task_epochs
                .clone()
        };
        assert_eq!(epochs2.len(), max);
        assert_eq!(epochs2.get("old-00000"), Some(&100));
        assert_eq!(epochs2.get("fresh"), Some(&1));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compact_repo_state_preserves_active_spawn_changes_during_prune() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        store
            .create_repo(RepoConfig::new("o", "spawn-prune", None))
            .unwrap();
        let mut st = {
            let inner = store.inner.read().unwrap();
            inner.repos.get("o/spawn-prune").unwrap().clone()
        };
        let max = MAX_SPAWN_TASK_EPOCHS_PER_REPO;
        for i in 0..(max + 25) {
            st.spawn_task_epochs
                .insert(format!("old-{i:05}"), i as u64 + 1);
        }
        st.spawn_task_epochs.insert("active-low".into(), 1);
        st.spawn_task_epochs.insert("ref-only".into(), 2);
        let mut active = crate::controlplane::zero_change();
        active.change_id = "spawn-active-low".into();
        active.source_ref = "refs/changes/spawn-active-low/head".into();
        st.changes.push(active);
        let mut ref_only = crate::controlplane::zero_change();
        ref_only.change_id = "chg-999".into();
        ref_only.source_ref = "refs/changes/spawn-ref-only/head".into();
        st.changes.push(ref_only);

        compact_repo_state(&mut st);
        assert_eq!(st.spawn_task_epochs.len(), max);
        assert!(st.spawn_task_epochs.contains_key("active-low"));
        assert!(st.spawn_task_epochs.contains_key("ref-only"));
        assert!(!st.spawn_task_epochs.contains_key("old-00000"));
        assert!(!st.spawn_task_epochs.contains_key("old-00026"));
        assert!(st.spawn_task_epochs.contains_key("old-00027"));
        assert!(
            st.spawn_task_epochs
                .contains_key(&format!("old-{:05}", max + 24))
        );
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn attestation_recorded_at_stamped_server_side_and_equal_timestamp_later_wins() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        store
            .create_repo(RepoConfig::new("o", "att", None))
            .unwrap();
        let head = "h".repeat(40);
        let base = "b".repeat(40);
        let future = graft_core::model::Timestamp::parse("9999-01-01T00:00:00Z").unwrap();
        let pass = Attestation {
            id: String::new(),
            check_id: "ci".to_string(),
            base_oid: base.clone(),
            head_oid: head.clone(),
            policy_hash: "p".to_string(),
            verdict: AttestationVerdictKind::Pass,
            base_also_failed: false,
            duration_ms: 0,
            summary: String::new(),
            artifact_digest: String::new(),
            created_by: String::new(),
            recorded_at: future.clone(),
        };
        let saved_pass = store.add_attestation("o", "att", pass).unwrap();
        assert_eq!(
            timex::cmp(&saved_pass.recorded_at, &future),
            std::cmp::Ordering::Less,
            "server must ignore client-supplied future recorded_at"
        );
        let mut fail = saved_pass.clone();
        fail.id.clear();
        fail.verdict = AttestationVerdictKind::Fail;
        fail.recorded_at = graft_core::model::Timestamp::default();
        let saved_fail = store.add_attestation("o", "att", fail).unwrap();
        assert_eq!(
            timex::cmp(&saved_fail.recorded_at, &future),
            std::cmp::Ordering::Less
        );
        let latest = store.list_attestations("o", "att", &head, &base).unwrap();
        assert_eq!(latest.len(), 1);
        assert_eq!(latest[0].verdict, AttestationVerdictKind::Fail);
        let exact = store
            .latest_attestations_exact("o", "att", &head, &base, "p")
            .unwrap();
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].verdict, AttestationVerdictKind::Fail);

        // Equal timestamps: later append wins deterministically.
        let ts = graft_core::model::Timestamp::parse("2030-01-01T00:00:00Z").unwrap();
        {
            let mut inner = store.inner.write().unwrap();
            let st = inner.repos.get_mut("o/att").unwrap();
            st.attestations.clear();
            let mut old_pass = saved_pass.clone();
            old_pass.id = "att-pass".into();
            old_pass.recorded_at = ts.clone();
            old_pass.verdict = AttestationVerdictKind::Pass;
            let mut new_fail = saved_pass.clone();
            new_fail.id = "att-fail".into();
            new_fail.recorded_at = ts.clone();
            new_fail.verdict = AttestationVerdictKind::Fail;
            st.attestations.push(old_pass);
            st.attestations.push(new_fail);
        }
        let latest = store.list_attestations("o", "att", &head, &base).unwrap();
        assert_eq!(latest.len(), 1);
        assert_eq!(latest[0].verdict, AttestationVerdictKind::Fail);
        let exact = store
            .latest_attestations_exact("o", "att", &head, &base, "p")
            .unwrap();
        assert_eq!(exact[0].verdict, AttestationVerdictKind::Fail);
        {
            let inner = store.inner.read().unwrap();
            let st = inner.repos.get("o/att").unwrap();
            let latest_locked = latest_attestation_locked(&st.attestations, &head, "ci").unwrap();
            assert_eq!(latest_locked.verdict, AttestationVerdictKind::Fail);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_partial_tail_truncated_before_next_append_survives_double_crash() {
        let dir = temp_dir();
        {
            let store = Store::open(&dir).unwrap();
            store
                .create_repo(RepoConfig::new("o", "wal-crash", None))
                .unwrap();
            let mut c = crate::controlplane::zero_change();
            c.title = "before".into();
            c.source_ref = "refs/heads/a".into();
            store.upsert_change("o", "wal-crash", c).unwrap();
            assert!(
                dir.join("cp-state/o/wal-crash.changes.jsonl").is_file(),
                "first change must be appended to the WAL"
            );
        }
        let jp = dir.join("cp-state/o/wal-crash.changes.jsonl");
        let mut raw = fs::read(&jp).unwrap();
        raw.extend_from_slice(br#"{"gen":0,"next_change_number":9,"change":{"truncated"#);
        fs::write(&jp, raw).unwrap();

        let reopened = Store::open(&dir).unwrap();
        let list = reopened.list_changes("o", "wal-crash", None).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].title, "before");
        let after_truncate = fs::read(&jp).unwrap();
        assert_eq!(
            after_truncate.last(),
            Some(&b'\n'),
            "partial WAL tail must be truncated back to a complete line"
        );

        // One single append (no compaction) after restart.
        let mut updated = list[0].clone();
        updated.title = "after-restart".into();
        reopened.upsert_change("o", "wal-crash", updated).unwrap();
        assert!(jp.is_file(), "append must not trigger compaction");
        drop(reopened);

        // Second crash + replay: the post-restart append must survive.
        let reopened2 = Store::open(&dir).unwrap();
        let list2 = reopened2.list_changes("o", "wal-crash", None).unwrap();
        assert_eq!(list2.len(), 1);
        assert_eq!(
            list2[0].title, "after-restart",
            "append glued onto a partial tail would be lost on the second crash"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_newline_corrupt_records_fail_closed_without_discarding_tail() {
        let dir = temp_dir();
        {
            let store = Store::open(&dir).unwrap();
            store
                .create_repo(RepoConfig::new("o", "walbad", None))
                .unwrap();
            let mut c = crate::controlplane::zero_change();
            c.title = "before".into();
            c.source_ref = "refs/heads/a".into();
            store.upsert_change("o", "walbad", c).unwrap();
        }
        let jp = dir.join("cp-state/o/walbad.changes.jsonl");
        let valid = fs::read(&jp).unwrap();
        for corrupt in [b"not-json\n".as_slice(), b"\xff\xfe\n".as_slice()] {
            let mut raw = valid.clone();
            raw.extend_from_slice(corrupt);
            raw.extend_from_slice(&valid);
            fs::write(&jp, &raw).unwrap();
            let err = Store::open(&dir)
                .err()
                .expect("newline-terminated corrupt WAL record must fail closed");
            assert!(
                matches!(err, CpError::Corrupt(_)),
                "expected Corrupt, got {err}"
            );
            assert_eq!(
                fs::read(&jp).unwrap(),
                raw,
                "corrupt WAL must not be truncated or have following records discarded"
            );
        }
        // A non-newline-terminated trailing partial record is still a safe
        // crash tail and truncates cleanly back to the last complete line.
        let mut raw = valid.clone();
        raw.extend_from_slice(br#"{"gen":0,"next_change_number":9,"change":{"trunc"#);
        fs::write(&jp, &raw).unwrap();
        let reopened = Store::open(&dir).unwrap();
        assert_eq!(reopened.list_changes("o", "walbad", None).unwrap().len(), 1);
        assert_eq!(fs::read(&jp).unwrap(), valid);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_or_unreadable_runtime_sidecar_fails_store_open_closed() {
        let dir = temp_dir();
        {
            let store = Store::open(&dir).unwrap();
            store
                .create_repo(RepoConfig::new("o", "sidecar", None))
                .unwrap();
            let _ = store.next_ref_epoch("o", "sidecar").unwrap();
        }
        let rp = dir.join("cp-runtime/o/sidecar.json");
        assert!(rp.is_file());
        fs::write(&rp, b"{not-json").unwrap();
        let err = Store::open(&dir)
            .err()
            .expect("corrupt sidecar JSON must fail closed");
        assert!(
            matches!(err, CpError::Corrupt(_)),
            "expected Corrupt, got {err}"
        );
        fs::remove_file(&rp).unwrap();
        fs::create_dir(&rp).unwrap();
        let err = Store::open(&dir)
            .err()
            .expect("unreadable sidecar (dir) must fail closed");
        assert!(
            matches!(err, CpError::Corrupt(_)),
            "expected Corrupt, got {err}"
        );
        fs::remove_dir(&rp).unwrap();
        assert!(Store::open(&dir).is_ok(), "missing sidecar must be skipped");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_runtime_sidecar_cannot_revert_newer_cp_state_peer_status() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        store
            .create_repo(RepoConfig::new("o", "peer", None))
            .unwrap();
        let older_ts = graft_core::model::Timestamp::parse("2030-01-01T00:00:00Z").unwrap();
        let newer_ts = graft_core::model::Timestamp::parse("2030-01-02T00:00:00Z").unwrap();
        let older = PeerStatus {
            repo: "o/peer".into(),
            branch: "main".into(),
            state: graft_core::model::PeerSyncState::Failed {},
            last_sync_at: older_ts,
            consecutive_failures: 3,
            ..PeerStatus::default()
        };
        let newer = PeerStatus {
            repo: "o/peer".into(),
            branch: "main".into(),
            state: graft_core::model::PeerSyncState::Synced {},
            last_sync_at: newer_ts,
            consecutive_failures: 0,
            ..PeerStatus::default()
        };
        store.update_peer_status("o", "peer", older).unwrap();
        let rp = store.runtime_path("o", "peer");
        let stale_sidecar = fs::read(&rp).unwrap();
        store
            .update_peer_status("o", "peer", newer.clone())
            .unwrap();
        // Any full state snapshot persists the newer peer status into cp-state.
        store
            .update_repo("o", "peer", &RepoPatch::default())
            .unwrap();
        // Simulate a stale sidecar left behind by an older process.
        fs::write(&rp, &stale_sidecar).unwrap();

        let reopened = Store::open(&dir).unwrap();
        let got = reopened.get_peer_status("o", "peer").unwrap().unwrap();
        assert_eq!(got.state, newer.state);
        assert_eq!(
            timex::cmp(&got.last_sync_at, &newer.last_sync_at),
            std::cmp::Ordering::Equal,
            "stale sidecar reverted newer cp-state peer status"
        );
        assert_eq!(got.consecutive_failures, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue_lease_matches_change_claim_issue_with_optional_hash() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        store
            .create_repo(RepoConfig::new("o", "claim", None))
            .unwrap();
        let holder = Principal {
            kind: graft_core::model::PrincipalKind::Human,
            login: "alice".into(),
            agent_id: String::new(),
            machine_id: String::new(),
            session_id: String::new(),
            role: None,
        };
        store
            .claim_lease(
                "o",
                "claim",
                Lease {
                    id: String::new(),
                    scope_kind: LeaseScopeKind::Issue,
                    scope_value: "42".into(),
                    holder: holder.clone(),
                    acquired_at: graft_core::model::Timestamp::default(),
                    expires_at: graft_core::model::Timestamp::default(),
                },
                Duration::from_secs(3600),
            )
            .unwrap();
        let mut change = crate::controlplane::zero_change();
        change.number = 7;
        change.claim_issue = "42".into();
        change.author = holder.clone();
        let released = store
            .auto_release_for_change("o", "claim", &change)
            .unwrap();
        assert_eq!(
            released.len(),
            1,
            "lease scope 42 must auto-release for change #7 claiming issue 42"
        );
        assert!(store.list_leases("o", "claim").unwrap().is_empty());

        let now = timex::now();
        let make_lease = |value: &str| Lease {
            id: "l".into(),
            scope_kind: LeaseScopeKind::Issue,
            scope_value: value.into(),
            holder: holder.clone(),
            acquired_at: now.clone(),
            expires_at: expiry(Duration::from_secs(3600)),
        };
        let mut other = change.clone();
        other.claim_issue = "#42".into();
        assert!(lease_matches_change(&make_lease("42"), &other, &now));
        assert!(lease_matches_change(&make_lease("#42"), &change, &now));
        assert!(!lease_matches_change(&make_lease("99"), &change, &now));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_locks_use_fixed_stripes_and_missing_repo_mutations_fail_fast() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        assert_eq!(store.persist_locks.len(), PERSIST_LOCK_STRIPES);
        let mut seen = HashSet::new();
        for i in 0..5_000 {
            let key = format!("ghost/repo-{i}");
            let lock = store.persist_lock(&key);
            seen.insert(Arc::as_ptr(&lock) as usize);
        }
        assert_eq!(store.persist_locks.len(), PERSIST_LOCK_STRIPES);
        assert!(
            seen.len() <= PERSIST_LOCK_STRIPES,
            "persist lock table grew past fixed stripes: {}",
            seen.len()
        );
        let mut called = false;
        let err = store.commit_repo_mutation("ghost/missing", |_st| {
            called = true;
            Ok::<_, CpError>(((), false, Vec::new()))
        });
        assert!(matches!(err, Err(CpError::NotFound(_))));
        assert!(!called, "missing repo closure must not run");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue_scope_hash_prefix_canonicalized_for_claim_and_contention() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        store
            .create_repo(RepoConfig::new("o", "issue-scope", None))
            .unwrap();
        let alice = Principal {
            kind: graft_core::model::PrincipalKind::Human,
            login: "alice".into(),
            agent_id: String::new(),
            machine_id: String::new(),
            session_id: String::new(),
            role: None,
        };
        let bob = Principal {
            login: "bob".into(),
            ..alice.clone()
        };
        let lease = store
            .claim_lease(
                "o",
                "issue-scope",
                Lease {
                    id: String::new(),
                    scope_kind: LeaseScopeKind::Issue,
                    scope_value: " #42 ".into(),
                    holder: alice.clone(),
                    acquired_at: graft_core::model::Timestamp::default(),
                    expires_at: graft_core::model::Timestamp::default(),
                },
                Duration::from_secs(3600),
            )
            .unwrap();
        assert_eq!(
            lease.scope_value, "42",
            "claim_lease must store the canonical bare issue scope"
        );
        // Empty / hash-only scopes are rejected.
        for raw in ["", "   ", "#", " ## "] {
            let err = store
                .claim_lease(
                    "o",
                    "issue-scope",
                    Lease {
                        id: String::new(),
                        scope_kind: LeaseScopeKind::Issue,
                        scope_value: raw.into(),
                        holder: bob.clone(),
                        acquired_at: graft_core::model::Timestamp::default(),
                        expires_at: graft_core::model::Timestamp::default(),
                    },
                    Duration::from_secs(60),
                )
                .expect_err("empty issue scope must be rejected");
            assert!(matches!(err, CpError::Invalid(_)), "{err:?}");
        }
        // `#42` vs `42` contention is symmetric for both claim directions.
        assert!(
            store
                .claim_lease(
                    "o",
                    "issue-scope",
                    Lease {
                        id: String::new(),
                        scope_kind: LeaseScopeKind::Issue,
                        scope_value: "#42".into(),
                        holder: bob.clone(),
                        acquired_at: graft_core::model::Timestamp::default(),
                        expires_at: graft_core::model::Timestamp::default(),
                    },
                    Duration::from_secs(60),
                )
                .is_err(),
            "conflicting #42 claim must contend with canonical 42 lease"
        );
        assert!(scopes_overlap(
            LeaseScopeKind::Issue,
            "#42",
            LeaseScopeKind::Issue,
            "42"
        ));
        assert!(!scopes_overlap(
            LeaseScopeKind::Issue,
            "#42",
            LeaseScopeKind::Issue,
            "43"
        ));
        let conflicts = store
            .check_lease_contention("o", "issue-scope", "#42", &[], &bob)
            .unwrap();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].scope_value, "42");
        assert!(
            store
                .check_lease_contention("o", "issue-scope", "42", &[], &bob)
                .unwrap()
                .len()
                == 1
        );
        // Issue lease #42 must match a change claiming 42 (and vice versa).
        let mut change = crate::controlplane::zero_change();
        change.number = 9;
        change.claim_issue = "#42".into();
        change.author = alice.clone();
        let now = timex::now();
        assert!(lease_matches_change(&lease, &change, &now));
        change.claim_issue = "42".into();
        assert!(lease_matches_change(&lease, &change, &now));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn repo_create_and_patch_validate_github_repo_slug() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        let mut invalid = RepoConfig::new("o", "gh-invalid", None);
        invalid.github_repo = "not-a-slug".to_string();
        let err = store
            .create_repo(invalid)
            .expect_err("invalid github_repo must fail normalize on create");
        assert!(matches!(err, CpError::Invalid(_)), "{err:?}");
        store.create_repo(RepoConfig::new("o", "gh", None)).unwrap();
        let patch = graft_core::model::RepoPatch {
            github_repo: Some("../evil/x".to_string()),
            ..graft_core::model::RepoPatch::default()
        };
        let err = store
            .update_repo("o", "gh", &patch)
            .expect_err("invalid github_repo patch must be rejected");
        assert!(matches!(err, CpError::Invalid(_)), "{err:?}");
        assert_eq!(store.get_repo("o", "gh").unwrap().github_repo, "");
        let patch = graft_core::model::RepoPatch {
            github_repo: Some(" acme/repo ".to_string()),
            ..graft_core::model::RepoPatch::default()
        };
        let updated = store.update_repo("o", "gh", &patch).unwrap();
        assert_eq!(updated.github_repo, "acme/repo");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_repo_config_restores_none_shadow_snapshot() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        let cfg = RepoConfig::new("o", "shadow-none", None);
        store.create_repo(cfg.clone()).unwrap();
        let status = ShadowStatus {
            repo: "o/shadow-none".to_string(),
            ..ShadowStatus::empty_for(&cfg)
        };
        store.update_shadow("o", "shadow-none", status).unwrap();
        assert!(store.stored_shadow("o", "shadow-none").unwrap().is_some());
        store
            .restore_repo_config(&cfg, None)
            .expect("restore with None snapshot");
        assert!(
            store.stored_shadow("o", "shadow-none").unwrap().is_none(),
            "rollback must restore a previously absent shadow snapshot as None"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_partial_append_error_truncates_to_pre_write_length() {
        struct FailingSink {
            len: u64,
            truncated_to: Vec<u64>,
            syncs: usize,
        }
        impl WalSink for FailingSink {
            fn current_len(&mut self) -> std::io::Result<u64> {
                Ok(self.len)
            }
            fn write_line(&mut self, line: &[u8]) -> std::io::Result<()> {
                self.len += (line.len() / 2) as u64;
                Err(std::io::Error::other("injected partial write"))
            }
            fn truncate_to(&mut self, len: u64) -> std::io::Result<()> {
                self.truncated_to.push(len);
                self.len = len;
                Ok(())
            }
            fn sync(&mut self) -> std::io::Result<()> {
                self.syncs += 1;
                Ok(())
            }
        }
        let mut sink = FailingSink {
            len: 128,
            truncated_to: Vec::new(),
            syncs: 0,
        };
        let err = append_wal_line(&mut sink, b"{\"partial\":")
            .expect_err("injected write error must surface");
        assert_eq!(err.kind(), std::io::ErrorKind::Other);
        assert_eq!(
            sink.truncated_to,
            vec![128],
            "partial WAL append must be truncated back to pre-write length"
        );
        assert_eq!(sink.len, 128);
        assert!(sink.syncs >= 1, "truncation must be followed by sync");
    }

    #[cfg(unix)]
    #[test]
    fn state_dirs_are_0700_and_state_and_wal_files_are_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir();
        // Pre-create cp-state with overly broad 0755 permissions to verify Store::open tightens it.
        let cp_state = dir.join("cp-state");
        fs::create_dir_all(&cp_state).unwrap();
        fs::set_permissions(&cp_state, fs::Permissions::from_mode(0o755)).unwrap();

        let store = Store::open(&dir).unwrap();
        assert_eq!(
            fs::metadata(&cp_state).unwrap().permissions().mode() & 0o777,
            0o700,
            "cp-state must be tightened to 0700"
        );

        let cfg = RepoConfig::new("acme", "sec", None);
        store.create_repo(cfg).unwrap();
        let owner_state_dir = cp_state.join("acme");
        let state_file = owner_state_dir.join("sec.json");
        assert_eq!(
            fs::metadata(&owner_state_dir).unwrap().permissions().mode() & 0o777,
            0o700,
            "cp-state/<owner> must be 0700"
        );
        assert_eq!(
            fs::metadata(&state_file).unwrap().permissions().mode() & 0o777,
            0o600,
            "state json file must be 0600"
        );

        // Trigger WAL creation + runtime sidecar creation.
        let mut ch = crate::controlplane::zero_change();
        ch.change_id = "wal-perm-check".into();
        ch.title = "wal perm check".into();
        ch.head_oid = "a".repeat(40);
        store.upsert_change("acme", "sec", ch).unwrap();
        let wal_file = owner_state_dir.join("sec.changes.jsonl");
        assert_eq!(
            fs::metadata(&wal_file).unwrap().permissions().mode() & 0o777,
            0o600,
            "WAL file must be 0600"
        );

        let _ = store.next_ref_epoch("acme", "sec").unwrap();
        let cp_runtime = dir.join("cp-runtime");
        let owner_rt_dir = cp_runtime.join("acme");
        let rt_file = owner_rt_dir.join("sec.json");
        assert_eq!(
            fs::metadata(&cp_runtime).unwrap().permissions().mode() & 0o777,
            0o700,
            "cp-runtime must be 0700"
        );
        assert_eq!(
            fs::metadata(&owner_rt_dir).unwrap().permissions().mode() & 0o777,
            0o700,
            "cp-runtime/<owner> must be 0700"
        );
        assert_eq!(
            fs::metadata(&rt_file).unwrap().permissions().mode() & 0o777,
            0o600,
            "runtime sidecar json must be 0600"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_path_isolated_for_json_suffixed_repo_names() {
        let dir = temp_dir();
        {
            let store = Store::open(&dir).unwrap();
            store
                .create_repo(RepoConfig::new("o", "app", None))
                .unwrap();
            store
                .create_repo(RepoConfig::new("o", "app.json", None))
                .unwrap();
            let mut plain = crate::controlplane::zero_change();
            plain.title = "plain app".into();
            plain.source_ref = "refs/heads/a".into();
            let plain_saved = store.upsert_change("o", "app", plain).unwrap();
            let mut json_repo = crate::controlplane::zero_change();
            json_repo.title = "json app".into();
            json_repo.source_ref = "refs/heads/b".into();
            let json_saved = store.upsert_change("o", "app.json", json_repo).unwrap();
            assert_eq!(plain_saved.change_id, "chg-1");
            assert_eq!(json_saved.change_id, "chg-1");
            assert!(dir.join("cp-state/o/app.changes.jsonl").is_file());
            assert!(dir.join("cp-state/o/app.json.changes.jsonl").is_file());
        }
        let reopened = Store::open(&dir).unwrap();
        let plain = reopened.list_changes("o", "app", None).unwrap();
        let json_repo = reopened.list_changes("o", "app.json", None).unwrap();
        assert_eq!(
            plain.len(),
            1,
            "plain repo WAL must replay only its own changes"
        );
        assert_eq!(plain[0].title, "plain app");
        assert_eq!(
            json_repo.len(),
            1,
            "app.json repo must replay app.json.changes.jsonl, not sibling app WAL"
        );
        assert_eq!(json_repo[0].title, "json app");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn change_id_uniqueness_and_number_preference_on_upsert() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        store
            .create_repo(RepoConfig::new("o", "uid", None))
            .unwrap();
        let make = |number: i64, change_id: &str, title: &str, source_ref: &str| {
            let mut c = crate::controlplane::zero_change();
            c.number = number;
            c.change_id = change_id.into();
            c.title = title.into();
            c.source_ref = source_ref.into();
            c
        };
        let first = store
            .upsert_change("o", "uid", make(0, "gh-pr-7", "first", "refs/heads/a"))
            .unwrap();
        let second = store
            .upsert_change("o", "uid", make(0, "Igerrit-id", "second", "refs/heads/b"))
            .unwrap();
        assert_ne!(first.number, second.number);

        // Number match wins over a conflicting caller change_id, and the
        // colliding change_id is rejected instead of overwriting `first`.
        let clash = make(second.number, "gh-pr-7", "clash", "refs/heads/c");
        assert!(
            store.upsert_change("o", "uid", clash).is_err(),
            "conflicting change_id on number-matched upsert must be rejected"
        );
        let after = store.get_change("o", "uid", first.number).unwrap();
        assert_eq!(after.title, "first");
        assert_eq!(after.change_id, "gh-pr-7");

        // A unique but different change_id on a number-matched update must also
        // be rejected rather than silently rekeying the existing change.
        let rekey = make(first.number, "Ifresh-rekey", "rekey", "refs/heads/f");
        let err = store
            .upsert_change("o", "uid", rekey)
            .expect_err("rekeying a non-empty change_id by number must be rejected");
        assert!(
            err.to_string()
                .contains("conflicting change_id/number identity"),
            "unexpected rekey error: {err}"
        );
        let unchanged = store.get_change("o", "uid", first.number).unwrap();
        assert_eq!(unchanged.change_id, "gh-pr-7");

        // New changes still accept unique non-reserved ids and auto-assign
        // unique generated ids otherwise.
        let third = store
            .upsert_change("o", "uid", make(0, "Iunique-3", "third", "refs/heads/d"))
            .unwrap();
        assert_eq!(third.change_id, "Iunique-3");
        let fourth = store
            .upsert_change("o", "uid", make(0, "", "fourth", "refs/heads/e"))
            .unwrap();
        assert_eq!(fourth.change_id, format!("chg-{}", fourth.number));
        let all = store.list_changes("o", "uid", None).unwrap();
        let ids: HashSet<String> = all.into_iter().map(|c| c.change_id).collect();
        assert_eq!(ids.len(), 4, "all change ids must be unique");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn repo_patch_scan_exclude_globs_normalizes_validates_and_persists() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        store
            .create_repo(RepoConfig::new("o", "scan", None))
            .unwrap();
        let patch = RepoPatch {
            scan_exclude_globs: Some(vec![
                "  tests/**  ".into(),
                "fixtures/**".into(),
                "tests/**".into(),
                "".into(),
                "   ".into(),
            ]),
            ..RepoPatch::default()
        };
        let updated = store.update_repo("o", "scan", &patch).unwrap();
        assert_eq!(
            updated.scan_exclude_globs,
            vec!["fixtures/**".to_string(), "tests/**".to_string()]
        );

        // State persistence / WAL replay must keep the normalized field.
        drop(store);
        let reopened = Store::open(&dir).unwrap();
        assert_eq!(
            reopened.get_repo("o", "scan").unwrap().scan_exclude_globs,
            vec!["fixtures/**".to_string(), "tests/**".to_string()]
        );

        // Control characters are rejected atomically with CpError::Invalid.
        for bad in ["a\0b", "a\rb", "a\nb"] {
            let err = reopened
                .update_repo(
                    "o",
                    "scan",
                    &RepoPatch {
                        scan_exclude_globs: Some(vec![bad.into()]),
                        ..RepoPatch::default()
                    },
                )
                .unwrap_err();
            assert!(
                matches!(err, CpError::Invalid(_)),
                "expected Invalid for {bad:?}, got {err:?}"
            );
        }
        assert_eq!(
            reopened.get_repo("o", "scan").unwrap().scan_exclude_globs,
            vec!["fixtures/**".to_string(), "tests/**".to_string()]
        );

        // An explicit Some(vec![]) clears exclusions.
        let cleared = reopened
            .update_repo(
                "o",
                "scan",
                &RepoPatch {
                    scan_exclude_globs: Some(Vec::new()),
                    ..RepoPatch::default()
                },
            )
            .unwrap();
        assert!(cleared.scan_exclude_globs.is_empty());

        // Event payload redaction preserves scan_exclude_globs and strips secrets.
        let mut cfg = RepoConfig::new("o", "scan", None);
        cfg.scan_exclude_globs = vec!["vendor/**".into()];
        cfg.github_webhook_secret = "top-secret".into();
        let payload = Store::redact_repo_config_event_payload(&cfg).unwrap();
        assert_eq!(
            payload["scan_exclude_globs"],
            serde_json::json!(["vendor/**"])
        );
        assert!(
            payload
                .get("github_webhook_secret")
                .and_then(serde_json::Value::as_str)
                .is_none_or(str::is_empty),
            "webhook secret must be redacted: {payload}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
