//! Pure Control Plane coordination state.
//!
//! Rust port of `internal/store/store.go`. `Store` persists one JSON document
//! per repository at `<data-dir>/cp-state/<owner>/<repo>.json` using an
//! atomic temp-file + rename. The on-disk schema is identical to the Go
//! `RepoState` struct; Go `null` slices and zero-value enum strings are
//! tolerated via [`crate::compat`].

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::SyncSender;
use std::sync::{RwLock, atomic};
use std::time::Duration;

use sha2::{Digest, Sha256};

use graft_core::model::{
    ArtifactMeta, Attestation, Change, ChangeStateKind, DriftHitRecord, Event, Lease,
    LeaseScopeKind, PeerStatus, Principal, ProtectedApproval, RepoConfig, RepoMetrics,
    RepoModeKind, RepoPatch, ShadowReport, ShadowSnapshot, ShadowStatus, path_prefix_overlaps,
    validate_repo_mode_transition,
};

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
}

/// In-memory subscription map for one repository.
type SubMap = HashMap<u64, SyncSender<Event>>;

struct Inner {
    repos: HashMap<String, RepoState>,
    events: HashMap<String, Vec<Event>>,
    subs: HashMap<String, SubMap>,
    seq: i64,
    next_sub: u64,
}

/// Thread-safe coordination store.
pub struct Store {
    root: PathBuf,
    inner: RwLock<Inner>,
    tmp_counter: atomic::AtomicU64,
}

impl Store {
    /// Open (or create) the store under `data_dir` and load every state file.
    pub fn open(data_dir: impl AsRef<Path>) -> CpResult<Self> {
        let root = data_dir.as_ref().to_path_buf();
        let base = root.join("cp-state");
        fs::create_dir_all(&base)?;
        let repos = load_all(&base)?;
        Ok(Self {
            root,
            inner: RwLock::new(Inner {
                repos,
                events: HashMap::new(),
                subs: HashMap::new(),
                seq: 0,
                next_sub: 0,
            }),
            tmp_counter: atomic::AtomicU64::new(0),
        })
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

    fn persist(&self, st: &RepoState) -> CpResult<()> {
        let sp = self.state_path(&st.config.owner, &st.config.name);
        let dir = sp
            .parent()
            .ok_or_else(|| CpError::storage("state path has no parent"))?;
        fs::create_dir_all(dir)?;
        let raw = serde_json::to_string_pretty(st)?;
        let n = self.tmp_counter.fetch_add(1, atomic::Ordering::Relaxed);
        let tmp_name = format!(
            "state-{}-{}-{n}.tmp",
            std::process::id(),
            timex::unix_nanos()
        );
        let tmp = dir.join(tmp_name);
        {
            use std::io::Write;
            let mut f = fs::File::create(&tmp)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
            }
            f.write_all(raw.as_bytes())?;
            f.flush()?;
        }
        if let Err(e) = fs::rename(&tmp, &sp) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    }

    // -- repos -------------------------------------------------------------

    /// Create a repository and persist its initial state.
    pub fn create_repo(&self, mut cfg: RepoConfig) -> CpResult<RepoConfig> {
        cfg.normalize()
            .map_err(|e| CpError::Invalid(e.to_string()))?;
        let key = cfg.full_name();
        let mut inner = self.inner.write().expect("store lock poisoned");
        if inner.repos.contains_key(&key) {
            return Err(CpError::AlreadyExists(format!("repository {key}")));
        }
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
            approvals: Vec::new(),
            metrics: RepoMetrics::default(),
            spawn_quorum_term: 0,
            spawn_task_epochs: std::collections::BTreeMap::new(),
        };
        self.persist(&st)?;
        inner.repos.insert(key.clone(), st);
        self.publish_locked(
            &mut inner,
            &key,
            "repo.created",
            serde_json::to_value(&cfg)?,
        );
        Ok(cfg)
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

    /// List all repositories sorted by full name.
    #[must_use]
    pub fn list_repos(&self) -> Vec<RepoConfig> {
        let inner = self.inner.read().expect("store lock poisoned");
        let mut out: Vec<RepoConfig> = inner.repos.values().map(|st| st.config.clone()).collect();
        out.sort_by_key(|a| a.full_name());
        out
    }

    /// Apply a partial [`RepoPatch`] atomically (#21).
    ///
    /// All validation runs on a cloned candidate *before* the live state is
    /// touched, so an invalid patch (immutable identity mismatch, blank branch,
    /// or an illegal mode transition) leaves the stored config byte-for-byte
    /// unchanged. The validated candidate is persisted via the atomic
    /// temp-file + rename path and a `repo.updated` event is published.
    pub fn update_repo(&self, owner: &str, name: &str, patch: &RepoPatch) -> CpResult<RepoConfig> {
        let key = repo_key(owner, name);
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;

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

        // Validation succeeded: commit the candidate, persist, and announce.
        st.config = candidate.clone();
        // A cutover to Primary must not leave a stale shadow_read_only snapshot
        // serving `/shadow/status`. Drop it so the endpoint reports no status
        // (the HTTP layer maps the absent snapshot to 404).
        if candidate.mode == RepoModeKind::Primary {
            st.shadow = None;
        }
        self.persist(st)?;
        self.publish_locked(
            &mut inner,
            &key,
            "repo.updated",
            serde_json::to_value(&candidate)?,
        );
        Ok(candidate)
    }

    // -- metrics -----------------------------------------------------------

    /// Apply one or more counter increments to a repo and persist the document
    /// atomically. The closure receives the durable [`RepoMetrics`] so callers
    /// can bump several counters in a single persist (e.g. a train execution
    /// plus its landed changes).
    pub fn bump_metrics(
        &self,
        owner: &str,
        name: &str,
        apply: impl FnOnce(&mut RepoMetrics),
    ) -> CpResult<()> {
        let key = repo_key(owner, name);
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        apply(&mut st.metrics);
        self.persist(st)
    }

    /// Clone every persisted repo state (used to build the metrics document).
    #[must_use]
    pub fn all_states(&self) -> Vec<RepoState> {
        let inner = self.inner.read().expect("store lock poisoned");
        let mut out: Vec<RepoState> = inner.repos.values().cloned().collect();
        out.sort_by_key(|st| st.config.full_name());
        out
    }

    /// Unregister a repository and delete ONLY its CP state document
    /// (`cp-state/<owner>/<repo>.json`). The Data Plane bare ODB directory on
    /// disk is intentionally never touched, so this is a safe metadata delete
    /// with zero Git-data loss risk.
    pub fn delete_repo(&self, owner: &str, name: &str) -> CpResult<String> {
        let key = repo_key(owner, name);
        let mut inner = self.inner.write().expect("store lock poisoned");
        if inner.repos.remove(&key).is_none() {
            return Err(CpError::NotFound(key));
        }
        inner.events.remove(&key);
        inner.subs.remove(&key);
        let state_file = self.state_path(owner, name);
        if state_file.is_file() {
            fs::remove_file(&state_file)?;
        }
        Ok(key)
    }

    // -- protected-path approvals (#29) ------------------------------------

    /// Persist a newly issued one-time approval.
    pub fn add_approval(&self, approval: ProtectedApproval) -> CpResult<()> {
        let key = repo_key(&approval.owner, &approval.name);
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        st.approvals.push(approval);
        self.persist(st)
    }

    /// Find a matching unconsumed, unexpired approval without consuming it.
    #[must_use]
    pub fn find_approval(
        &self,
        owner: &str,
        name: &str,
        ref_name: &str,
        head_oid: &str,
        token_sha256: &str,
        now_unix: i64,
    ) -> Option<ProtectedApproval> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner.repos.get(&key)?;
        st.approvals
            .iter()
            .find(|a| {
                !a.consumed
                    && a.token_sha256 == token_sha256
                    && a.ref_name == ref_name
                    && a.head_oid == head_oid
                    && !a.expires_at.is_expired_at(now_unix)
            })
            .cloned()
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
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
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
            self.persist(st)?;
        }
        Ok(consumed)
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

    /// Mint the next monotonic fencing epoch.
    pub fn next_ref_epoch(&self, owner: &str, name: &str) -> CpResult<u64> {
        let key = repo_key(owner, name);
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        st.ref_epoch += 1;
        let epoch = st.ref_epoch;
        self.persist(st)?;
        Ok(epoch)
    }

    /// Raise the epoch to at least `term` (Quorum failover).
    pub fn advance_ref_epoch(&self, owner: &str, name: &str, term: u64) -> CpResult<u64> {
        let key = repo_key(owner, name);
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        if term > st.ref_epoch {
            st.ref_epoch = term;
            self.persist(st)?;
        }
        Ok(st.ref_epoch)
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
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        if term > st.spawn_quorum_term {
            st.spawn_quorum_term = term;
            self.persist(st)?;
        }
        Ok(st.spawn_quorum_term)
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

    /// Record `epoch` as the highest accepted lease epoch for `task_slug`.
    /// Lower replays are ignored; the map only ever moves forward.
    pub fn record_spawn_task_epoch(
        &self,
        owner: &str,
        name: &str,
        task_slug: &str,
        epoch: u64,
    ) -> CpResult<u64> {
        let key = repo_key(owner, name);
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        let prev = st.spawn_task_epochs.get(task_slug).copied().unwrap_or(0);
        if epoch > prev {
            st.spawn_task_epochs.insert(task_slug.to_string(), epoch);
            self.persist(st)?;
        }
        Ok(prev.max(epoch))
    }

    // -- changes -----------------------------------------------------------

    /// Insert or update a change, assigning a number / change id as needed.
    pub fn upsert_change(&self, owner: &str, name: &str, mut c: Change) -> CpResult<Change> {
        let key = repo_key(owner, name);
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;

        if c.updated_at.is_zero() {
            c.updated_at = timex::now();
        }
        if c.target_branch.is_empty() {
            c.target_branch = st.config.default_branch.clone();
        }

        let mut matched = None;
        for (i, existing) in st.changes.iter().enumerate() {
            let match_num = c.number > 0 && existing.number == c.number;
            let match_id = !c.change_id.is_empty() && existing.change_id == c.change_id;
            let match_ref = c.number == 0
                && c.change_id.is_empty()
                && !c.source_ref.is_empty()
                && existing.source_ref == c.source_ref
                && matches!(
                    existing.state,
                    ChangeStateKind::Open | ChangeStateKind::Queued
                );
            if match_num || match_id || match_ref {
                matched = Some(i);
                break;
            }
        }

        if let Some(i) = matched {
            let existing_num = st.changes[i].number;
            let existing_id = st.changes[i].change_id.clone();
            c.number = existing_num;
            if c.change_id.is_empty() {
                c.change_id = existing_id;
            }
            st.changes[i] = c.clone();
            self.persist(st)?;
            self.publish_locked(
                &mut inner,
                &key,
                "change.updated",
                serde_json::to_value(&c)?,
            );
            return Ok(c);
        }

        if c.number <= 0 {
            c.number = st.next_change_number;
            st.next_change_number += 1;
        } else if c.number >= st.next_change_number {
            st.next_change_number = c.number + 1;
        }
        if c.change_id.is_empty() {
            c.change_id = format!("chg-{}", c.number);
        }
        st.changes.push(c.clone());
        self.persist(st)?;
        self.publish_locked(
            &mut inner,
            &key,
            "change.created",
            serde_json::to_value(&c)?,
        );
        Ok(c)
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

    /// List changes, optionally filtered by state, sorted by number.
    pub fn list_changes(
        &self,
        owner: &str,
        name: &str,
        state_filter: Option<ChangeStateKind>,
    ) -> CpResult<Vec<Change>> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner
            .repos
            .get(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        let mut out: Vec<Change> = st
            .changes
            .iter()
            .filter(|c| state_filter.is_none_or(|s| c.state == s))
            .cloned()
            .collect();
        out.sort_by_key(|c| c.number);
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
        if !req.scope_kind.is_valid() || req.scope_value.trim().is_empty() {
            return Err(CpError::invalid("invalid lease scope"));
        }
        let ttl = if ttl.is_zero() {
            Duration::from_secs(2 * 60 * 60)
        } else {
            ttl
        };
        let key = repo_key(owner, name);
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        let now = timex::now();

        // Drop expired leases in place.
        st.leases.retain(|l| timex::after(&l.expires_at, &now));

        for i in 0..st.leases.len() {
            let existing = st.leases[i].clone();
            if !scopes_overlap(
                existing.scope_kind,
                &existing.scope_value,
                req.scope_kind,
                &req.scope_value,
            ) {
                continue;
            }
            if same_holder(&existing.holder, &req.holder) {
                st.leases[i].expires_at = expiry(ttl);
                let renewed = st.leases[i].clone();
                self.persist(st)?;
                self.publish_locked(
                    &mut inner,
                    &key,
                    "lease.renewed",
                    serde_json::to_value(&renewed)?,
                );
                return Ok(renewed);
            }
            return Err(CpError::LeaseConflict(Box::new(existing)));
        }

        req.id = format!("lease-{}", timex::unix_nanos());
        req.acquired_at = now.clone();
        req.expires_at = expiry(ttl);
        st.leases.push(req.clone());
        self.persist(st)?;
        self.publish_locked(
            &mut inner,
            &key,
            "lease.acquired",
            serde_json::to_value(&req)?,
        );
        Ok(req)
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

    /// Release a lease by id.
    pub fn release_lease(&self, owner: &str, name: &str, lease_id: &str) -> CpResult<()> {
        let key = repo_key(owner, name);
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        let pos = st.leases.iter().position(|l| l.id == lease_id);
        let Some(pos) = pos else {
            return Err(CpError::NotFound(format!("lease {lease_id}")));
        };
        let removed = st.leases.remove(pos);
        self.persist(st)?;
        self.publish_locked(
            &mut inner,
            &key,
            "lease.released",
            serde_json::to_value(&removed)?,
        );
        Ok(())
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
            ttl_seconds.max(1) as u64
        };
        let key = repo_key(owner, name);
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        let now = timex::now();
        let pos = st
            .leases
            .iter()
            .position(|l| l.id == lease_id)
            .ok_or_else(|| CpError::NotFound(format!("lease {lease_id}")))?;
        if !timex::after(&st.leases[pos].expires_at, &now) {
            return Err(CpError::NotFound(format!("lease {lease_id} expired")));
        }
        if !same_holder(&st.leases[pos].holder, caller) {
            return Err(CpError::Forbidden(format!(
                "lease {lease_id} is held by another principal"
            )));
        }
        st.leases[pos].expires_at = expiry(Duration::from_secs(ttl_secs));
        let renewed = st.leases[pos].clone();
        self.persist(st)?;
        self.publish_locked(
            &mut inner,
            &key,
            "lease.renewed",
            serde_json::to_value(&renewed)?,
        );
        Ok(renewed)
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
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        let now = timex::now();
        let matching: Vec<Lease> = st
            .leases
            .iter()
            .filter(|l| lease_matches_change(l, change, &now))
            .cloned()
            .collect();
        if matching.is_empty() {
            return Ok(Vec::new());
        }
        let ids: std::collections::HashSet<&str> = matching.iter().map(|l| l.id.as_str()).collect();
        st.leases.retain(|l| !ids.contains(l.id.as_str()));
        self.persist(st)?;
        for lease in &matching {
            self.publish_locked(
                &mut inner,
                &key,
                "lease.released",
                serde_json::to_value(lease)?,
            );
        }
        Ok(matching)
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
        let mut conflicts = Vec::new();
        for l in leases {
            if same_holder(&l.holder, holder) {
                continue;
            }
            if l.scope_kind == LeaseScopeKind::Issue
                && !claim_issue.is_empty()
                && l.scope_value == claim_issue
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
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;

        if att.recorded_at.is_zero() {
            att.recorded_at = timex::now();
        }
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
            // Go uses hex.EncodeToString(sum[:8]) -> 16 hex chars.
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
        st.attestations.push(att.clone());
        self.persist(st)?;
        self.publish_locked(
            &mut inner,
            &key,
            "attestation.recorded",
            serde_json::to_value(&att)?,
        );
        Ok(att)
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
                Some(prev) if timex::after(&prev.recorded_at, &a.recorded_at) => {}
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
                Some(prev) if timex::after(&prev.recorded_at, &a.recorded_at) => {}
                _ => {
                    by_check.insert(a.check_id.clone(), a.clone());
                }
            }
        }
        let mut out: Vec<Attestation> = by_check.into_values().collect();
        out.sort_by(|a, b| a.check_id.cmp(&b.check_id));
        Ok(out)
    }

    // -- artifacts ---------------------------------------------------------

    /// Record artifact metadata (the byte blob lives in the Data Plane CAS).
    pub fn add_artifact(&self, owner: &str, name: &str, meta: ArtifactMeta) -> CpResult<()> {
        let key = repo_key(owner, name);
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        st.artifacts.push(meta.clone());
        self.persist(st)?;
        self.publish_locked(
            &mut inner,
            &key,
            "artifact.stored",
            serde_json::to_value(&meta)?,
        );
        Ok(())
    }

    /// List artifact metadata, newest-last (append order).
    pub fn list_artifacts(&self, owner: &str, name: &str) -> CpResult<Vec<ArtifactMeta>> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner.repos.get(&key).ok_or(CpError::NotFound(key))?;
        Ok(st.artifacts.clone())
    }

    // -- shadow ------------------------------------------------------------

    /// Replace the current shadow status.
    pub fn update_shadow(&self, owner: &str, name: &str, status: ShadowStatus) -> CpResult<()> {
        let key = repo_key(owner, name);
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        st.shadow = Some(status.clone());
        self.persist(st)?;
        self.publish_locked(
            &mut inner,
            &key,
            "shadow.synced",
            serde_json::to_value(&status)?,
        );
        Ok(())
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
            None => Ok(ShadowStatus {
                repo: st.config.full_name(),
                upstream_url: st.config.upstream_url.clone(),
                mode: st.config.mode,
                last_sync_at: timex::now(),
                last_error: String::new(),
                base_branch: st.config.default_branch.clone(),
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
            }),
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

    /// Atomically persist the PeerReconcile status and broadcast it.
    pub fn update_peer_status(&self, owner: &str, name: &str, status: PeerStatus) -> CpResult<()> {
        let key = repo_key(owner, name);
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;
        st.peer = Some(status.clone());
        self.persist(st)?;
        self.publish_locked(
            &mut inner,
            &key,
            "peer.status",
            serde_json::to_value(&status)?,
        );
        Ok(())
    }

    /// Append a bounded snapshot and reconcile the drift-prediction ledger.
    pub fn record_shadow_snapshot(
        &self,
        owner: &str,
        name: &str,
        snap: ShadowSnapshot,
        active_alerts: &std::collections::BTreeMap<i64, Vec<String>>,
    ) -> CpResult<()> {
        let key = repo_key(owner, name);
        let mut inner = self.inner.write().expect("store lock poisoned");
        let st = inner
            .repos
            .get_mut(&key)
            .ok_or_else(|| CpError::NotFound(key.clone()))?;

        let open_set: std::collections::BTreeSet<i64> = st
            .changes
            .iter()
            .filter(|c| matches!(c.state, ChangeStateKind::Open | ChangeStateKind::Queued))
            .map(|c| c.number)
            .collect();

        let prev_keys: Vec<i64> = st.alerted_pr_notes.keys().copied().collect();
        for pr_num in prev_keys {
            if active_alerts.contains_key(&pr_num) {
                continue;
            }
            let prev_alerts = st.alerted_pr_notes.remove(&pr_num).unwrap_or_default();
            let outcome = if open_set.contains(&pr_num) {
                "conflict_resolved"
            } else {
                "closed_or_merged_after_alert"
            };
            st.drift_ledger.push(DriftHitRecord {
                observed_at: snap.synced_at.clone(),
                pr_number: pr_num,
                base_oid: snap.base_oid.clone(),
                previous_alerts: prev_alerts,
                outcome: outcome.to_string(),
            });
        }
        for (pr_num, notes) in active_alerts {
            st.alerted_pr_notes.insert(*pr_num, notes.clone());
        }

        st.shadow_history.push(snap);
        if st.shadow_history.len() > 500 {
            let drain = st.shadow_history.len() - 500;
            st.shadow_history.drain(0..drain);
        }
        if st.drift_ledger.len() > 500 {
            let drain = st.drift_ledger.len() - 500;
            st.drift_ledger.drain(0..drain);
        }
        self.persist(st)
    }

    /// Build the rolling shadow report.
    pub fn get_shadow_report(&self, owner: &str, name: &str) -> CpResult<ShadowReport> {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        let st = inner.repos.get(&key).ok_or(CpError::NotFound(key))?;

        let mut rep = ShadowReport {
            repo: st.config.full_name(),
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
            recent_snapshots: Vec::new(),
            drift_ledger: st.drift_ledger.clone(),
        };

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

    /// Highest buffered event sequence for a repo (0 when it has none). Used
    /// by the SSE live-tail mode when `since` is omitted.
    #[must_use]
    pub fn latest_event_seq(&self, owner: &str, name: &str) -> i64 {
        let key = repo_key(owner, name);
        let inner = self.inner.read().expect("store lock poisoned");
        inner
            .events
            .get(&key)
            .and_then(|hist| hist.last().map(|e| e.seq))
            .unwrap_or(0)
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
                // Non-blocking drop on a full buffer, exactly like Go's select/default.
                let _ = tx.try_send(ev.clone());
            }
        }
        ev
    }
}

// -- free helpers ---------------------------------------------------------

/// Copy every `Some` field of `patch` onto `candidate`. Identity fields are
/// intentionally not applied here (the caller validates them against the URL).
fn apply_repo_patch(candidate: &mut RepoConfig, patch: &RepoPatch) -> CpResult<()> {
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
    if let Some(prefixes) = &patch.hide_ref_prefixes {
        candidate.hide_ref_prefixes = prefixes.clone();
    }
    if let Some(paths) = &patch.hotspot_paths {
        candidate.hotspot_paths = paths.clone();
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
    Ok(())
}

fn repo_key(owner: &str, name: &str) -> String {
    format!("{owner}/{name}")
}

fn expiry(ttl: Duration) -> graft_core::model::Timestamp {
    // Duration -> Timestamp via RFC3339 arithmetic is not exposed; build the
    // future instant from SystemTime then render/parse to reuse the parser.
    let future = std::time::SystemTime::now() + ttl;
    let secs = future
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let nanos = future
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let (y, m, d) = civil_from_secs(secs);
    let sod = secs % 86_400;
    graft_core::model::Timestamp::utc(
        y,
        m,
        d,
        (sod / 3600) as u32,
        ((sod % 3600) / 60) as u32,
        (sod % 60) as u32,
        nanos,
    )
}

fn civil_from_secs(secs: u64) -> (i32, u32, u32) {
    let days = (secs / 86_400) as i64;
    // Howard Hinnant civil-from-days (same algorithm as graft-core).
    let z = days + 719_468;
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
    (y as i32, m as u32, d as u32)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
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
            Some(b) => timex::after(&a.recorded_at, &b.recorded_at),
        };
        if replace {
            best = Some(a.clone());
        }
    }
    best
}

fn scopes_overlap(k1: LeaseScopeKind, v1: &str, k2: LeaseScopeKind, v2: &str) -> bool {
    if k1 != k2 {
        return false;
    }
    if k1 == LeaseScopeKind::Issue {
        return v1 == v2;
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
            let num = change.number.to_string();
            lease.scope_value == num || lease.scope_value == format!("#{num}")
        }
        LeaseScopeKind::PathPrefix => change
            .touched_paths
            .iter()
            .any(|p| path_prefix_overlaps(&lease.scope_value, p)),
    }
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

fn load_all(base: &Path) -> CpResult<HashMap<String, RepoState>> {
    let mut repos = HashMap::new();
    let owners = match fs::read_dir(base) {
        Ok(it) => it,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(repos),
        Err(e) => return Err(e.into()),
    };
    for owner_entry in owners {
        let owner_entry = owner_entry?;
        if !owner_entry.file_type()?.is_dir() {
            continue;
        }
        let owner_dir = owner_entry.path();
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
            let raw = fs::read(&sp)?;
            let mut value: serde_json::Value = serde_json::from_slice(&raw)
                .map_err(|e| CpError::Corrupt(format!("corrupt state {}: {e}", sp.display())))?;
            normalize_go_json(&mut value);
            let mut st: RepoState = serde_json::from_value(value)
                .map_err(|e| CpError::Corrupt(format!("corrupt state {}: {e}", sp.display())))?;
            if st.next_change_number <= 0 {
                st.next_change_number = 1;
            }
            let key = st.config.full_name();
            repos.insert(key, st);
        }
    }
    Ok(repos)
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
}
