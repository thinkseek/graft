//! Rust port of `internal/dataplane/dataplane.go`: the data-plane owner of bare
//! Git ODBs, federation refs, CAS artifacts and the fencing epoch watermark.
//!
//! `DataPlane` implements [`graft_core::DataPlaneClient`] (all 19 methods).
//! It holds no business state beyond the persisted fencing epochs and the
//! injected control-plane handle.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use graft_core::federation::verify_cob;
use graft_core::model::{ArtifactMeta, PeerRelation, Principal, Role, Timestamp, valid_segment};
use graft_core::text::hex_encode;
use graft_core::traits::{ControlPlaneClient, DataPlaneClient, RpcError};
use graft_core::wire::{
    AuthorizeGitRequest, AuthorizeGitResponse, BatchMergeTreeRequest, BatchMergeTreeResponse,
    BatchReadBlobsRequest, BatchReadBlobsResponse, BundleRefreshOutcome, COBListRequest,
    COBListResponse, COBWriteRequest, COBWriteResponse, ChainMergeTreeRequest,
    ChainMergeTreeResponse, CommitInfoRequest, CommitMeta, CommitTreeRequest, CommitTreeResponse,
    DiffMode, DiffRequest, DiffResponse, EnsureRepoRequest, FailoverRequest, FailoverResponse,
    HookRequest, HookResponse, LandRequest, LandResponse, ListCommitsRequest, ListCommitsResponse,
    ListTreeRequest, ListTreeResponse, MaintainRequest, MaintainResponse, MergeTreeJob,
    PatchDiffRequest, PatchDiffResponse, PeerProbeRequest, PeerProbeResponse, PeerSyncRequest,
    PeerSyncResponse, ReadBlobPreviewRequest, ReadBlobPreviewResponse, ReadBlobRequest,
    ReadBlobResponse, RepoKey, ResolveRefRequest, ResolveRefResponse, ScanRequest, ScanResponse,
    ScanTreeRequest, ShadowFetchRequest, ShadowFetchResponse, SpawnBundleIngestDPRequest,
    SpawnBundleIngestDPResponse, TreeScanFinding, TreeScanOutcome, TreeScanReport, TreeScanScope,
    UpdateRefRequest, UpstreamPushRequest, UpstreamPushResponse,
};

use crate::gitexec::{self, ZERO_OID};
use crate::hooks;
use crate::read_cache::{self, OdbKey, OdbOp, OdbReadCache, RefKind};

#[derive(Clone)]
enum TreeBacking {
    Empty {},
    Loose(PathBuf),
    Packed {},
}

fn is_canonical_tree_spec(spec: &str) -> bool {
    let base = spec.strip_suffix("^{tree}").unwrap_or(spec);
    gitexec::is_hex_oid(base)
}

fn loose_object_path(git_dir: &Path, oid: &str) -> Option<PathBuf> {
    if oid.len() < 4 || !gitexec::is_hex_oid(oid) {
        return None;
    }
    let p = git_dir.join("objects").join(&oid[..2]).join(&oid[2..]);
    p.is_file().then_some(p)
}

fn str_vec_bytes(v: &[String]) -> usize {
    v.iter().map(|s| s.len() + 24).sum()
}

fn diff_mode_tag(mode: DiffMode) -> u8 {
    match mode {
        DiffMode::FallbackTwoDot {} => 0,
        DiffMode::RequireMergeBase {} => 1,
        DiffMode::MergeBaseOnly {} => 2,
    }
}

/// Resolve `rev` to a canonical OID without spawning extra subprocesses on
/// legacy `files`-backend repos: hex OIDs pass through directly (only validated
/// entries ever populate the cache), while reftable repos resolve through the
/// atomic `tables.list`-stamped cache.
fn resolve_cache_oid(
    git_dir_path: &Path,
    git_dir: &str,
    rev: &str,
    kind: RefKind,
) -> Option<String> {
    if gitexec::is_hex_oid(rev) {
        return Some(rev.to_string());
    }
    read_cache::reftable_stamp(git_dir_path)?;
    match kind {
        RefKind::Ref {} => match gitexec::resolve_ref(git_dir, &[], rev) {
            Ok((oid, true)) if !oid.is_empty() => Some(oid),
            _ => None,
        },
        RefKind::Commit {} => gitexec::resolve_commit_oid(git_dir, &[], rev).ok(),
        RefKind::Tree {} => gitexec::resolve_commit_oid(git_dir, &[], rev)
            .or_else(|_| gitexec::resolve_tree_oid(git_dir, &[], rev))
            .ok(),
    }
}

/// Emit one RFC3339-prefixed runtime warning to stderr (same format as the CP
/// log helper) so the all-in-one `graftd.log` is fully time-searchable.
fn log_runtime(message: &str) {
    eprintln!("{} {message}", Timestamp::now_utc().to_rfc3339_secs_utc());
}

/// Persisted fencing epoch + sequencer identity (mirrors `persistedEpoch`).
///
/// `epoch` tracks the monotonic CP ref-mutation fencing sequence while
/// `failover_term` tracks verified quorum failover terms independently so
/// ordinary ref mutation churn cannot block a later failover and vice versa.
/// Legacy `epoch.meta` files deserialize `failover_term` as 0.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct PersistedEpoch {
    pub epoch: u64,
    #[serde(default)]
    pub failover_term: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cert_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub node_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub boot_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub leader_pub_key: String,
}

struct Inner {
    base_url: String,
    public_origin: String,
    trust_proxy: bool,
    cp: Option<Arc<dyn ControlPlaneClient>>,
    epochs: BTreeMap<String, PersistedEpoch>,
}

const BLOB_SCAN_CACHE_MAX_ENTRIES: usize = 262_144;
const TREE_SCAN_SNAPSHOT_MAX: usize = 8;
const TREE_SCAN_SNAPSHOT_MAX_BYTES: usize = 48 * 1024 * 1024;
const TREE_SCAN_SNAPSHOT_MAX_ENTRIES: u64 = 250_000;
const TREE_SCAN_DIFF_MAX_CHANGES: usize = 5_000;
type BlobScanKey = ([u8; 20], [u8; 32]);
type BlobScanCache = (
    HashMap<BlobScanKey, (gitexec::BlobScanVerdict, u64)>,
    std::collections::VecDeque<BlobScanKey>,
);
type TreeSnapshotKey = (PathBuf, [u8; 32]);

struct ScanTreeCtx<'a> {
    path: &'a Path,
    dir: &'a str,
    req: &'a ScanTreeRequest,
    rules: &'a [graft_core::policy::CompiledCustomRule],
    config_digest: [u8; 32],
    blob_digest: [u8; 32],
    max_blob: u64,
    cap: usize,
    start: Instant,
}

struct ScanBatchOut {
    verdicts: HashMap<String, gitexec::BlobScanVerdict>,
    scanned: u64,
    cached: u64,
    bytes: u64,
    budget_truncated: bool,
}

/// Compact per-(repo, config) full-tree scan snapshot enabling `O(changed)`
/// incremental Merkle updates via `git diff-tree` without re-walking `ls-tree`.
/// Internal maps use raw Git path bytes (`Vec<u8>`) to avoid lossy UTF-8 collisions.
struct TreeScanSnapshot {
    env: read_cache::RepoEnvStamp,
    tree_oid: String,
    total_entries: u64,
    excluded_paths: u64,
    oversized_paths: std::collections::BTreeSet<Vec<u8>>,
    binary_paths: std::collections::BTreeSet<Vec<u8>>,
    findings_by_path: BTreeMap<Vec<u8>, TreeScanFinding>,
    oid_counts: HashMap<[u8; 20], u32>,
}

fn snap_bytes(s: &TreeScanSnapshot) -> usize {
    let path_sum =
        |set: &std::collections::BTreeSet<Vec<u8>>| set.iter().map(|p| p.len() + 32).sum::<usize>();
    s.oid_counts.len() * 48
        + path_sum(&s.oversized_paths)
        + path_sum(&s.binary_paths)
        + s.findings_by_path
            .iter()
            .map(|(k, f)| k.len() + f.path.len() + f.rule_id.len() + 128)
            .sum::<usize>()
        + 512
}

fn scan_outcome(
    ctx: &ScanTreeCtx<'_>,
    budget_truncated: bool,
    findings_capped: bool,
    findings_empty: bool,
    oversized_blobs: u64,
) -> TreeScanOutcome {
    use graft_core::reconcile_gates_verified::{
        GraftReconcileGatesScanOutcome, graft_reconcile_gates_decide_tree_scan_outcome,
    };
    let was_truncated =
        budget_truncated || findings_capped || (findings_empty && oversized_blobs > 0);
    match graft_reconcile_gates_decide_tree_scan_outcome(was_truncated, !findings_empty) {
        GraftReconcileGatesScanOutcome::Truncated => TreeScanOutcome::Truncated {
            reason: if budget_truncated {
                format!(
                    "exceeded max_scan_bytes={} or deadline",
                    ctx.req.max_scan_bytes
                )
            } else if findings_capped {
                format!("findings capped at {}", ctx.cap)
            } else {
                format!(
                    "{oversized_blobs} blob(s) > max_blob_bytes={}",
                    ctx.max_blob
                )
            },
        },
        GraftReconcileGatesScanOutcome::Findings => TreeScanOutcome::Findings {},
        GraftReconcileGatesScanOutcome::Clean => TreeScanOutcome::Clean {},
    }
}

fn cached_scan_hit(
    mut rep: TreeScanReport,
    rev_oid: String,
    merge_base_oid: String,
    start: Instant,
) -> TreeScanReport {
    rep.rev_oid = rev_oid;
    rep.merge_base_oid = merge_base_oid;
    rep.cached_blobs = rep.cached_blobs.saturating_add(rep.scanned_blobs);
    rep.scanned_blobs = 0;
    rep.scanned_bytes = 0;
    rep.duration_ms = start.elapsed().as_millis() as u64;
    rep
}

fn tree_scan_report_bytes(r: &TreeScanReport) -> usize {
    r.findings
        .iter()
        .map(|f| f.path.len() + f.blob_oid.len() + f.code.len() + f.rule_id.len() + 96)
        .sum::<usize>()
        + 512
}

fn decode_sha1_oid(hex: &str) -> Option<[u8; 20]> {
    (hex.len() == 40).then_some(())?;
    let mut out = [0u8; 20];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// The production data plane.
pub struct DataPlane {
    data_dir: PathBuf,
    repos_root: PathBuf,
    artifacts_root: PathBuf,
    hook_binary: PathBuf,
    internal_token: String,
    require_internal_auth: AtomicBool,
    hook_token: String,
    inner: RwLock<Inner>,
    epoch_locks: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
    ensured_repos: RwLock<HashMap<String, (String, String, String)>>,
    read_cache: OdbReadCache,
    blob_scan_cache: RwLock<BlobScanCache>,
    tree_scan_snapshots: RwLock<std::collections::VecDeque<(TreeSnapshotKey, TreeScanSnapshot)>>,
}

impl DataPlane {
    /// Construct a data plane rooted at `data_dir`.
    pub fn new(
        data_dir: impl Into<PathBuf>,
        base_url: String,
        internal_token: String,
        cp: Option<Arc<dyn ControlPlaneClient>>,
        graftd_bin: Option<PathBuf>,
    ) -> Result<Self, String> {
        let data_dir = data_dir.into();
        let repos_root = data_dir.join("dp-repos");
        fs::create_dir_all(&repos_root).map_err(|e| format!("mkdir dp-repos: {e}"))?;
        let artifacts_root = data_dir.join("dp-artifacts");
        fs::create_dir_all(&artifacts_root).map_err(|e| format!("mkdir dp-artifacts: {e}"))?;

        let hook_binary = graftd_bin.unwrap_or_else(hooks::default_hook_binary);
        let hook_token = random_hex_token()?;

        let dp = DataPlane {
            data_dir,
            repos_root,
            artifacts_root,
            hook_binary,
            internal_token,
            require_internal_auth: AtomicBool::new(false),
            hook_token,
            inner: RwLock::new(Inner {
                base_url: base_url.trim_end_matches('/').to_string(),
                public_origin: base_url.trim_end_matches('/').to_string(),
                trust_proxy: false,
                cp,
                epochs: BTreeMap::new(),
            }),
            epoch_locks: Mutex::new(BTreeMap::new()),
            ensured_repos: RwLock::new(HashMap::new()),
            read_cache: read_cache::new_odb_cache(),
            blob_scan_cache: RwLock::default(),
            tree_scan_snapshots: RwLock::default(),
        };
        dp.load_persisted_epochs();
        Ok(dp)
    }

    /// Install / replace the control-plane client.
    pub fn set_cp(&self, cp: Arc<dyn ControlPlaneClient>) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.cp = Some(cp);
    }

    /// Update the externally reachable base URL used for bundle/hook URLs.
    pub fn set_base_url(&self, base_url: String) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.base_url = base_url.trim_end_matches('/').to_string();
    }

    fn get_odb<T: Clone + Send + Sync + 'static>(&self, key: &OdbKey) -> Option<T> {
        self.read_cache
            .get(key)
            .and_then(|v| v.downcast_ref::<T>().cloned())
    }

    fn odb_cached<T: Clone + Send + Sync + 'static>(
        &self,
        key: Option<OdbKey>,
        size_of: impl FnOnce(&T) -> usize,
        compute: impl FnOnce() -> Result<T, RpcError>,
    ) -> Result<T, RpcError> {
        if let Some(ref k) = key
            && let Some(hit) = self.get_odb::<T>(k)
        {
            return Ok(hit);
        }
        let val = compute()?;
        if let Some(k) = key
            && read_cache::repo_env_stamp(&k.0.git_dir).as_ref() == Some(&k.0)
            && k.1.pack_stamp_fresh(&k.0.git_dir)
        {
            self.read_cache.put(k, Arc::new(val.clone()), size_of(&val));
        }
        Ok(val)
    }

    fn shadow_fetch_targeted(
        &self,
        req: &ShadowFetchRequest,
        git_dir_path: &Path,
        git_dir: &str,
        network_prefix: &[String],
    ) -> Result<ShadowFetchResponse, RpcError> {
        if req.targeted_refspecs.len() > 8 {
            return Err(RpcError::BadRequest(
                "targeted_refspecs limited to 8 entries".to_string(),
            ));
        }
        let mut validated = Vec::with_capacity(req.targeted_refspecs.len());
        let mut pr_nums = Vec::new();
        for spec in &req.targeted_refspecs {
            let Some(rest) = spec.strip_prefix('+') else {
                return Err(RpcError::BadRequest(format!(
                    "targeted refspec must start with '+': {spec}"
                )));
            };
            let Some((src, dst)) = rest.split_once(':') else {
                return Err(RpcError::BadRequest(format!(
                    "targeted refspec must be +src:dst: {spec}"
                )));
            };
            let safe_name = |r: &str| -> bool {
                !r.is_empty()
                    && r.len() <= 256
                    && !r.starts_with('-')
                    && !r.ends_with('/')
                    && !r.contains("..")
                    && !r.contains("@{")
                    && !r.bytes().any(|b| {
                        b <= b' '
                            || b == 0x7f
                            || matches!(b, b'*' | b'?' | b'[' | b'~' | b'^' | b':' | b'\\')
                    })
            };
            if !safe_name(src) || !safe_name(dst) {
                return Err(RpcError::BadRequest(format!(
                    "invalid targeted refspec: {spec}"
                )));
            }
            let allowed_pair = if src == dst {
                let not_hidden = !src.starts_with("refs/graft/")
                    && matched_prefix(src, &req.hide_ref_prefixes).is_none();
                let is_pr = src
                    .strip_prefix("refs/pull/")
                    .and_then(|s| s.split_once('/'))
                    .is_some_and(|(num, tail)| {
                        !num.is_empty()
                            && num.bytes().all(|b| b.is_ascii_digit())
                            && matches!(tail, "head" | "merge")
                    });
                not_hidden
                    && (is_pr
                        || src
                            .strip_prefix("refs/heads/")
                            .is_some_and(|s| !s.is_empty() && !s.starts_with("refs/"))
                        || src
                            .strip_prefix("refs/tags/")
                            .is_some_and(|s| !s.is_empty() && !s.starts_with("refs/")))
            } else if let Some(num_str) = src
                .strip_prefix("refs/pull/")
                .and_then(|s| s.strip_suffix("/head"))
                && !num_str.is_empty()
                && num_str.bytes().all(|b| b.is_ascii_digit())
                && dst == format!("refs/graft/upstream-pr/{num_str}")
            {
                if let Ok(n) = num_str.parse::<i64>() {
                    pr_nums.push(n);
                }
                true
            } else {
                false
            };
            if !allowed_pair {
                return Err(RpcError::BadRequest(format!(
                    "disallowed targeted refspec: {spec}"
                )));
            }
            validated.push(spec.clone());
        }

        let run_one = |specs: &[String]| -> Result<(), String> {
            let mut args = network_prefix.to_vec();
            args.extend([
                "fetch".to_string(),
                "--no-tags".to_string(),
                "--".to_string(),
                req.upstream_url.clone(),
            ]);
            args.extend(specs.iter().cloned());
            gitexec::must_run(git_dir, &[], &args).map(|_| ())
        };
        let mut warnings = Vec::new();
        let mut fetched_any = false;
        match run_one(&validated) {
            Ok(()) => fetched_any = true,
            Err(e) if validated.len() == 1 => return Err(internal_err(e)),
            Err(batch_err) => {
                // Avoid re-fetching remote refs upstream already reported missing
                // (e.g. conflicted PRs without `refs/pull/N/merge`), and delete any
                // stale local mirror of that missing ref so read-through stays fresh.
                let mut remaining = Vec::with_capacity(validated.len());
                for spec in &validated {
                    let src_dst = spec.strip_prefix('+').and_then(|s| s.split_once(':'));
                    if let Some((src, dst)) = src_dst
                        && batch_err.lines().any(|l| {
                            l.trim()
                                .ends_with(&format!("couldn't find remote ref {src}"))
                        })
                    {
                        let _ = gitexec::run(
                            git_dir,
                            &[],
                            &["update-ref".into(), "-d".into(), dst.into()],
                        );
                        warnings.push(format!("{spec}: remote ref missing"));
                        continue;
                    }
                    remaining.push(spec.clone());
                }
                if !remaining.is_empty() {
                    let retry_batch =
                        remaining.len() < validated.len() && run_one(&remaining).is_ok();
                    if retry_batch {
                        fetched_any = true;
                    } else {
                        for spec in &remaining {
                            match run_one(std::slice::from_ref(spec)) {
                                Ok(()) => fetched_any = true,
                                Err(e) => warnings.push(format!("{spec}: {e}")),
                            }
                        }
                    }
                }
                if !fetched_any {
                    return Err(internal_err(if warnings.is_empty() {
                        batch_err
                    } else {
                        warnings.join("; ")
                    }));
                }
            }
        }

        if fetched_any {
            read_cache::invalidate_repo_refs(git_dir_path);
            self.read_cache.retain(|k| k.0.git_dir != git_dir_path);
            gitexec::write_commit_graph_incremental(git_dir);
        }
        let branch_ref = format!("refs/heads/{}", req.default_branch);
        let base_oid = gitexec::resolve_ref(git_dir, &[], &branch_ref)
            .map(|(o, _)| o)
            .unwrap_or_default();
        let mut pr_heads = BTreeMap::new();
        for n in pr_nums {
            let r = format!("refs/graft/upstream-pr/{n}");
            if let Ok((oid, true)) = gitexec::resolve_ref(git_dir, &[], &r)
                && !oid.is_empty()
            {
                pr_heads.insert(n, oid);
            }
        }
        Ok(ShadowFetchResponse {
            base_oid,
            upstream_ref_count: 0,
            kept_ref_count: 0,
            hidden_ref_count: 0,
            hidden_prefix_counts: BTreeMap::new(),
            kept_refs: Vec::new(),
            pr_heads,
            pruned_pr_refs: 0,
            pr_fetch_warnings: warnings,
            repo_disk_bytes: 0,
        })
    }

    /// Update the externally reachable public origin (e.g. `https://...` in
    /// TLS mode where `base_url` points to the loopback plain-HTTP hook bridge).
    pub fn set_public_origin(&self, origin: String) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.public_origin = origin.trim_end_matches('/').to_string();
    }

    /// Configure whether forwarded proxy headers (`X-Forwarded-*`) are trusted.
    pub fn set_trust_proxy(&self, trust: bool) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.trust_proxy = trust;
    }

    /// Current public origin (falls back to `base_url` if unset).
    #[must_use]
    pub fn public_origin(&self) -> String {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if inner.public_origin.is_empty() {
            inner.base_url.clone()
        } else {
            inner.public_origin.clone()
        }
    }

    /// Whether forwarded proxy headers are trusted.
    #[must_use]
    pub fn trust_proxy(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .trust_proxy
    }

    /// Current base URL.
    #[must_use]
    pub fn base_url(&self) -> String {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .base_url
            .clone()
    }

    /// Internal token used for CP→DP RPC authentication.
    #[must_use]
    pub fn internal_token(&self) -> &str {
        &self.internal_token
    }

    /// Require a non-empty internal token for `/internal/dp/*` even in
    /// dev-open mode once strict auth or tokens are configured. The daemon
    /// pairs this with a synthesized internal token so the empty-token bypass
    /// can never stay active on a token-protected deployment.
    pub fn set_require_internal_auth(&self, require: bool) {
        self.require_internal_auth.store(require, Ordering::SeqCst);
    }

    /// Whether `/internal/dp/*` must reject empty internal tokens.
    #[must_use]
    pub fn require_internal_auth(&self) -> bool {
        self.require_internal_auth.load(Ordering::SeqCst)
    }

    /// Per-install hook bridge shared secret.
    #[must_use]
    pub fn hook_token(&self) -> &str {
        &self.hook_token
    }

    /// Root data directory.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Bare git directory for `owner/name`: `<data>/dp-repos/<owner>/<name>/repo.git`.
    #[must_use]
    pub fn git_dir(&self, owner: &str, name: &str) -> PathBuf {
        self.repo_dir(owner, name).join("repo.git")
    }

    /// Per-repo working directory.
    #[must_use]
    pub fn repo_dir(&self, owner: &str, name: &str) -> PathBuf {
        self.repos_root.join(owner).join(name)
    }

    #[must_use]
    pub fn hooks_dir(&self, owner: &str, name: &str) -> PathBuf {
        self.repo_dir(owner, name).join("hooks")
    }

    #[must_use]
    pub fn bundles_dir(&self, owner: &str, name: &str) -> PathBuf {
        self.repo_dir(owner, name).join("bundles")
    }

    /// CAS artifact directory `<data>/dp-artifacts/<owner>/<name>`.
    #[must_use]
    pub fn artifacts_dir(&self, owner: &str, name: &str) -> PathBuf {
        self.artifacts_root.join(owner).join(name)
    }

    fn epoch_path(&self, owner: &str, name: &str) -> PathBuf {
        self.repo_dir(owner, name).join("epoch.meta")
    }

    /// Full hook-bridge URL advertised to git child processes.
    #[must_use]
    pub fn hook_bridge_url(&self) -> String {
        let base = self
            .inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .base_url
            .clone();
        format!("{base}/internal/dp/hook-bridge")
    }

    /// Environment assignments injected into spawned `git` Smart HTTP calls so
    /// their hooks call back into this Data Plane. Identity fields are bound
    /// strictly from the Control Plane's authenticated principal — never from
    /// client-supplied headers.
    #[must_use]
    pub fn dphook_env(&self, owner: &str, name: &str, principal: &Principal) -> Vec<String> {
        hook_env_assignments(
            &self.hook_bridge_url(),
            &self.hook_token,
            owner,
            name,
            principal,
        )
    }

    /// Whether a control-plane client is currently installed.
    #[must_use]
    pub fn has_control_plane(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .cp
            .is_some()
    }

    /// Authorize a Git request through the configured control plane.
    ///
    /// `authorization` is the raw client `Authorization` header, forwarded
    /// verbatim so the CP can verify the token. The `actor` label is only a
    /// fallback and is never authoritative.
    pub fn authorize_git(
        &self,
        owner: &str,
        name: &str,
        service: &str,
        actor: &str,
        view: &str,
        authorization: &str,
    ) -> Result<AuthorizeGitResponse, RpcError> {
        let cp = self
            .inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .cp
            .clone()
            .ok_or_else(|| {
                RpcError::Internal("data plane has no control plane configured".into())
            })?;
        cp.authorize_git(AuthorizeGitRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            service: service.to_string(),
            actor: actor.to_string(),
            view: view.to_string(),
            authorization: authorization.to_string(),
        })
    }

    /// Forward a hook bridge request to the control plane.
    pub fn handle_hook_bridge(&self, req: HookRequest) -> Result<HookResponse, RpcError> {
        let cp = self
            .inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .cp
            .clone()
            .ok_or_else(|| RpcError::BadGateway("control plane unavailable".into()))?;
        cp.handle_hook(req)
    }

    /// Resolve a static bundle file path (`list` or `base.bundle`).
    #[must_use]
    pub fn static_bundle_path(&self, owner: &str, name: &str, file: &str) -> Option<PathBuf> {
        if !graft_core::wire::is_valid_bundle_filename(file) {
            return None;
        }
        let p = self.bundles_dir(owner, name).join(file);
        if p.is_file() { Some(p) } else { None }
    }

    pub(crate) fn default_bundle_uri(&self, owner: &str, name: &str) -> String {
        if !self.bundles_dir(owner, name).join("base.bundle").exists() {
            return String::new();
        }
        let base = self
            .inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .base_url
            .clone();
        if base.is_empty() {
            return String::new();
        }
        format!("{base}/{owner}/{name}/bundles/list")
    }

    fn load_persisted_epochs(&self) {
        let Ok(owners) = fs::read_dir(&self.repos_root) else {
            return;
        };
        let mut epochs = self
            .inner
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .epochs
            .clone();
        for owner_entry in owners.flatten() {
            if !owner_entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let owner = owner_entry.file_name().to_string_lossy().to_string();
            let Ok(repos) = fs::read_dir(owner_entry.path()) else {
                continue;
            };
            for repo_entry in repos.flatten() {
                if !repo_entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    continue;
                }
                let name = repo_entry.file_name().to_string_lossy().to_string();
                let meta_path = repo_entry.path().join("epoch.meta");
                let Ok(raw) = fs::read_to_string(&meta_path) else {
                    continue;
                };
                if let Ok(pe) = serde_json::from_str::<PersistedEpoch>(&raw)
                    && (pe.epoch > 0 || pe.failover_term > 0)
                {
                    epochs.insert(format!("{owner}/{name}"), pe);
                }
            }
        }
        self.inner.write().unwrap_or_else(|e| e.into_inner()).epochs = epochs;
    }

    /// Atomically persist an epoch meta file: temp file → fsync → rename →
    /// fsync directory.
    fn save_epoch_locked(
        &self,
        owner: &str,
        name: &str,
        pe: &PersistedEpoch,
    ) -> Result<(), String> {
        let path = self.epoch_path(owner, name);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let raw = serde_json::to_vec_pretty(pe).map_err(|e| e.to_string())?;
        let tmp = path.with_file_name(format!(
            "epoch-{}-{}.tmp",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        {
            let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
            f.write_all(&raw).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        fs::rename(&tmp, &path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            e.to_string()
        })?;
        if let Some(dir) = path.parent()
            && let Ok(df) = fs::File::open(dir)
        {
            let _ = df.sync_all();
        }
        Ok(())
    }

    fn epoch_lock(&self, key: &str) -> Arc<Mutex<()>> {
        let mut map = self
            .epoch_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            map.entry(key.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    fn check_epoch(&self, owner: &str, name: &str, epoch: u64) -> Result<(), RpcError> {
        if epoch == 0 {
            return Ok(());
        }
        let key = format!("{owner}/{name}");
        // Serialize per-repo epoch persistence without holding the global
        // `inner` write lock across disk fsyncs.
        let lock = self.epoch_lock(&key);
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cur = {
            let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
            inner.epochs.get(&key).cloned().unwrap_or_default()
        };
        let current = cur.epoch.max(cur.failover_term);
        if epoch < current {
            return Err(RpcError::StaleEpoch(format!(
                "got {epoch} < current {current} for {key}"
            )));
        }
        if epoch > cur.epoch {
            let mut next = cur;
            next.epoch = epoch;
            self.save_epoch_locked(owner, name, &next)
                .map_err(|e| RpcError::Internal(format!("persist fencing epoch: {e}")))?;
            self.inner
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .epochs
                .insert(key, next);
        }
        Ok(())
    }

    fn refresh_static_bundle(
        &self,
        owner: &str,
        name: &str,
        branch: &str,
    ) -> Result<BundleRefreshOutcome, String> {
        self.refresh_static_bundle_with_limit(owner, name, branch, bundle_max_repo_bytes())
    }

    fn refresh_static_bundle_with_limit(
        &self,
        owner: &str,
        name: &str,
        branch: &str,
        limit_bytes: i64,
    ) -> Result<BundleRefreshOutcome, String> {
        let bdir = self.bundles_dir(owner, name);
        let git_dir = self.git_dir(owner, name).display().to_string();
        let repo_bytes = gitexec::dir_disk_bytes(&git_dir);
        if let BundleBudgetVerdict::ExceedsBudget {
            repo_bytes,
            limit_bytes,
        } = evaluate_bundle_budget(repo_bytes, limit_bytes)
        {
            let (reclaimed_files, reclaimed_bytes) = reclaim_stale_bundles(&bdir);
            log_runtime(&format!(
                "graft-dp: refresh_static_bundle {owner}/{name} skipped: repo_bytes={repo_bytes} > limit_bytes={limit_bytes} reclaimed_files={reclaimed_files} reclaimed_bytes={reclaimed_bytes}"
            ));
            return Ok(BundleRefreshOutcome::SkippedBudget {
                repo_bytes,
                limit_bytes,
                reclaimed_files,
                reclaimed_bytes,
            });
        }

        let branch = if branch.is_empty() { "main" } else { branch };
        fs::create_dir_all(&bdir).map_err(|e| e.to_string())?;
        let base_path = bdir.join("base.bundle");
        let list_path = bdir.join("list");
        let manifest_path = bdir.join("manifest.json");
        let head_oid = gitexec::resolve_ref(&git_dir, &[], &format!("refs/heads/{branch}"))
            .ok()
            .and_then(|(oid, found)| found.then_some(oid))
            .ok_or_else(|| format!("branch refs/heads/{branch} not found"))?;

        let max_inc = bundle_max_incrementals();
        let prev = load_bundle_manifest(&manifest_path);

        // Fast no-op when tip has not moved and all active bundle files are intact.
        if let Some(ref m) = prev
            && m.last_oid == head_oid
            && base_path.is_file()
            && list_path.is_file()
            && m.incrementals
                .iter()
                .all(|inc| bdir.join(&inc.file).is_file())
        {
            prune_unreferenced_bundles(&bdir, m);
            return Ok(BundleRefreshOutcome::Refreshed {
                bundle_bytes: m.total_bytes(),
                bundle_uri: self.default_bundle_uri(owner, name),
            });
        }

        // Try incremental bundle when base is intact, chain is below count and
        // size rotation thresholds, and previous tip is an ancestor of head.
        let mut next_manifest = prev.and_then(|mut m| {
            let inc_bytes: i64 = m.incrementals.iter().map(|i| i.size).sum();
            let can_extend = base_path.is_file()
                && m.incrementals.len() < max_inc
                && inc_bytes < m.base_size
                && !m.last_oid.is_empty()
                && m.last_oid != head_oid
                && m.incrementals.iter().all(|i| bdir.join(&i.file).is_file())
                && gitexec::is_ancestor(&git_dir, &m.last_oid, &head_oid).unwrap_or(false);
            if !can_extend {
                return None;
            }
            let tok = m.next_token.max(m.base_token.saturating_add(1));
            let file = format!("inc-{tok}.bundle");
            let inc_path = bdir.join(&file);
            let size = gitexec::create_incremental_bundle(
                &git_dir,
                &m.last_oid,
                branch,
                &inc_path.display().to_string(),
            )
            .ok()?;
            m.incrementals.push(IncrementalBundleEntry {
                file,
                token: tok,
                oid: head_oid.clone(),
                size,
            });
            m.last_oid = head_oid.clone();
            m.next_token = tok.saturating_add(1);
            Some(m)
        });

        // Otherwise perform full base rotation while keeping creationToken strictly monotonic.
        if next_manifest.is_none() {
            let prev_next = load_bundle_manifest(&manifest_path)
                .map(|m| m.next_token)
                .unwrap_or(1);
            let base_tok = prev_next.max(1);
            let base_size =
                gitexec::create_bundle(&git_dir, branch, &base_path.display().to_string())?;
            next_manifest = Some(BundleManifest {
                base_oid: head_oid.clone(),
                base_token: base_tok,
                base_size,
                last_oid: head_oid,
                next_token: base_tok.saturating_add(1),
                incrementals: Vec::new(),
            });
        }

        let manifest = next_manifest.expect("manifest constructed");
        write_bundle_list_and_manifest(&bdir, &manifest)?;
        prune_unreferenced_bundles(&bdir, &manifest);
        Ok(BundleRefreshOutcome::Refreshed {
            bundle_bytes: manifest.total_bytes(),
            bundle_uri: self.default_bundle_uri(owner, name),
        })
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct IncrementalBundleEntry {
    file: String,
    token: u64,
    oid: String,
    size: i64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct BundleManifest {
    base_oid: String,
    base_token: u64,
    base_size: i64,
    last_oid: String,
    next_token: u64,
    #[serde(default)]
    incrementals: Vec<IncrementalBundleEntry>,
}

impl BundleManifest {
    fn total_bytes(&self) -> i64 {
        let inc: i64 = self.incrementals.iter().map(|i| i.size).sum();
        self.base_size.saturating_add(inc)
    }
}

/// Default maximum bare ODB size eligible for static `bundle-uri` generation (512 MiB).
pub const DEFAULT_BUNDLE_MAX_REPO_BYTES: i64 = 512 * 1024 * 1024;

/// Closed outcome evaluating whether a repository's bare ODB fits within the bundle budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleBudgetVerdict {
    WithinBudget { repo_bytes: i64 },
    ExceedsBudget { repo_bytes: i64, limit_bytes: i64 },
}

/// Evaluate whether `repo_bytes` fits within `limit_bytes` (`<= 0` means unlimited).
#[must_use]
pub fn evaluate_bundle_budget(repo_bytes: i64, limit_bytes: i64) -> BundleBudgetVerdict {
    if limit_bytes > 0 && repo_bytes > limit_bytes {
        BundleBudgetVerdict::ExceedsBudget {
            repo_bytes,
            limit_bytes,
        }
    } else {
        BundleBudgetVerdict::WithinBudget { repo_bytes }
    }
}

fn parse_bundle_max_repo_bytes(raw: Option<&str>) -> i64 {
    raw.and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|&n| n >= 0)
        .unwrap_or(DEFAULT_BUNDLE_MAX_REPO_BYTES)
}

/// Configured static bundle repo-size ceiling (`GRAFT_BUNDLE_MAX_REPO_BYTES`, `0` = unlimited).
#[must_use]
pub fn bundle_max_repo_bytes() -> i64 {
    let raw = std::env::var("GRAFT_BUNDLE_MAX_REPO_BYTES").ok();
    parse_bundle_max_repo_bytes(raw.as_deref())
}

fn is_reclaimable_bundle_artifact(name: &str) -> bool {
    name == "base.bundle"
        || name == "list"
        || name == "manifest.json"
        || name == "base.oid"
        || (name.starts_with("inc-") && name.ends_with(".bundle"))
        || name.ends_with(".tmp")
        || name.ends_with(".tmp.lock")
}

fn reclaim_stale_bundles(bdir: &Path) -> (u64, u64) {
    let Ok(dir_meta) = fs::symlink_metadata(bdir) else {
        return (0, 0);
    };
    if !dir_meta.file_type().is_dir() {
        return (0, 0);
    }
    let Ok(rd) = fs::read_dir(bdir) else {
        return (0, 0);
    };
    let mut victims: Vec<(String, PathBuf, u64)> = rd
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).ok()?;
            if !meta.file_type().is_file() {
                return None;
            }
            let name = entry.file_name().to_str()?.to_string();
            is_reclaimable_bundle_artifact(&name).then_some((name, path, meta.len()))
        })
        .collect();
    victims.sort_by(|a, b| (a.0 != "list", &a.0).cmp(&(b.0 != "list", &b.0)));

    let mut removed_files = 0u64;
    let mut removed_bytes = 0u64;
    for (_, path, sz) in victims {
        if fs::remove_file(&path).is_ok() {
            removed_files += 1;
            removed_bytes = removed_bytes.saturating_add(sz);
        }
    }
    (removed_files, removed_bytes)
}

fn bundle_max_incrementals() -> usize {
    std::env::var("GRAFT_BUNDLE_MAX_INCREMENTALS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, 64))
        .unwrap_or(5)
}

fn load_bundle_manifest(path: &Path) -> Option<BundleManifest> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_bundle_list_and_manifest(bdir: &Path, m: &BundleManifest) -> Result<(), String> {
    use std::fmt::Write as _;
    // Relative URIs inherit scheme, host, proxy prefix, and HTTP credentials
    // from the client's `.../bundles/list` request per Git's bundle-uri spec.
    let mut list_content = format!(
        "[bundle]\n\tversion = 1\n\tmode = all\n\theuristic = creationToken\n\
         [bundle \"base\"]\n\turi = base.bundle\n\tcreationToken = {}\n",
        m.base_token
    );
    for inc in &m.incrementals {
        let _ = writeln!(
            list_content,
            "[bundle \"inc-{}\"]\n\turi = {}\n\tcreationToken = {}",
            inc.token, inc.file, inc.token
        );
    }
    let list_tmp = bdir.join("list.tmp");
    fs::write(&list_tmp, list_content).map_err(|e| e.to_string())?;
    fs::rename(&list_tmp, bdir.join("list")).map_err(|e| e.to_string())?;

    let man_tmp = bdir.join("manifest.json.tmp");
    let raw = serde_json::to_vec_pretty(m).map_err(|e| e.to_string())?;
    fs::write(&man_tmp, raw).map_err(|e| e.to_string())?;
    fs::rename(&man_tmp, bdir.join("manifest.json")).map_err(|e| e.to_string())?;
    Ok(())
}

fn prune_unreferenced_bundles(bdir: &Path, m: &BundleManifest) {
    let Ok(rd) = fs::read_dir(bdir) else {
        return;
    };
    let keep: std::collections::HashSet<&str> = m
        .incrementals
        .iter()
        .map(|i| i.file.as_str())
        .chain(std::iter::once("base.bundle"))
        .collect();
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        let is_old_bundle = name.ends_with(".bundle") && !keep.contains(name);
        let is_stale_tmp =
            name.ends_with(".tmp") || name.ends_with(".tmp.lock") || name == "base.oid";
        if is_old_bundle || is_stale_tmp {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Compose the effective `uploadpack.hideRefs` prefix list for a Git service
/// from the CP verdict's repo/config prefixes. `refs/graft/` is always hidden
/// (internal COB/federation refs). Single source of truth shared by Smart
/// HTTP (`rpc::DataPlane::smart_options`) and SSH (`graftd ssh-serve`).
#[must_use]
pub fn effective_hide_ref_prefixes(auth_hide: &[String]) -> Vec<String> {
    let mut hide = auth_hide.to_vec();
    hide.insert(0, "refs/graft/".to_string());
    hide
}

/// Single source of truth for the `GRAFT_HOOK_*` environment handed to git
/// child processes (#10 / #31). Smart HTTP builds it via
/// [`DataPlane::dphook_env`] against the in-process hook bridge; SSH builds
/// the exact same assignments against either the remote CP hook endpoint
/// (`--cp-url`) or an ephemeral loopback bridge. Identity is always bound to
/// the CP-verified principal.
#[must_use]
pub fn hook_env_assignments(
    hook_url: &str,
    hook_token: &str,
    owner: &str,
    name: &str,
    principal: &Principal,
) -> Vec<String> {
    let role = principal
        .role
        .map(Role::as_str)
        .unwrap_or_else(|| Role::Write.as_str());
    vec![
        format!("GRAFT_HOOK_URL={hook_url}"),
        format!("GRAFT_HOOK_TOKEN={hook_token}"),
        format!("GRAFT_REPO={owner}/{name}"),
        format!("GRAFT_OWNER={owner}"),
        format!("GRAFT_ACTOR={}", principal.login),
        format!("GRAFT_ACTOR_KIND={}", principal.kind.as_str()),
        format!("GRAFT_ACTOR_ROLE={role}"),
        format!("GRAFT_ACTOR_AGENT_ID={}", principal.agent_id),
        format!("GRAFT_ACTOR_SESSION_ID={}", principal.session_id),
        "GRAFT_HOOK_DISPATCH=1".to_string(),
    ]
}

fn random_hex_token() -> Result<String, String> {
    let mut bytes = [0u8; 24];
    let mut f = fs::File::open("/dev/urandom")
        .map_err(|e| format!("open /dev/urandom for hook token: {e}"))?;
    f.read_exact(&mut bytes)
        .map_err(|e| format!("read /dev/urandom for hook token: {e}"))?;
    Ok(hex_encode(&bytes))
}

fn internal_err<E: std::fmt::Display>(e: E) -> RpcError {
    RpcError::Internal(e.to_string())
}

/// Map a classified browse/git validation failure onto the closed RPC error
/// sum so the HTTP layer can emit precise 400/404 status codes.
fn browse_err(e: gitexec::BrowseError) -> RpcError {
    match e {
        gitexec::BrowseError::BadRequest(msg) => RpcError::BadRequest(msg),
        gitexec::BrowseError::NotFound(msg) => RpcError::NotFound(msg),
        gitexec::BrowseError::Internal(msg) => RpcError::Internal(msg),
    }
}

fn matched_prefix<'a>(ref_name: &str, prefixes: &'a [String]) -> Option<&'a str> {
    for p in prefixes {
        if !p.is_empty() && ref_name.starts_with(p) {
            return Some(p.as_str());
        }
    }
    None
}

/// Compute the exact closed [`PeerRelation`] from resolved local/peer OIDs.
fn classify_peer_relation(
    git_dir: &str,
    local_oid: &str,
    local_found: bool,
    peer_oid: &str,
    peer_present: bool,
) -> Result<PeerRelation, RpcError> {
    let local_present = local_found && !local_oid.is_empty();
    let peer_present = peer_present && !peer_oid.is_empty();
    if !local_present && !peer_present {
        return Ok(PeerRelation::EmptyBoth {});
    }
    if local_present && !peer_present {
        return Ok(PeerRelation::LocalOnly {});
    }
    if !local_present && peer_present {
        return Ok(PeerRelation::PeerOnly {});
    }
    if local_oid == peer_oid {
        return Ok(PeerRelation::Equal {});
    }
    // Peer is an ancestor of local -> local is ahead (fast-forward push).
    if gitexec::is_ancestor(git_dir, peer_oid, local_oid).map_err(internal_err)? {
        return Ok(PeerRelation::LocalAhead {});
    }
    // Local is an ancestor of peer -> peer is ahead (CAS fast-forward local).
    if gitexec::is_ancestor(git_dir, local_oid, peer_oid).map_err(internal_err)? {
        return Ok(PeerRelation::PeerAhead {});
    }
    // True divergence; merge-base may be absent for unrelated histories.
    let merge_base = match gitexec::merge_base(git_dir, &[], local_oid, peer_oid) {
        Ok((mb, true)) => mb,
        _ => String::new(),
    };
    Ok(PeerRelation::Diverged { merge_base })
}

// ---------------------------------------------------------------------------
// DataPlaneClient implementation (19 methods)
// ---------------------------------------------------------------------------

impl DataPlane {
    fn merge_tree_cache_key(
        env: Option<&read_cache::RepoEnvStamp>,
        merge_base: &str,
        tree_a: &str,
        tree_b: &str,
    ) -> Option<OdbKey> {
        let e = env?;
        let ok = (merge_base.is_empty() || gitexec::is_hex_oid(merge_base))
            && is_canonical_tree_spec(tree_a)
            && is_canonical_tree_spec(tree_b);
        ok.then(|| {
            OdbKey(
                e.clone(),
                OdbOp::MergeTree(
                    merge_base.to_string(),
                    tree_a.to_string(),
                    tree_b.to_string(),
                ),
            )
        })
    }

    fn lookup_merge_tree_cached(&self, key: &OdbKey) -> Option<graft_core::wire::MergeTreeResult> {
        let (hit, backing) =
            self.get_odb::<(graft_core::wire::MergeTreeResult, TreeBacking)>(key)?;
        match backing {
            TreeBacking::Empty {} | TreeBacking::Packed {} => Some(hit),
            TreeBacking::Loose(p) if p.is_file() => Some(hit),
            TreeBacking::Loose(_) => None,
        }
    }

    fn store_merge_tree_cached(
        &self,
        path: &Path,
        dir: &str,
        env: Option<&read_cache::RepoEnvStamp>,
        key: Option<OdbKey>,
        res: &graft_core::wire::MergeTreeResult,
    ) {
        let Some(key) = key else { return };
        if !res.error.is_empty()
            || !env.is_some_and(|e| read_cache::repo_env_stamp(path).as_ref() == Some(e))
        {
            return;
        }
        let backing = if res.tree_oid.is_empty() {
            Some(TreeBacking::Empty {})
        } else if let Some(p) = loose_object_path(path, &res.tree_oid) {
            Some(TreeBacking::Loose(p))
        } else if gitexec::object_exists(dir, &res.tree_oid) {
            Some(TreeBacking::Packed {})
        } else {
            None
        };
        if let Some(backing) = backing {
            let backing_bytes = match &backing {
                TreeBacking::Loose(p) => p.as_os_str().len(),
                TreeBacking::Empty {} | TreeBacking::Packed {} => 0,
            };
            let bytes = res.tree_oid.len()
                + str_vec_bytes(&res.conflict_paths)
                + str_vec_bytes(&res.auto_resolved_paths)
                + backing_bytes
                + 256;
            self.read_cache
                .put(key, Arc::new((res.clone(), backing)), bytes);
        }
    }

    fn put_odb_if_fresh<T: Clone + Send + Sync + 'static>(
        &self,
        path: &Path,
        env: &read_cache::RepoEnvStamp,
        op: OdbOp,
        val: T,
        bytes: usize,
    ) {
        if read_cache::repo_env_stamp(path).as_ref() == Some(env) {
            self.read_cache
                .put(OdbKey(env.clone(), op), Arc::new(val), bytes);
        }
    }

    fn resolve_commit_and_tree(
        &self,
        path: &Path,
        dir: &str,
        env: Option<&read_cache::RepoEnvStamp>,
        rev: &str,
    ) -> Result<(String, String), RpcError> {
        gitexec::validate_rev(rev).map_err(browse_err)?;
        if gitexec::is_hex_oid(rev)
            && let Some(e) = env
            && let Some(tree) =
                self.get_odb::<String>(&OdbKey(e.clone(), OdbOp::CommitTree(rev.into())))
        {
            return Ok((rev.into(), tree));
        }
        let oid = gitexec::resolve_commit_oid(dir, &[], rev).map_err(browse_err)?;
        if let Some(e) = env
            && let Some(tree) =
                self.get_odb::<String>(&OdbKey(e.clone(), OdbOp::CommitTree(oid.clone())))
        {
            return Ok((oid, tree));
        }
        let (tree, found) =
            gitexec::resolve_ref(dir, &[], &format!("{oid}^{{tree}}")).map_err(internal_err)?;
        if !found || tree.is_empty() {
            return Err(RpcError::NotFound(format!("tree for {oid} not found")));
        }
        if let Some(e) = env {
            self.put_odb_if_fresh(
                path,
                e,
                OdbOp::CommitTree(oid.clone()),
                tree.clone(),
                tree.len() + 128,
            );
        }
        Ok((oid, tree))
    }

    fn resolve_delta_merge_base(
        &self,
        path: &Path,
        dir: &str,
        env: Option<&read_cache::RepoEnvStamp>,
        base: &str,
        head: &str,
    ) -> Result<(String, String), RpcError> {
        gitexec::validate_rev(base).map_err(browse_err)?;
        gitexec::validate_rev(head).map_err(browse_err)?;
        let mb_op = |a: &str, b: &str| OdbOp::MergeBase(a.into(), b.into());
        if gitexec::is_hex_oid(base)
            && gitexec::is_hex_oid(head)
            && let Some(e) = env
            && let Some(mb) = self.get_odb::<String>(&OdbKey(e.clone(), mb_op(base, head)))
        {
            return Ok((mb, head.into()));
        }
        let (b, h) = (
            gitexec::resolve_commit_oid(dir, &[], base).map_err(browse_err)?,
            gitexec::resolve_commit_oid(dir, &[], head).map_err(browse_err)?,
        );
        let op = mb_op(&b, &h);
        if let Some(e) = env
            && let Some(mb) = self.get_odb::<String>(&OdbKey(e.clone(), op.clone()))
        {
            return Ok((mb, h));
        }
        let (mb, ok) = gitexec::merge_base(dir, &[], &b, &h).map_err(internal_err)?;
        if !ok || mb.is_empty() {
            return Err(RpcError::BadRequest("no common merge-base".into()));
        }
        if let Some(e) = env {
            self.put_odb_if_fresh(path, e, op, mb.clone(), mb.len() + 128);
        }
        Ok((mb, h))
    }

    fn scan_oids_with_cache(
        &self,
        ctx: &ScanTreeCtx<'_>,
        unique_oids: &[String],
        can_cache: bool,
    ) -> Result<ScanBatchOut, RpcError> {
        use gitexec::BlobScanVerdict::Oversized;
        let (mut verdicts, mut missed, mut cached) =
            (HashMap::with_capacity(unique_oids.len()), Vec::new(), 0u64);
        if can_cache {
            let c = self
                .blob_scan_cache
                .read()
                .unwrap_or_else(|e| e.into_inner());
            for oid in unique_oids {
                match decode_sha1_oid(oid).and_then(|r| c.0.get(&(r, ctx.blob_digest))) {
                    Some((_, sz)) if *sz > ctx.max_blob => {
                        verdicts.insert(oid.clone(), Oversized {});
                    }
                    Some((v, _)) => {
                        verdicts.insert(oid.clone(), v.clone());
                        cached += 1;
                    }
                    None => missed.push(oid.clone()),
                }
            }
        } else {
            missed.extend(unique_oids.iter().cloned());
        }
        let (mut scanned, mut bytes, mut budget_truncated) = (0u64, 0u64, false);
        if !missed.is_empty() {
            let batch = gitexec::scan_blobs_batch_parallel(ctx.dir, ctx.req, ctx.rules, &missed)
                .map_err(internal_err)?;
            (bytes, budget_truncated) = (batch.scanned_bytes, batch.budget_truncated);
            let mut c = self
                .blob_scan_cache
                .write()
                .unwrap_or_else(|e| e.into_inner());
            for (oid, v, sz) in batch.verdicts {
                if !matches!(v, Oversized {}) {
                    scanned += 1;
                    if can_cache
                        && let Some(raw) = decode_sha1_oid(&oid)
                        && !c.0.contains_key(&(raw, ctx.blob_digest))
                    {
                        if c.1.len() >= BLOB_SCAN_CACHE_MAX_ENTRIES
                            && let Some(old) = c.1.pop_front()
                        {
                            c.0.remove(&old);
                        }
                        c.1.push_back((raw, ctx.blob_digest));
                        c.0.insert((raw, ctx.blob_digest), (v.clone(), sz));
                    }
                }
                verdicts.insert(oid, v);
            }
        }
        Ok(ScanBatchOut {
            verdicts,
            scanned,
            cached,
            bytes,
            budget_truncated,
        })
    }

    fn save_tree_snapshot(&self, key: TreeSnapshotKey, snap: TreeScanSnapshot) {
        let need = snap_bytes(&snap);
        if need > TREE_SCAN_SNAPSHOT_MAX_BYTES {
            return;
        }
        let mut q = self
            .tree_scan_snapshots
            .write()
            .unwrap_or_else(|e| e.into_inner());
        q.retain(|(k, _)| *k != key);
        while !q.is_empty()
            && (q.len() >= TREE_SCAN_SNAPSHOT_MAX
                || q.iter().map(|(_, s)| snap_bytes(s)).sum::<usize>() + need
                    > TREE_SCAN_SNAPSHOT_MAX_BYTES)
        {
            q.pop_front();
        }
        q.push_back((key, snap));
    }

    fn try_incremental_tree_scan(
        &self,
        ctx: &ScanTreeCtx<'_>,
        env: &read_cache::RepoEnvStamp,
        rev_oid: &str,
        tree_oid: &str,
    ) -> Option<TreeScanReport> {
        use gitexec::BlobScanVerdict::{Binary, Matched, Oversized};
        let snap_key = (ctx.path.to_path_buf(), ctx.config_digest);
        let prev_tree = {
            let q = self
                .tree_scan_snapshots
                .read()
                .unwrap_or_else(|e| e.into_inner());
            q.iter()
                .find(|(k, s)| *k == snap_key && s.env == *env && s.tree_oid != tree_oid)
                .map(|(_, s)| s.tree_oid.clone())
        }?;
        let changes = gitexec::diff_tree_scan_changes(
            ctx.dir,
            &prev_tree,
            tree_oid,
            TREE_SCAN_DIFF_MAX_CHANGES,
        )
        .ok()??;
        let (mut unique_new, mut seen) = (Vec::new(), std::collections::HashSet::new());
        let excluded: Vec<bool> = changes
            .iter()
            .map(|ch| {
                let p = String::from_utf8_lossy(&ch.path);
                let ex =
                    graft_core::policy::matches_any_prefix_or_glob(&p, &ctx.req.scan_exclude_globs);
                if !ex
                    && let Some(ref oid) = ch.new_oid
                    && seen.insert(oid.clone())
                {
                    unique_new.push(oid.clone());
                }
                ex
            })
            .collect();
        let out = self.scan_oids_with_cache(ctx, &unique_new, true).ok()?;
        let (verdicts, scanned_blobs, scanned_bytes) = (out.verdicts, out.scanned, out.bytes);
        if out.budget_truncated || read_cache::repo_env_stamp(ctx.path).as_ref() != Some(env) {
            return None;
        }
        let mut q = self
            .tree_scan_snapshots
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let pos = q
            .iter()
            .position(|(k, s)| *k == snap_key && s.env == *env && s.tree_oid == prev_tree)?;
        let snap = &mut q[pos].1;

        let (mut add_ent, mut rem_ent, mut add_ex, mut rem_ex, mut add_f, mut rem_f) =
            (0u64, 0u64, 0u64, 0u64, 0usize, 0usize);
        let mut rem_oids: HashMap<[u8; 20], u32> = HashMap::new();
        for (ch, &ex) in changes.iter().zip(&excluded) {
            if let Some(ref oid) = ch.old_oid {
                rem_ent += 1;
                if ex {
                    rem_ex += 1;
                } else {
                    if !snap.oversized_paths.contains(&ch.path) {
                        *rem_oids.entry(decode_sha1_oid(oid)?).or_default() += 1;
                    }
                    rem_f += usize::from(snap.findings_by_path.contains_key(&ch.path));
                }
            }
            if let Some(ref oid) = ch.new_oid {
                add_ent += 1;
                if ex {
                    add_ex += 1;
                } else {
                    let v = verdicts.get(oid)?;
                    if !matches!(v, Oversized {}) {
                        decode_sha1_oid(oid)?;
                    }
                    add_f += usize::from(matches!(v, Matched { .. }));
                }
            }
        }
        let next_entries = snap
            .total_entries
            .checked_add(add_ent)?
            .checked_sub(rem_ent)?;
        let next_excluded = snap
            .excluded_paths
            .checked_add(add_ex)?
            .checked_sub(rem_ex)?;
        if next_entries > TREE_SCAN_SNAPSHOT_MAX_ENTRIES
            || snap.findings_by_path.len() - rem_f + add_f > ctx.cap
            || rem_oids
                .iter()
                .any(|(r, c)| snap.oid_counts.get(r).copied().unwrap_or(0) < *c)
        {
            return None;
        }
        (snap.tree_oid, snap.total_entries, snap.excluded_paths) =
            (tree_oid.into(), next_entries, next_excluded);
        for (ch, _) in changes.iter().zip(&excluded).filter(|(_, e)| !**e) {
            if let Some(ref oid) = ch.old_oid {
                if !snap.oversized_paths.remove(&ch.path)
                    && let Some(raw) = decode_sha1_oid(oid)
                    && let Some(c) = snap.oid_counts.get_mut(&raw)
                {
                    *c -= 1;
                    if *c == 0 {
                        snap.oid_counts.remove(&raw);
                    }
                }
                snap.binary_paths.remove(&ch.path);
                snap.findings_by_path.remove(&ch.path);
            }
            if let Some(ref oid) = ch.new_oid
                && let Some(v) = verdicts.get(oid)
            {
                if matches!(v, Oversized {}) {
                    snap.oversized_paths.insert(ch.path.clone());
                } else if let Some(raw) = decode_sha1_oid(oid) {
                    *snap.oid_counts.entry(raw).or_default() += 1;
                    if matches!(v, Binary {}) {
                        snap.binary_paths.insert(ch.path.clone());
                    } else if let Matched { code, rule_id } = v {
                        snap.findings_by_path.insert(
                            ch.path.clone(),
                            TreeScanFinding {
                                path: String::from_utf8_lossy(&ch.path).into_owned(),
                                blob_oid: oid.clone(),
                                code: (*code).into(),
                                rule_id: rule_id.clone(),
                            },
                        );
                    }
                }
            }
        }
        let (unique_blobs, oversized_blobs) = (
            snap.oid_counts.len() as u64,
            snap.oversized_paths.len() as u64,
        );
        let findings: Vec<TreeScanFinding> = snap.findings_by_path.values().cloned().collect();
        let report = TreeScanReport {
            outcome: scan_outcome(ctx, false, false, findings.is_empty(), oversized_blobs),
            repo: String::new(),
            policy_base_oid: String::new(),
            policy_hash: String::new(),
            rev_oid: rev_oid.into(),
            merge_base_oid: String::new(),
            total_entries: snap.total_entries,
            unique_blobs,
            scanned_blobs,
            cached_blobs: unique_blobs.saturating_sub(scanned_blobs),
            excluded_paths: snap.excluded_paths,
            oversized_blobs,
            binary_blobs: snap.binary_paths.len() as u64,
            scanned_bytes,
            duration_ms: ctx.start.elapsed().as_millis() as u64,
            findings,
        };
        let updated = q.remove(pos);
        drop(q);
        if let Some((k, s)) = updated {
            self.save_tree_snapshot(k, s);
        }
        self.put_odb_if_fresh(
            ctx.path,
            env,
            OdbOp::ScanFullTree(tree_oid.into(), ctx.config_digest),
            report.clone(),
            tree_scan_report_bytes(&report),
        );
        Some(report)
    }
}

impl DataPlaneClient for DataPlane {
    fn ensure_repo(&self, req: EnsureRepoRequest) -> Result<(), RpcError> {
        if !valid_segment(&req.owner) || !valid_segment(&req.name) {
            return Err(RpcError::BadRequest(format!(
                "invalid repo {}/{}",
                req.owner, req.name
            )));
        }
        let branch = if req.default_branch.is_empty() {
            "main"
        } else {
            &req.default_branch
        };
        let hdir = self.hooks_dir(&req.owner, &req.name);
        let git_dir_path = self.git_dir(&req.owner, &req.name);
        let base = self.base_url();
        let key = format!("{}/{}", req.owner, req.name);
        let desired = (branch.to_string(), req.bundle_uri.clone(), base.clone());
        let already_ensured = self
            .ensured_repos
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .is_some_and(|cur| *cur == desired);
        if already_ensured
            && git_dir_path.join("HEAD").is_file()
            && hdir.join("pre-receive").is_file()
        {
            return Ok(());
        }
        hooks::install_hooks(&hdir, &self.hook_binary, &req.owner, &req.name, &base)
            .map_err(internal_err)?;
        gitexec::init_bare(
            &git_dir_path.display().to_string(),
            branch,
            &hdir.display().to_string(),
            &req.bundle_uri,
        )
        .map_err(internal_err)?;
        self.ensured_repos
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, desired);
        Ok(())
    }

    fn list_refs(&self, key: RepoKey) -> Result<Vec<graft_core::wire::Ref>, RpcError> {
        gitexec::list_refs(&self.git_dir(&key.owner, &key.name).display().to_string())
            .map_err(internal_err)
    }

    fn resolve_ref(&self, req: ResolveRefRequest) -> Result<ResolveRefResponse, RpcError> {
        gitexec::validate_rev(&req.rev).map_err(browse_err)?;
        let path = self.git_dir(&req.owner, &req.name);
        let dir = path.display().to_string();
        if req.git_env.is_empty()
            && let Some(commit_oid) = req.rev.strip_suffix("^{tree}")
            && gitexec::is_hex_oid(commit_oid)
            && let Some(env) = read_cache::repo_env_stamp(&path)
        {
            let key = OdbKey(env, OdbOp::PeelTree(commit_oid.to_string()));
            if let Some(oid) = self.get_odb::<String>(&key) {
                return Ok(ResolveRefResponse { oid, found: true });
            }
            let (oid, found) =
                gitexec::resolve_ref(&dir, &req.git_env, &req.rev).map_err(internal_err)?;
            if found
                && !oid.is_empty()
                && read_cache::repo_env_stamp(&path).as_ref() == Some(&key.0)
            {
                let bytes = oid.len() + 128;
                self.read_cache.put(key, Arc::new(oid.clone()), bytes);
            }
            return Ok(ResolveRefResponse { oid, found });
        }
        let (oid, found) =
            gitexec::resolve_ref(&dir, &req.git_env, &req.rev).map_err(internal_err)?;
        Ok(ResolveRefResponse { oid, found })
    }

    fn commit_info(&self, req: CommitInfoRequest) -> Result<CommitMeta, RpcError> {
        gitexec::validate_rev(&req.rev).map_err(browse_err)?;
        let path = self.git_dir(&req.owner, &req.name);
        let dir = path.display().to_string();
        let key = req
            .git_env
            .is_empty()
            .then(|| {
                Some(OdbKey(
                    read_cache::repo_env_stamp(&path)?,
                    OdbOp::CommitInfo(resolve_cache_oid(
                        &path,
                        &dir,
                        &req.rev,
                        RefKind::Commit {},
                    )?),
                ))
            })
            .flatten();
        let rev = match &key {
            Some(OdbKey(_, OdbOp::CommitInfo(oid))) => oid.clone(),
            _ => req.rev.clone(),
        };
        self.odb_cached(
            key,
            |r: &CommitMeta| {
                r.body.len()
                    + r.subject.len()
                    + r.author_name.len()
                    + r.author_email.len()
                    + r.author_date.len()
                    + str_vec_bytes(&r.parents)
                    + 352
            },
            || gitexec::commit_info(&dir, &req.git_env, &rev).map_err(internal_err),
        )
    }

    fn diff(&self, req: DiffRequest) -> Result<DiffResponse, RpcError> {
        let path = self.git_dir(&req.owner, &req.name);
        let dir = path.display().to_string();
        gitexec::validate_rev(&req.head).map_err(browse_err)?;
        let has_base = !req.base.is_empty() && req.base != ZERO_OID;
        if has_base {
            gitexec::validate_rev(&req.base).map_err(browse_err)?;
        }
        let key = req
            .git_env
            .is_empty()
            .then(|| {
                let env = read_cache::repo_env_stamp(&path)?;
                let head = resolve_cache_oid(&path, &dir, &req.head, RefKind::Ref {})?;
                let base = if has_base {
                    resolve_cache_oid(&path, &dir, &req.base, RefKind::Ref {})?
                } else {
                    String::new()
                };
                Some(OdbKey(
                    env,
                    OdbOp::DiffStat(base, head, diff_mode_tag(req.mode)),
                ))
            })
            .flatten();
        let (base_ref, head_ref) = match &key {
            Some(OdbKey(_, OdbOp::DiffStat(b, h, _))) => (b.clone(), h.clone()),
            _ => (req.base.clone(), req.head.clone()),
        };
        let mb_share_key = match &key {
            Some(OdbKey(env, OdbOp::DiffStat(b, h, _)))
                if !matches!(req.mode, DiffMode::MergeBaseOnly {}) =>
            {
                Some(OdbKey(
                    env.clone(),
                    OdbOp::DiffStat(
                        b.clone(),
                        h.clone(),
                        diff_mode_tag(DiffMode::MergeBaseOnly {}),
                    ),
                ))
            }
            _ => None,
        };
        let resp = self.odb_cached(
            key,
            |r: &DiffResponse| {
                r.merge_base.len()
                    + str_vec_bytes(&r.added)
                    + str_vec_bytes(&r.modified)
                    + str_vec_bytes(&r.deleted)
                    + str_vec_bytes(&r.all)
                    + 256
            },
            || {
                let mut merge_base = String::new();
                let mut has_merge_base = false;
                let mut diff_base = base_ref.clone();
                if has_base
                    && let Ok((mb, ok)) =
                        gitexec::merge_base(&dir, &req.git_env, &base_ref, &head_ref)
                    && ok
                    && !mb.is_empty()
                {
                    merge_base = mb.clone();
                    has_merge_base = true;
                    diff_base = mb;
                }
                let skip = match req.mode {
                    DiffMode::MergeBaseOnly {} => true,
                    DiffMode::RequireMergeBase {} => has_base && !has_merge_base,
                    DiffMode::FallbackTwoDot {} => false,
                };
                if skip {
                    return Ok(DiffResponse {
                        merge_base,
                        has_merge_base,
                        ..Default::default()
                    });
                }
                let ds = match req.mode {
                    DiffMode::RequireMergeBase {} => {
                        gitexec::diff_stat_endpoints(&dir, &req.git_env, &diff_base, &head_ref)
                    }
                    DiffMode::FallbackTwoDot {} | DiffMode::MergeBaseOnly {} => {
                        gitexec::diff_stat(&dir, &req.git_env, &diff_base, &head_ref)
                    }
                }
                .map_err(internal_err)?;
                Ok(DiffResponse {
                    merge_base,
                    has_merge_base,
                    added: ds.added,
                    modified: ds.modified,
                    deleted: ds.deleted,
                    all: ds.all,
                })
            },
        )?;
        if let Some(mb_key) = mb_share_key
            && read_cache::repo_env_stamp(&path).as_ref() == Some(&mb_key.0)
        {
            let mb_resp = DiffResponse {
                merge_base: resp.merge_base.clone(),
                has_merge_base: resp.has_merge_base,
                ..Default::default()
            };
            let bytes = mb_resp.merge_base.len() + 256;
            self.read_cache.put(mb_key, Arc::new(mb_resp), bytes);
        }
        Ok(resp)
    }

    fn read_blob(&self, req: ReadBlobRequest) -> Result<ReadBlobResponse, RpcError> {
        let path = self.git_dir(&req.owner, &req.name);
        let dir = path.display().to_string();
        let key = req
            .git_env
            .is_empty()
            .then(|| {
                Some(OdbKey(
                    read_cache::repo_env_stamp(&path)?,
                    OdbOp::ReadBlob(
                        resolve_cache_oid(&path, &dir, &req.rev, RefKind::Ref {})?,
                        req.path.clone(),
                    ),
                ))
            })
            .flatten();
        let rev = match &key {
            Some(OdbKey(_, OdbOp::ReadBlob(oid, _))) => oid.clone(),
            _ => req.rev.clone(),
        };
        self.odb_cached(
            key,
            |r: &ReadBlobResponse| {
                if r.found {
                    r.content.len() + 128
                } else {
                    usize::MAX
                }
            },
            || {
                let (content, found) = gitexec::read_blob(&dir, &req.git_env, &rev, &req.path)
                    .map_err(internal_err)?;
                Ok(ReadBlobResponse { content, found })
            },
        )
    }

    fn batch_read_blobs(
        &self,
        req: BatchReadBlobsRequest,
    ) -> Result<BatchReadBlobsResponse, RpcError> {
        if req.items.is_empty() {
            return Ok(BatchReadBlobsResponse { blobs: Vec::new() });
        }
        let path = self.git_dir(&req.owner, &req.name);
        let dir = path.display().to_string();
        let env = req
            .git_env
            .is_empty()
            .then(|| read_cache::repo_env_stamp(&path))
            .flatten();
        let mut resolved_revs: HashMap<String, Option<String>> = HashMap::new();
        let mut out: Vec<Option<ReadBlobResponse>> = vec![None; req.items.len()];
        let mut miss_idx = Vec::new();
        let mut miss_keys = Vec::new();
        let mut miss_pairs = Vec::new();

        for (i, item) in req.items.iter().enumerate() {
            let resolved = if env.is_some() {
                resolved_revs
                    .entry(item.rev.clone())
                    .or_insert_with(|| resolve_cache_oid(&path, &dir, &item.rev, RefKind::Ref {}))
                    .clone()
            } else {
                None
            };
            let key = env
                .as_ref()
                .zip(resolved.as_ref())
                .map(|(e, oid)| OdbKey(e.clone(), OdbOp::ReadBlob(oid.clone(), item.path.clone())));
            if let Some(ref k) = key
                && let Some(hit) = self.get_odb::<ReadBlobResponse>(k)
            {
                out[i] = Some(
                    if req.max_bytes > 0 && hit.found && hit.content.len() > req.max_bytes {
                        ReadBlobResponse::missing()
                    } else {
                        hit
                    },
                );
                continue;
            }
            miss_idx.push(i);
            miss_keys.push(key);
            miss_pairs.push((
                resolved.unwrap_or_else(|| item.rev.clone()),
                item.path.clone(),
            ));
        }

        if !miss_pairs.is_empty() {
            let raw = gitexec::batch_read_blobs(&dir, &req.git_env, &miss_pairs, req.max_bytes)
                .map_err(internal_err)?;
            let stamp_fresh = env
                .as_ref()
                .is_some_and(|e| read_cache::repo_env_stamp(&path).as_ref() == Some(e));
            for ((idx, key), (content, found)) in miss_idx.into_iter().zip(miss_keys).zip(raw) {
                let resp = ReadBlobResponse { content, found };
                if stamp_fresh
                    && resp.found
                    && let Some(k) = key
                {
                    let bytes = resp.content.len() + 128;
                    self.read_cache.put(k, Arc::new(resp.clone()), bytes);
                }
                out[idx] = Some(resp);
            }
        }
        Ok(BatchReadBlobsResponse {
            blobs: out
                .into_iter()
                .map(|r| r.unwrap_or_else(ReadBlobResponse::missing))
                .collect(),
        })
    }

    fn list_tree(&self, req: ListTreeRequest) -> Result<ListTreeResponse, RpcError> {
        let path = self.git_dir(&req.owner, &req.name);
        let dir = path.display().to_string();
        let norm = gitexec::validate_rel_path(&req.path, true).map_err(browse_err)?;
        let key = read_cache::repo_env_stamp(&path).and_then(|e| {
            let oid = resolve_cache_oid(&path, &dir, &req.rev, RefKind::Tree {})?;
            Some(OdbKey(
                e,
                OdbOp::ListTree(oid, norm, u8::from(req.recursive)),
            ))
        });
        let fetch_req = match &key {
            Some(OdbKey(_, OdbOp::ListTree(oid, _, _))) => ListTreeRequest {
                rev: oid.clone(),
                ..req.clone()
            },
            _ => req.clone(),
        };
        let mut out = self.odb_cached(
            key,
            |r: &ListTreeResponse| {
                r.rev.len()
                    + r.path.len()
                    + r.entries
                        .iter()
                        .map(|e| e.name.len() + e.path.len() + 192)
                        .sum::<usize>()
                    + 320
            },
            || gitexec::list_tree(&dir, &[], &fetch_req).map_err(browse_err),
        )?;
        out.rev = req.rev;
        Ok(out)
    }

    fn read_blob_preview(
        &self,
        req: ReadBlobPreviewRequest,
    ) -> Result<ReadBlobPreviewResponse, RpcError> {
        let path = self.git_dir(&req.owner, &req.name);
        let dir = path.display().to_string();
        let norm = gitexec::validate_rel_path(&req.path, false).map_err(browse_err)?;
        let cap = req.max_bytes.clamp(1, 1_048_576);
        let key = read_cache::repo_env_stamp(&path).and_then(|e| {
            let oid = resolve_cache_oid(&path, &dir, &req.rev, RefKind::Commit {})?;
            Some(OdbKey(e, OdbOp::BlobPreview(oid, norm, cap)))
        });
        let fetch_req = match &key {
            Some(OdbKey(_, OdbOp::BlobPreview(oid, _, _))) => ReadBlobPreviewRequest {
                rev: oid.clone(),
                ..req.clone()
            },
            _ => req.clone(),
        };
        let mut out = self.odb_cached(
            key,
            |r: &ReadBlobPreviewResponse| {
                let body = match &r.payload {
                    graft_core::wire::BlobPayload::Text { text, .. } => text.len(),
                    graft_core::wire::BlobPayload::Binary {} => 0,
                };
                r.rev.len() + r.resolved_oid.len() + r.path.len() + body + 256
            },
            || gitexec::read_blob_preview(&dir, &[], &fetch_req).map_err(browse_err),
        )?;
        out.rev = req.rev;
        Ok(out)
    }

    fn read_git_blob(
        &self,
        req: graft_core::wire::ReadGitBlobRequest,
    ) -> Result<graft_core::wire::ReadGitBlobResponse, RpcError> {
        let git_dir = self.git_dir(&req.owner, &req.name).display().to_string();
        gitexec::read_git_blob(&git_dir, &[], &req).map_err(browse_err)
    }

    fn list_commits(&self, req: ListCommitsRequest) -> Result<ListCommitsResponse, RpcError> {
        let path = self.git_dir(&req.owner, &req.name);
        let dir = path.display().to_string();
        let norm = gitexec::validate_rel_path(&req.path, true).map_err(browse_err)?;
        let limit = req.limit.clamp(1, 100);
        let key = (|| {
            let env = read_cache::repo_env_stamp(&path)?;
            let oid = resolve_cache_oid(&path, &dir, &req.rev, RefKind::Commit {})?;
            let ex = if req.exclude.trim().is_empty() {
                String::new()
            } else {
                resolve_cache_oid(&path, &dir, req.exclude.trim(), RefKind::Commit {})?
            };
            Some(OdbKey(
                env,
                OdbOp::ListCommits(
                    oid,
                    ex,
                    norm,
                    req.skip,
                    limit,
                    read_cache::pack_dir_stamp(&path),
                ),
            ))
        })();
        let fetch_req = match &key {
            Some(OdbKey(_, OdbOp::ListCommits(oid, ex, _, _, _, _))) => ListCommitsRequest {
                rev: oid.clone(),
                exclude: ex.clone(),
                ..req.clone()
            },
            _ => req.clone(),
        };
        let mut out = self.odb_cached(
            key,
            |r: &ListCommitsResponse| {
                r.rev.len()
                    + r.commits
                        .iter()
                        .map(|c| {
                            c.subject.len()
                                + c.body.len()
                                + c.author_name.len()
                                + c.author_email.len()
                                + c.authored_at.len()
                                + str_vec_bytes(&c.parents)
                                + 320
                        })
                        .sum::<usize>()
                    + 256
            },
            || gitexec::list_commits(&dir, &[], &fetch_req).map_err(browse_err),
        )?;
        out.rev = req.rev;
        Ok(out)
    }

    fn patch_diff(&self, req: PatchDiffRequest) -> Result<PatchDiffResponse, RpcError> {
        let path = self.git_dir(&req.owner, &req.name);
        let dir = path.display().to_string();
        let cap = if req.max_bytes == 0 {
            524_288
        } else {
            req.max_bytes.clamp(1, 1_048_576)
        };
        let key = (|| {
            let env = read_cache::repo_env_stamp(&path)?;
            let head = resolve_cache_oid(&path, &dir, &req.head, RefKind::Commit {})?;
            let base = if req.base.is_empty() {
                String::new()
            } else {
                resolve_cache_oid(&path, &dir, &req.base, RefKind::Commit {})?
            };
            Some(OdbKey(
                env,
                OdbOp::PatchDiff(base, head, cap, read_cache::pack_dir_stamp(&path)),
            ))
        })();
        let fetch_req = match &key {
            Some(OdbKey(_, OdbOp::PatchDiff(base, head, _, _))) => PatchDiffRequest {
                base: base.clone(),
                head: head.clone(),
                ..req.clone()
            },
            _ => req.clone(),
        };
        let mut out = self.odb_cached(
            key,
            |r: &PatchDiffResponse| r.base.len() + r.head.len() + r.diff.len() + 256,
            || gitexec::patch_diff(&dir, &[], &fetch_req).map_err(browse_err),
        )?;
        out.base = req.base;
        out.head = req.head;
        Ok(out)
    }

    fn batch_merge_tree(
        &self,
        req: BatchMergeTreeRequest,
    ) -> Result<BatchMergeTreeResponse, RpcError> {
        let path = self.git_dir(&req.owner, &req.name);
        let dir = path.display().to_string();
        if !req.git_env.is_empty() || req.jobs.is_empty() {
            let results =
                gitexec::batch_merge_tree(&dir, &req.git_env, &req.jobs).map_err(internal_err)?;
            return Ok(BatchMergeTreeResponse { results });
        }
        let env = read_cache::repo_env_stamp(&path);
        let mut results: Vec<Option<graft_core::wire::MergeTreeResult>> =
            vec![None; req.jobs.len()];
        let mut miss_idx: Vec<usize> = Vec::new();
        let mut miss_keys: Vec<Option<OdbKey>> = Vec::new();
        let mut miss_jobs: Vec<MergeTreeJob> = Vec::new();

        for (i, job) in req.jobs.iter().enumerate() {
            let key = job
                .resolutions
                .is_empty()
                .then(|| {
                    Self::merge_tree_cache_key(
                        env.as_ref(),
                        &job.merge_base,
                        &job.tree_a,
                        &job.tree_b,
                    )
                })
                .flatten();
            if let Some(ref k) = key
                && let Some(hit) = self.lookup_merge_tree_cached(k)
            {
                results[i] = Some(hit);
                continue;
            }
            miss_idx.push(i);
            miss_keys.push(key);
            miss_jobs.push(job.clone());
        }

        if !miss_jobs.is_empty() {
            let computed =
                gitexec::batch_merge_tree(&dir, &[], &miss_jobs).map_err(internal_err)?;
            for ((idx, key), res) in miss_idx.into_iter().zip(miss_keys).zip(computed) {
                self.store_merge_tree_cached(&path, &dir, env.as_ref(), key, &res);
                results[idx] = Some(res);
            }
        }
        let results = results
            .into_iter()
            .map(|r| {
                r.ok_or_else(|| RpcError::Internal("batch_merge_tree result count mismatch".into()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(BatchMergeTreeResponse { results })
    }

    fn chain_merge_tree(
        &self,
        req: ChainMergeTreeRequest,
    ) -> Result<ChainMergeTreeResponse, RpcError> {
        if req.steps.is_empty() {
            return Ok(ChainMergeTreeResponse {
                results: Vec::new(),
            });
        }
        let path = self.git_dir(&req.owner, &req.name);
        let dir = path.display().to_string();
        let use_cache = req.git_env.is_empty();
        let env = use_cache
            .then(|| read_cache::repo_env_stamp(&path))
            .flatten();
        let base_kind = if req.steps.first().is_some_and(|s| s.merge_base.is_empty()) {
            RefKind::Commit {}
        } else {
            RefKind::Tree {}
        };
        let mut cur_tree = if use_cache {
            resolve_cache_oid(&path, &dir, &req.base_tree, base_kind).unwrap_or(req.base_tree)
        } else {
            req.base_tree
        };
        let mut session: Option<gitexec::MergeTreeSession> = None;
        let mut results = Vec::with_capacity(req.steps.len());

        for step in req.steps {
            let key =
                Self::merge_tree_cache_key(env.as_ref(), &step.merge_base, &cur_tree, &step.head);
            if let Some(ref k) = key
                && let Some(hit) = self.lookup_merge_tree_cached(k)
            {
                if hit.clean && hit.error.is_empty() && !hit.tree_oid.is_empty() {
                    cur_tree = hit.tree_oid.clone();
                }
                results.push(hit);
                continue;
            }
            if session.is_none() {
                session = gitexec::MergeTreeSession::spawn(&dir, &req.git_env).ok();
            }
            let computed = match session
                .as_mut()
                .map(|s| s.run_one(&step.merge_base, &cur_tree, &step.head))
            {
                Some(Ok(r)) => r,
                _ => {
                    session = None;
                    let job = MergeTreeJob {
                        merge_base: step.merge_base.clone(),
                        tree_a: cur_tree.clone(),
                        tree_b: step.head.clone(),
                        resolutions: Vec::new(),
                    };
                    gitexec::merge_tree_single(&dir, &req.git_env, &job)
                        .unwrap_or_else(graft_core::wire::MergeTreeResult::error)
                }
            };
            self.store_merge_tree_cached(&path, &dir, env.as_ref(), key, &computed);
            if computed.clean && computed.error.is_empty() && !computed.tree_oid.is_empty() {
                cur_tree = computed.tree_oid.clone();
            }
            results.push(computed);
        }
        Ok(ChainMergeTreeResponse { results })
    }

    fn scan_quarantine(&self, req: ScanRequest) -> Result<ScanResponse, RpcError> {
        let git_dir = self.git_dir(&req.owner, &req.name).display().to_string();
        let params = gitexec::QuarantineScanParams {
            git_dir: &git_dir,
            extra_env: &req.git_env,
            base: &req.base_oid,
            head: &req.head_oid,
            privacy_literals: &req.privacy_literals,
            reject_ai_trailer: req.reject_ai_trailer,
            max_blob_bytes: req.max_blob_bytes,
            max_scan_bytes: req.max_scan_bytes,
            custom_rules: &req.custom_rules,
            exclude_globs: &req.scan_exclude_globs,
        };
        let finding = gitexec::streaming_quarantine_scan(&params).map_err(internal_err)?;
        Ok(ScanResponse {
            allowed: finding.allowed,
            code: finding.code,
            rule_id: finding.rule_id,
            summary: finding.summary,
            paths: finding.paths,
        })
    }

    fn scan_tree(&self, mut req: ScanTreeRequest) -> Result<TreeScanReport, RpcError> {
        use gitexec::BlobScanVerdict::{Binary, Matched, Oversized};
        use graft_core::model::{DEFAULT_MAX_BLOB_BYTES, DEFAULT_MAX_SCAN_BYTES};
        let start = Instant::now();
        let path = self.git_dir(&req.owner, &req.name);
        let dir = path.display().to_string();
        let rules = graft_core::policy::compile_custom_rules(&req.custom_rules)
            .map_err(RpcError::BadRequest)?;
        let clamp_nz = |v: u64, def: u64, hi: u64| if v == 0 { def } else { v.min(hi) };
        let max_blob = clamp_nz(req.req.max_blob_bytes, DEFAULT_MAX_BLOB_BYTES, 64 << 20);
        let cap = clamp_nz(req.req.max_findings as u64, 200, 1000) as usize;
        req.req.max_blob_bytes = max_blob;
        req.max_scan_bytes = clamp_nz(req.max_scan_bytes, DEFAULT_MAX_SCAN_BYTES, 2 << 30);

        let env = read_cache::repo_env_stamp(&path);
        let can_cache = match &env {
            Some(e) => matches!(e.replace, read_cache::ReplaceStamp::None {}),
            None => gitexec::list_replace_refs_raw(&dir).is_ok_and(|raw| raw.is_empty()),
        };
        let cache_env = can_cache.then(|| env.clone()).flatten();

        let blob_digest: [u8; 32] = Sha256::digest(
            serde_json::to_vec(&(
                "graft-blob-scan-v1",
                req.req.binary_mode,
                &req.privacy_literals,
                &req.custom_rules,
            ))
            .map_err(|e| internal_err(format!("digest: {e}")))?,
        )
        .into();
        let config_digest: [u8; 32] = Sha256::digest(
            serde_json::to_vec(&(
                "graft-tree-scan-v1",
                blob_digest,
                max_blob,
                req.max_scan_bytes,
                cap,
                &req.scan_exclude_globs,
            ))
            .map_err(|e| internal_err(format!("digest: {e}")))?,
        )
        .into();

        let ctx = ScanTreeCtx {
            path: &path,
            dir: &dir,
            req: &req,
            rules: &rules,
            config_digest,
            blob_digest,
            max_blob,
            cap,
            start,
        };

        let (rev_oid, merge_base_oid, full_tree_oid, entries) = match &req.req.scope {
            TreeScanScope::FullTree { rev } => {
                let (oid, tree_oid) =
                    self.resolve_commit_and_tree(&path, &dir, env.as_ref(), rev)?;
                if let Some(ref e) = cache_env {
                    let op = OdbOp::ScanFullTree(tree_oid.clone(), config_digest);
                    if let Some(rep) = self.get_odb::<TreeScanReport>(&OdbKey(e.clone(), op)) {
                        return Ok(cached_scan_hit(rep, oid, String::new(), start));
                    }
                    if let Some(rep) = self.try_incremental_tree_scan(&ctx, e, &oid, &tree_oid) {
                        return Ok(rep);
                    }
                }
                let list = gitexec::list_scan_blobs(&dir, None, &tree_oid).map_err(internal_err)?;
                (oid, String::new(), Some(tree_oid), list)
            }
            TreeScanScope::Delta { base, head } => {
                let (mb, h) =
                    self.resolve_delta_merge_base(&path, &dir, env.as_ref(), base, head)?;
                if let Some(ref e) = cache_env {
                    let op = OdbOp::ScanDelta(mb.clone(), h.clone(), config_digest);
                    if let Some(rep) = self.get_odb::<TreeScanReport>(&OdbKey(e.clone(), op)) {
                        return Ok(cached_scan_hit(rep, h, mb, start));
                    }
                }
                let list = gitexec::list_scan_blobs(&dir, Some(&mb), &h).map_err(internal_err)?;
                (h, mb, None, list)
            }
        };
        let total_entries = entries.len() as u64;
        let (mut excluded_paths, mut oversized_blobs) = (0u64, 0u64);
        let mut oversized_paths = std::collections::BTreeSet::new();
        let (mut candidates, mut unique_oids, mut seen) = (
            Vec::with_capacity(entries.len()),
            Vec::new(),
            std::collections::HashSet::new(),
        );
        for e in entries {
            let lossy = String::from_utf8_lossy(&e.path);
            if graft_core::policy::matches_any_prefix_or_glob(&lossy, &req.scan_exclude_globs) {
                excluded_paths += 1;
            } else if e.size.is_some_and(|s| s > max_blob) {
                oversized_blobs += 1;
                if full_tree_oid.is_some() {
                    oversized_paths.insert(e.path);
                }
            } else {
                if seen.insert(e.oid.clone()) {
                    unique_oids.push(e.oid.clone());
                }
                candidates.push(e);
            }
        }
        let ScanBatchOut {
            verdicts,
            scanned: scanned_blobs,
            cached: cached_blobs,
            bytes: scanned_bytes,
            budget_truncated,
        } = self.scan_oids_with_cache(&ctx, &unique_oids, can_cache)?;
        let (mut binary_blobs, mut findings, mut trunc) = (0u64, Vec::new(), false);
        let mut snap_state = (full_tree_oid.is_some()
            && cache_env.is_some()
            && !budget_truncated
            && total_entries <= TREE_SCAN_SNAPSHOT_MAX_ENTRIES)
            .then(|| {
                (
                    std::collections::BTreeSet::new(),
                    BTreeMap::new(),
                    HashMap::<[u8; 20], u32>::new(),
                )
            });
        for c in candidates {
            match verdicts.get(&c.oid) {
                Some(Oversized {}) => {
                    oversized_blobs += 1;
                    if snap_state.is_some() {
                        oversized_paths.insert(c.path);
                    }
                }
                v => {
                    if let Some((_, _, ref mut counts)) = snap_state {
                        if let Some(raw) = decode_sha1_oid(&c.oid) {
                            *counts.entry(raw).or_default() += 1;
                        } else {
                            snap_state = None;
                        }
                    }
                    match v {
                        Some(Binary {}) => {
                            binary_blobs += 1;
                            if let Some((ref mut bins, _, _)) = snap_state {
                                bins.insert(c.path);
                            }
                        }
                        Some(Matched { code, rule_id }) if findings.len() < cap => {
                            let f = TreeScanFinding {
                                path: String::from_utf8_lossy(&c.path).into_owned(),
                                blob_oid: c.oid,
                                code: (*code).into(),
                                rule_id: rule_id.clone(),
                            };
                            if let Some((_, ref mut fmap, _)) = snap_state {
                                fmap.insert(c.path, f.clone());
                            }
                            findings.push(f);
                        }
                        Some(Matched { .. }) => {
                            trunc = true;
                            snap_state = None;
                        }
                        _ => {}
                    }
                }
            }
        }
        let report = TreeScanReport {
            outcome: scan_outcome(
                &ctx,
                budget_truncated,
                trunc,
                findings.is_empty(),
                oversized_blobs,
            ),
            repo: String::new(),
            policy_base_oid: String::new(),
            policy_hash: String::new(),
            rev_oid,
            merge_base_oid,
            total_entries,
            unique_blobs: unique_oids.len() as u64,
            scanned_blobs,
            cached_blobs,
            excluded_paths,
            oversized_blobs,
            binary_blobs,
            scanned_bytes,
            duration_ms: start.elapsed().as_millis() as u64,
            findings,
        };
        if !budget_truncated && let Some(ref e) = cache_env {
            let op = match &full_tree_oid {
                Some(t) => OdbOp::ScanFullTree(t.clone(), config_digest),
                None => OdbOp::ScanDelta(
                    report.merge_base_oid.clone(),
                    report.rev_oid.clone(),
                    config_digest,
                ),
            };
            self.put_odb_if_fresh(
                &path,
                e,
                op,
                report.clone(),
                tree_scan_report_bytes(&report),
            );
            if let (Some(tree_oid), Some((binary_paths, findings_by_path, oid_counts))) =
                (full_tree_oid, snap_state)
                && read_cache::repo_env_stamp(&path).as_ref() == Some(e)
            {
                self.save_tree_snapshot(
                    (path, config_digest),
                    TreeScanSnapshot {
                        env: e.clone(),
                        tree_oid,
                        total_entries,
                        excluded_paths,
                        oversized_paths,
                        binary_paths,
                        findings_by_path,
                        oid_counts,
                    },
                );
            }
        }
        Ok(report)
    }

    fn update_ref(&self, req: UpdateRefRequest) -> Result<(), RpcError> {
        self.check_epoch(&req.owner, &req.name, req.fencing_epoch)?;
        gitexec::update_ref(
            &self.git_dir(&req.owner, &req.name).display().to_string(),
            &req.r#ref,
            &req.new_oid,
            &req.expected_old_oid,
        )
        .map_err(|e| {
            let low = e.to_ascii_lowercase();
            if low.contains("cannot lock ref")
                || low.contains("but expected")
                || low.contains("already exists")
                || low.contains("reference already exists")
            {
                RpcError::Conflict(e)
            } else if low.contains("invalid ref") || low.contains("not a valid") {
                RpcError::BadRequest(e)
            } else {
                internal_err(e)
            }
        })
    }

    fn commit_tree(&self, req: CommitTreeRequest) -> Result<CommitTreeResponse, RpcError> {
        let git_dir = self.git_dir(&req.owner, &req.name).display().to_string();
        let commit_oid = gitexec::commit_tree(
            &git_dir,
            &req.tree_oid,
            &req.parent_oid,
            &req.author_name,
            &req.author_email,
            &req.message,
            &req.git_env,
        )
        .map_err(internal_err)?;
        Ok(CommitTreeResponse { commit_oid })
    }

    fn push_upstream(&self, req: UpstreamPushRequest) -> Result<UpstreamPushResponse, RpcError> {
        let git_dir = self.git_dir(&req.owner, &req.name).display().to_string();
        match gitexec::push_upstream(
            &git_dir,
            &req.upstream_url,
            &req.source_ref,
            &req.dest_ref,
            &req.default_branch,
            req.policy,
        ) {
            Ok(message) => Ok(UpstreamPushResponse {
                pushed: true,
                message,
            }),
            // Upstream git failures must reach the CP sideband verbatim.
            Err(e) => Err(RpcError::BadGateway(e)),
        }
    }

    fn land(&self, req: LandRequest) -> Result<LandResponse, RpcError> {
        self.check_epoch(&req.owner, &req.name, req.fencing_epoch)?;
        let git_dir = self.git_dir(&req.owner, &req.name).display().to_string();
        if matches!(req.mode, graft_core::wire::LandMode::FfOnly {}) {
            let (tree_oid, tree_found) =
                gitexec::resolve_ref(&git_dir, &[], &format!("{}^{{tree}}", req.head_oid))
                    .map_err(internal_err)?;
            if !tree_found {
                return Err(RpcError::BadRequest(format!(
                    "ff_only head commit {} not found",
                    req.head_oid
                )));
            }
            let can_ff = gitexec::is_ancestor(&git_dir, &req.expected_base, &req.head_oid)
                .map_err(internal_err)?;
            if !can_ff {
                let base_short: String = req.expected_base.chars().take(12).collect();
                let head_short: String = req.head_oid.chars().take(12).collect();
                return Err(RpcError::Conflict(format!(
                    "ff_only rejected: target base {base_short} is not an ancestor of head {head_short}",
                )));
            }
            if let Err(e) = gitexec::update_ref(
                &git_dir,
                &format!("refs/heads/{}", req.target_branch),
                &req.head_oid,
                &req.expected_base,
            ) {
                return Err(RpcError::Conflict(format!(
                    "target branch moved during ff_only land: {e}"
                )));
            }
            return Ok(LandResponse {
                clean: true,
                commit_oid: req.head_oid,
                tree_oid,
                conflict_paths: Vec::new(),
            });
        }
        let jobs = [MergeTreeJob {
            merge_base: String::new(),
            tree_a: req.expected_base.clone(),
            tree_b: req.head_oid.clone(),
            resolutions: Vec::new(),
        }];
        let results = gitexec::batch_merge_tree(&git_dir, &[], &jobs).map_err(internal_err)?;
        let mr = results
            .into_iter()
            .next()
            .ok_or_else(|| RpcError::Internal("merge-tree returned no result".into()))?;
        if !mr.clean {
            return Ok(LandResponse {
                clean: false,
                commit_oid: String::new(),
                tree_oid: mr.tree_oid,
                conflict_paths: mr.conflict_paths,
            });
        }
        let actor = if req.actor.is_empty() {
            "graft-train".to_string()
        } else {
            req.actor.clone()
        };
        let second_parent_oid = if !req.second_parent_oid.is_empty() {
            req.second_parent_oid.as_str()
        } else if matches!(req.mode, graft_core::wire::LandMode::Merge {})
            && !req.head_oid.is_empty()
            && req.head_oid != req.expected_base
        {
            req.head_oid.as_str()
        } else {
            ""
        };
        let commit_oid = gitexec::commit_tree_with_parents(&gitexec::CommitTreeParams {
            git_dir: &git_dir,
            tree_oid: &mr.tree_oid,
            parent_oid: &req.expected_base,
            second_parent_oid,
            author_name: &actor,
            author_email: &format!("{actor}@nwverse.local"),
            message: &req.commit_message,
            extra_env: &[],
        })
        .map_err(internal_err)?;
        if let Err(e) = gitexec::update_ref(
            &git_dir,
            &format!("refs/heads/{}", req.target_branch),
            &commit_oid,
            &req.expected_base,
        ) {
            return Err(RpcError::Conflict(format!(
                "target branch moved during land: {e}"
            )));
        }
        Ok(LandResponse {
            clean: true,
            commit_oid,
            tree_oid: mr.tree_oid,
            conflict_paths: Vec::new(),
        })
    }

    fn probe_peer_ref(&self, req: PeerProbeRequest) -> Result<PeerProbeResponse, RpcError> {
        if req.branch.is_empty() || req.peer_url.trim().is_empty() {
            return Err(RpcError::BadRequest(
                "peer probe requires branch and peer_url".into(),
            ));
        }
        graft_core::model::validate_repo_upstream_url(&req.peer_url)
            .map_err(RpcError::BadRequest)?;
        // Ensure the local bare repo exists (idempotent).
        self.ensure_repo(EnsureRepoRequest {
            owner: req.owner.clone(),
            name: req.name.clone(),
            default_branch: req.branch.clone(),
            bundle_uri: String::new(),
        })?;
        let git_dir_path = self.git_dir(&req.owner, &req.name);
        let git_dir = git_dir_path.display().to_string();
        let repo_lock = gitexec::repo_op_lock(&git_dir_path);
        let _guard = repo_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let local_ref = format!("refs/heads/{}", req.branch);
        let (local_oid, local_found) =
            gitexec::resolve_ref(&git_dir, &[], &local_ref).map_err(internal_err)?;
        let local_oid = if local_found {
            local_oid
        } else {
            String::new()
        };

        // `ls-remote` is the network/outage boundary: a missing/unreachable
        // peer surfaces as an error here and the CP records durable retry.
        let remote_heads = gitexec::ls_remote_heads(&req.peer_url).map_err(internal_err)?;
        let peer_ref = format!("refs/heads/{}", req.branch);
        let remote_oid = remote_heads
            .iter()
            .find(|r| r.name == peer_ref)
            .map(|r| r.oid.clone());
        let peer_present = remote_oid.is_some();

        // Zero-fetch fast path: when `ls-remote` already reports the exact same
        // OID as our local branch tip, skip the redundant `git fetch` HTTPS
        // round-trip entirely.
        if let Some(ref roid) = remote_oid
            && local_found
            && !local_oid.is_empty()
            && *roid == local_oid
        {
            return Ok(PeerProbeResponse {
                local_oid: local_oid.clone(),
                peer_oid: local_oid,
                relation: PeerRelation::Equal {},
            });
        }

        let mut peer_oid = String::new();
        if peer_present {
            let staging_ref = format!("refs/graft/peer-heads/upstream/{}", req.branch);
            gitexec::fetch_peer_head(&git_dir, &req.peer_url, &req.branch, &staging_ref)
                .map_err(internal_err)?;
            let (fetched, found) =
                gitexec::resolve_ref(&git_dir, &[], &staging_ref).map_err(internal_err)?;
            if found {
                peer_oid = fetched;
            }
            // Fall back to the ls-remote OID if the staging resolve is odd.
            if peer_oid.is_empty()
                && let Some(roid) = remote_oid
            {
                peer_oid = roid;
            }
        }

        let relation =
            classify_peer_relation(&git_dir, &local_oid, local_found, &peer_oid, peer_present)?;
        Ok(PeerProbeResponse {
            local_oid,
            peer_oid,
            relation,
        })
    }

    fn shadow_fetch(&self, req: ShadowFetchRequest) -> Result<ShadowFetchResponse, RpcError> {
        let network_prefix =
            gitexec::network_git_prefix(&req.upstream_url).map_err(RpcError::BadRequest)?;
        self.check_epoch(&req.owner, &req.name, req.fencing_epoch)?;
        self.ensure_repo(EnsureRepoRequest {
            owner: req.owner.clone(),
            name: req.name.clone(),
            default_branch: req.default_branch.clone(),
            bundle_uri: String::new(),
        })?;
        let git_dir_path = self.git_dir(&req.owner, &req.name);
        let git_dir = git_dir_path.display().to_string();
        let repo_lock = gitexec::repo_op_lock(&git_dir_path);
        let _guard = repo_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let recovered_locks = gitexec::clean_stale_locks(&git_dir, Duration::from_secs(120));
        if !recovered_locks.is_empty() {
            log_runtime(&format!(
                "graft-dp: cleaned stale lockfiles in {}/{}: {:?}",
                req.owner, req.name, recovered_locks
            ));
        }
        let pruned_shallow = gitexec::prune_dangling_shallow_entries(&git_dir);
        if pruned_shallow > 0 {
            log_runtime(&format!(
                "graft-dp: pruned {pruned_shallow} dangling shallow boundary OID(s) in {}/{}",
                req.owner, req.name
            ));
        }

        if !req.targeted_refspecs.is_empty() {
            return self.shadow_fetch_targeted(&req, &git_dir_path, &git_dir, &network_prefix);
        }

        let (remote_heads, remote_pr_oids) =
            gitexec::ls_remote_heads_and_prs(&req.upstream_url, &req.pr_numbers)
                .map_err(internal_err)?;
        let mut hidden_counts: BTreeMap<String, i64> = BTreeMap::new();
        let mut kept_refs = Vec::new();
        let mut hidden_total = 0i64;
        for r in &remote_heads {
            if let Some(pref) = matched_prefix(&r.name, &req.hide_ref_prefixes) {
                *hidden_counts.entry(pref.to_string()).or_insert(0) += 1;
                hidden_total += 1;
            } else {
                kept_refs.push(r.clone());
            }
        }

        let local_refs: HashMap<String, String> = gitexec::list_refs(&git_dir)
            .unwrap_or_default()
            .into_iter()
            .map(|r| (r.name, r.oid))
            .collect();
        let branch_ref = format!("refs/heads/{}", req.default_branch);
        let remote_branch_oid = remote_heads
            .iter()
            .find(|r| r.name == branch_ref)
            .map(|r| r.oid.as_str());

        let mut branch_refspecs: Vec<String> = Vec::new();
        if remote_branch_oid.is_none()
            || local_refs.get(&branch_ref).map(String::as_str) != remote_branch_oid
        {
            branch_refspecs.push(format!("+{branch_ref}:{branch_ref}"));
        }
        if req.fetch_all_kept {
            for r in &kept_refs {
                if r.name == branch_ref {
                    continue;
                }
                if local_refs.get(&r.name).map(String::as_str) != Some(r.oid.as_str()) {
                    branch_refspecs.push(format!("+{}:{}", r.name, r.name));
                }
            }
        }

        let mut pr_heads: BTreeMap<i64, String> = BTreeMap::new();
        let active_prs: BTreeSet<i64> = req.pr_numbers.iter().copied().collect();
        let mut pr_warnings = Vec::new();
        let mut changed_prs: Vec<i64> = Vec::new();
        for &n in &req.pr_numbers {
            match remote_pr_oids.get(&n) {
                None => pr_warnings.push(format!(
                    "PR #{n} not advertised by upstream (refs/pull/{n}/head missing)"
                )),
                Some(remote_oid) => {
                    let local_ref = format!("refs/graft/upstream-pr/{n}");
                    if local_refs.get(&local_ref).map(String::as_str) == Some(remote_oid.as_str()) {
                        pr_heads.insert(n, remote_oid.clone());
                    } else {
                        changed_prs.push(n);
                    }
                }
            }
        }

        let mut branch_fetched = false;
        let mut did_fetch = false;
        let mut pr_fetched_combined = false;
        if !branch_refspecs.is_empty() && !changed_prs.is_empty() {
            let mut combined_args = network_prefix.clone();
            combined_args.extend([
                "fetch".to_string(),
                "--no-tags".to_string(),
                "--prune".to_string(),
            ]);
            if req.shallow_depth > 0 {
                combined_args.push(format!("--depth={}", req.shallow_depth));
            }
            combined_args.push("--".to_string());
            combined_args.push(req.upstream_url.clone());
            combined_args.extend(branch_refspecs.iter().cloned());
            for n in &changed_prs {
                combined_args.push(format!("+refs/pull/{n}/head:refs/graft/upstream-pr/{n}"));
            }
            if gitexec::run(&git_dir, &[], &combined_args).is_ok_and(|o| o.code == 0) {
                branch_fetched = true;
                did_fetch = true;
                pr_fetched_combined = true;
            }
        }
        if !branch_fetched && !branch_refspecs.is_empty() {
            let mut fetch_args = network_prefix;
            fetch_args.extend([
                "fetch".to_string(),
                "--no-tags".to_string(),
                "--prune".to_string(),
            ]);
            if req.shallow_depth > 0 {
                fetch_args.push(format!("--depth={}", req.shallow_depth));
            }
            fetch_args.push("--".to_string());
            fetch_args.push(req.upstream_url.clone());
            fetch_args.extend(branch_refspecs);
            gitexec::must_run(&git_dir, &[], &fetch_args).map_err(internal_err)?;
            branch_fetched = true;
            did_fetch = true;
        }

        let base_oid = if !branch_fetched && let Some(local_oid) = local_refs.get(&branch_ref) {
            local_oid.clone()
        } else {
            gitexec::resolve_ref(&git_dir, &[], &branch_ref)
                .map(|(o, _)| o)
                .unwrap_or_default()
        };

        if !changed_prs.is_empty() {
            if !pr_fetched_combined {
                pr_warnings.extend(gitexec::fetch_pr_refs_bisect(
                    &git_dir,
                    &req.upstream_url,
                    req.shallow_depth,
                    &changed_prs,
                ));
                did_fetch = true;
            }
            if let Ok(fetched_refs) =
                gitexec::list_refs_by_prefix(&git_dir, "refs/graft/upstream-pr/")
            {
                let fetched_map: HashMap<i64, String> = fetched_refs
                    .into_iter()
                    .filter_map(|r| {
                        r.name
                            .strip_prefix("refs/graft/upstream-pr/")
                            .and_then(|s| s.parse::<i64>().ok())
                            .map(|n| (n, r.oid))
                    })
                    .collect();
                for n in &changed_prs {
                    if let Some(oid) = fetched_map.get(n) {
                        pr_heads.insert(*n, oid.clone());
                    }
                }
            }
        }

        let stale_pr_refs: Vec<&str> = local_refs
            .keys()
            .filter_map(|name| {
                let rest = name.strip_prefix("refs/graft/upstream-pr/")?;
                match rest.parse::<i64>() {
                    Ok(n) if active_prs.contains(&n) => None,
                    _ => Some(name.as_str()),
                }
            })
            .collect();
        let pruned = if stale_pr_refs.is_empty() {
            0
        } else {
            gitexec::delete_refs_batch(&git_dir, &stale_pr_refs).unwrap_or(0) as i64
        };

        if did_fetch {
            gitexec::write_commit_graph_incremental(&git_dir);
        }
        let repo_disk_bytes = gitexec::dir_disk_bytes(&git_dir);

        Ok(ShadowFetchResponse {
            base_oid,
            upstream_ref_count: remote_heads.len() as i64,
            kept_ref_count: kept_refs.len() as i64,
            hidden_ref_count: hidden_total,
            hidden_prefix_counts: hidden_counts,
            kept_refs,
            pr_heads,
            pruned_pr_refs: pruned,
            pr_fetch_warnings: pr_warnings,
            repo_disk_bytes,
        })
    }

    fn maintain(&self, req: MaintainRequest) -> Result<MaintainResponse, RpcError> {
        let start = Instant::now();
        let git_dir_path = self.git_dir(&req.owner, &req.name);
        let git_dir = git_dir_path.display().to_string();
        let repo_lock = gitexec::repo_op_lock(&git_dir_path);
        let _guard = repo_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let recovered_locks = gitexec::clean_stale_locks(&git_dir, Duration::from_secs(120));
        if !recovered_locks.is_empty() {
            log_runtime(&format!(
                "graft-dp: cleaned stale lockfiles in {}/{}: {:?}",
                req.owner, req.name, recovered_locks
            ));
        }
        let pruned_shallow = gitexec::prune_dangling_shallow_entries(&git_dir);
        if pruned_shallow > 0 {
            log_runtime(&format!(
                "graft-dp: pruned {pruned_shallow} dangling shallow boundary OID(s) in {}/{}",
                req.owner, req.name
            ));
        }
        if !git_dir_path.join("HEAD").exists() {
            return Err(RpcError::Internal(format!(
                "repo {}/{} not initialized",
                req.owner, req.name
            )));
        }
        let _ = gitexec::clean_stale_tmp_packs(&git_dir, Duration::from_secs(3600));
        let pruned_ephemeral = gitexec::prune_ephemeral_read_through_refs(&git_dir, 24 * 3600, 64);
        let (stats, before, after) = if pruned_shallow == 0
            && pruned_ephemeral == 0
            && gitexec::maintain_odb_is_idle(&git_dir)
        {
            let packs = gitexec::count_pack_files(&git_dir);
            let refs = gitexec::count_ref_fragments(&git_dir);
            let is_shallow = git_dir_path.join("shallow").exists();
            let disk = gitexec::dir_disk_bytes(&git_dir);
            (
                gitexec::OdbMaintenanceStats {
                    packs_before: packs,
                    packs_after: packs,
                    ref_tables_before: refs,
                    ref_tables_after: refs,
                    commit_graph_written: !is_shallow,
                },
                disk,
                disk,
            )
        } else {
            read_cache::bump_maintain_gen(&git_dir_path);
            self.read_cache.retain(|k| k.0.git_dir != git_dir_path);
            read_cache::invalidate_repo_refs(&git_dir_path);
            let before = gitexec::dir_disk_bytes(&git_dir);
            let maintain_res = gitexec::maintain_odb(&git_dir);
            read_cache::bump_maintain_gen(&git_dir_path);
            self.read_cache.retain(|k| k.0.git_dir != git_dir_path);
            read_cache::invalidate_repo_refs(&git_dir_path);
            let stats = maintain_res.map_err(internal_err)?;
            let after = gitexec::dir_disk_bytes(&git_dir);
            (stats, before, after)
        };

        let (bundle_bytes, bundle_uri, bundle_outcome) = if req.refresh_bundle {
            match self.refresh_static_bundle(&req.owner, &req.name, &req.default_branch) {
                Ok(outcome) => match &outcome {
                    BundleRefreshOutcome::Refreshed {
                        bundle_bytes,
                        bundle_uri,
                    } => (*bundle_bytes, bundle_uri.clone(), Some(outcome)),
                    BundleRefreshOutcome::NotRequested {}
                    | BundleRefreshOutcome::SkippedBudget { .. } => {
                        (0, String::new(), Some(outcome))
                    }
                },
                Err(e) => {
                    log_runtime(&format!(
                        "graft-dp: refresh_static_bundle {}/{} failed: {e}",
                        req.owner, req.name
                    ));
                    (0, String::new(), None)
                }
            }
        } else {
            (
                0,
                String::new(),
                Some(BundleRefreshOutcome::NotRequested {}),
            )
        };

        let mut swept = 0i64;
        let mut swept_bytes = 0i64;
        if req.artifact_max_age_seconds > 0 {
            let cutoff = SystemTime::now()
                .checked_sub(Duration::from_secs(req.artifact_max_age_seconds as u64))
                .unwrap_or(SystemTime::UNIX_EPOCH);
            let art_root = self.artifacts_dir(&req.owner, &req.name);
            sweep_artifacts(&art_root, cutoff, &mut swept, &mut swept_bytes);
        }

        Ok(MaintainResponse {
            disk_bytes_before: before,
            disk_bytes_after: after,
            packs_before: stats.packs_before,
            packs_after: stats.packs_after,
            ref_tables_before: stats.ref_tables_before,
            ref_tables_after: stats.ref_tables_after,
            closed_changes_pruned: 0,
            artifacts_swept: swept,
            artifacts_bytes_swept: swept_bytes,
            commit_graph_written: stats.commit_graph_written,
            bundle_bytes,
            bundle_uri,
            bundle_outcome,
            duration_ms: start.elapsed().as_millis() as i64,
        })
    }

    fn write_cob(&self, req: COBWriteRequest) -> Result<COBWriteResponse, RpcError> {
        verify_cob(&req.cob).map_err(|e| RpcError::Forbidden(e.to_string()))?;
        let raw = serde_json::to_vec(&req.cob).map_err(internal_err)?;
        let ref_name = req.cob.ref_name();
        let blob_oid = gitexec::write_blob_ref_create_only(
            &self.git_dir(&req.owner, &req.name).display().to_string(),
            &ref_name,
            &raw,
        )
        .map_err(|e| {
            if e.contains("already exists") || e.contains("cannot lock ref") {
                RpcError::Conflict(format!("COB ref {ref_name} already exists"))
            } else {
                internal_err(e)
            }
        })?;
        Ok(COBWriteResponse { ref_name, blob_oid })
    }

    fn list_cobs(&self, req: COBListRequest) -> Result<COBListResponse, RpcError> {
        let prefix = if req.prefix.is_empty() {
            "refs/graft/cob/".to_string()
        } else {
            req.prefix
        };
        let git_dir = self.git_dir(&req.owner, &req.name).display().to_string();
        let refs = gitexec::list_refs_by_prefix(&git_dir, &prefix).map_err(internal_err)?;
        let oids: Vec<&str> = refs.iter().map(|r| r.oid.as_str()).collect();
        let blobs = gitexec::read_blobs_by_oids(&git_dir, &oids).map_err(internal_err)?;
        let mut cobs = Vec::with_capacity(blobs.len());
        for raw in blobs.into_iter().flatten() {
            if let Ok(c) = serde_json::from_slice::<graft_core::federation::SignedCOB>(&raw) {
                cobs.push(c);
            }
        }
        Ok(COBListResponse { cobs })
    }

    fn sync_peer(&self, req: PeerSyncRequest) -> Result<PeerSyncResponse, RpcError> {
        graft_core::model::validate_repo_upstream_url(&req.peer_git_url)
            .map_err(RpcError::BadRequest)?;
        let git_dir = self.git_dir(&req.owner, &req.name).display().to_string();
        gitexec::fetch_peer_cobs(&git_dir, &req.peer_git_url).map_err(internal_err)?;
        let listed = self.list_cobs(COBListRequest {
            owner: req.owner.clone(),
            name: req.name.clone(),
            prefix: String::new(),
        })?;
        Ok(PeerSyncResponse {
            fetched_refs: listed.cobs.len() as i64,
            cobs: listed.cobs,
        })
    }

    fn apply_failover(&self, req: FailoverRequest) -> Result<FailoverResponse, RpcError> {
        let key = format!("{}/{}", req.owner, req.name);
        let cert_bytes = serde_json::to_vec(&req.cert).map_err(internal_err)?;
        let cert_digest = hex_encode(&Sha256::digest(&cert_bytes));
        let lock = self.epoch_lock(&key);
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cur = {
            let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
            inner.epochs.get(&key).cloned().unwrap_or_default()
        };
        let idempotent = req.cert.term == cur.failover_term
            && !cur.cert_digest.is_empty()
            && cur.cert_digest == cert_digest;
        if req.cert.term < cur.failover_term || (req.cert.term == cur.failover_term && !idempotent)
        {
            return Err(RpcError::StaleEpoch(format!(
                "failover term {} <= current persisted {}",
                req.cert.term, cur.failover_term
            )));
        }
        let next = if idempotent {
            cur
        } else {
            let next = PersistedEpoch {
                epoch: cur.epoch,
                failover_term: req.cert.term,
                cert_digest,
                node_id: req.cert.node_id.clone(),
                boot_id: req.cert.boot_id.clone(),
                leader_pub_key: req.cert.leader_pub_key.clone(),
            };
            self.save_epoch_locked(&req.owner, &req.name, &next)
                .map_err(|e| RpcError::Internal(format!("persist failover term: {e}")))?;
            self.inner
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .epochs
                .insert(key, next.clone());
            next
        };
        let raw_cert = serde_json::to_vec(&req.cert).map_err(internal_err)?;
        // Best-effort cert archival; retries re-attempt this idempotently.
        let _ = gitexec::write_blob_ref_create_only(
            &self.git_dir(&req.owner, &req.name).display().to_string(),
            &format!("refs/graft/cob/quorum_cert/term-{}", req.cert.term),
            &raw_cert,
        );
        Ok(FailoverResponse {
            persisted_term: next.failover_term,
            node_id: next.node_id,
            boot_id: next.boot_id,
            leader_pub_key: next.leader_pub_key,
        })
    }

    fn ingest_bundle(
        &self,
        req: SpawnBundleIngestDPRequest,
    ) -> Result<SpawnBundleIngestDPResponse, RpcError> {
        if req.fencing_epoch == 0 || req.fencing_epoch == u64::MAX {
            return Err(RpcError::BadRequest(format!(
                "invalid fencing epoch {} for bundle ingest",
                req.fencing_epoch
            )));
        }
        self.check_epoch(&req.owner, &req.name, req.fencing_epoch)?;
        let mut hasher = Sha256::new();
        hasher.update(&req.bundle_bytes);
        let got = hex_encode(&hasher.finalize());
        let declared = req.bundle_sha256.trim();
        if declared.len() != 64
            || !declared.bytes().all(|b| b.is_ascii_hexdigit())
            || !got.eq_ignore_ascii_case(declared)
        {
            return Err(RpcError::BadRequest(format!(
                "invalid bundle_sha256: got {got} want {declared:?} (must be 64 hex chars matching bundle bytes)"
            )));
        }
        let git_dir = self.git_dir(&req.owner, &req.name).display().to_string();
        // Isolate `git bundle unbundle` inside a temporary quarantine object
        // directory. Nothing enters the live ODB until every quarantine,
        // size, content and protected-path check has passed; the quarantine
        // directory (including rejected secret blobs) is removed on ANY error
        // or success via Drop.
        let quarantine = gitexec::BundleQuarantine::create().map_err(internal_err)?;
        let q_env = quarantine.extra_env(&git_dir);
        let head_oid =
            gitexec::unbundle_objects_quarantined(&git_dir, &req.bundle_bytes, &quarantine, &q_env)
                .map_err(|e| RpcError::BadRequest(format!("bundle verification failed: {e}")))?;
        let (head_ref_oid, head_found) =
            gitexec::resolve_ref(&git_dir, &q_env, "HEAD").map_err(internal_err)?;
        let base = if head_found && !head_ref_oid.is_empty() {
            match gitexec::merge_base(&git_dir, &q_env, &head_ref_oid, &head_oid) {
                Ok((mb, true)) if !mb.is_empty() => mb,
                _ => String::new(),
            }
        } else {
            String::new()
        };
        let q = req.quarantine.clone().unwrap_or_default();
        let max_blob_bytes = if q.max_blob_bytes > 0 {
            q.max_blob_bytes
        } else {
            graft_core::model::DEFAULT_MAX_BLOB_BYTES
        };
        let max_scan_bytes = if q.max_scan_bytes > 0 {
            q.max_scan_bytes
        } else {
            graft_core::model::DEFAULT_MAX_SCAN_BYTES
        };
        let params = gitexec::QuarantineScanParams {
            git_dir: &git_dir,
            extra_env: &q_env,
            base: &base,
            head: &head_oid,
            privacy_literals: &q.privacy_literals,
            reject_ai_trailer: q.reject_ai_trailer,
            max_blob_bytes,
            max_scan_bytes,
            custom_rules: &q.custom_rules,
            exclude_globs: &q.scan_exclude_globs,
        };
        let finding = gitexec::streaming_quarantine_scan(&params)
            .map_err(|e| RpcError::BadRequest(format!("bundle quarantine scan failed: {e}")))?;
        if !finding.allowed {
            return Err(RpcError::BadRequest(format!(
                "bundle rejected ({} / {}): {}",
                finding.code, finding.rule_id, finding.summary
            )));
        }
        if !q.protected_paths.is_empty() {
            let ds = gitexec::diff_stat(&git_dir, &q_env, &base, &head_oid)
                .map_err(|e| RpcError::BadRequest(format!("bundle diff failed: {e}")))?;
            let touched: Vec<String> = ds
                .all
                .into_iter()
                .filter(|p| graft_core::policy::matches_any_prefix_or_glob(p, &q.protected_paths))
                .collect();
            if !touched.is_empty() {
                return Err(RpcError::BadRequest(format!(
                    "bundle modifies protected paths: {}",
                    touched.join(", ")
                )));
            }
        }
        // All checks passed: migrate ONLY objects reachable from the approved
        // head from quarantine into the live ODB, then CAS-update the ref.
        let expected_old = req.expected_old_oid.trim();
        if !expected_old.is_empty() && !graft_core::model::is_hex_oid(expected_old) {
            return Err(RpcError::BadRequest(
                "invalid expected_old_oid: must be a hex object id".to_string(),
            ));
        }
        let expected_old = if expected_old.is_empty() {
            ZERO_OID
        } else {
            expected_old
        };
        gitexec::migrate_quarantined_objects(&git_dir, &q_env, &base, &head_oid)
            .map_err(internal_err)?;
        drop(quarantine);
        if !req.target_ref.is_empty() {
            gitexec::update_ref(&git_dir, &req.target_ref, &head_oid, expected_old)
                .map_err(|e| RpcError::Conflict(format!("bundle target ref update failed: {e}")))?;
        }
        Ok(SpawnBundleIngestDPResponse {
            ref_name: req.target_ref,
            head_oid,
        })
    }

    fn put_artifact(
        &self,
        owner: &str,
        name: &str,
        filename: &str,
        content_type: &str,
        change_num: i64,
        data: &[u8],
    ) -> Result<ArtifactMeta, RpcError> {
        let mut cur = std::io::Cursor::new(data);
        self.put_artifact_stream(owner, name, filename, content_type, change_num, &mut cur)
    }

    fn put_artifact_stream(
        &self,
        owner: &str,
        name: &str,
        filename: &str,
        content_type: &str,
        change_num: i64,
        reader: &mut dyn std::io::Read,
    ) -> Result<ArtifactMeta, RpcError> {
        use std::io::Write as _;
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

        if !graft_core::model::valid_segment(owner) || !graft_core::model::valid_segment(name) {
            return Err(RpcError::BadRequest("invalid repository coordinate".into()));
        }
        let art_root = self.artifacts_dir(owner, name);
        fs::create_dir_all(&art_root).map_err(internal_err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&art_root, fs::Permissions::from_mode(0o700));
        }
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = art_root.join(format!(".upload-{}-{seq}.tmp", std::process::id()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut tmp_file = opts.open(&tmp_path).map_err(internal_err)?;

        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total: u64 = 0;
        let stream_res = (|| -> std::io::Result<()> {
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                tmp_file.write_all(&buf[..n])?;
                total = total.saturating_add(n as u64);
            }
            tmp_file.sync_all()
        })();
        drop(tmp_file);
        if let Err(e) = stream_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(RpcError::BadRequest(format!("stream artifact write: {e}")));
        }

        let digest = hex_encode(&hasher.finalize());
        let art_dir = art_root.join(&digest[..2]);
        if let Err(e) = fs::create_dir_all(&art_dir) {
            let _ = fs::remove_file(&tmp_path);
            return Err(internal_err(e));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&art_dir, fs::Permissions::from_mode(0o700));
        }
        let blob_path = art_dir.join(&digest);
        if blob_path.exists() {
            let _ = fs::remove_file(&tmp_path);
        } else if let Err(e) = fs::rename(&tmp_path, &blob_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(internal_err(e));
        } else if let Ok(df) = fs::File::open(&art_dir) {
            let _ = df.sync_all();
        }

        let meta = ArtifactMeta {
            digest: digest.clone(),
            filename: filename.to_string(),
            content_type: if content_type.is_empty() {
                "application/octet-stream".to_string()
            } else {
                content_type.to_string()
            },
            size_bytes: total as i64,
            change_number: change_num,
            created_at: Timestamp::now_utc(),
        };
        let raw_meta = serde_json::to_vec(&meta).map_err(internal_err)?;
        let meta_path = blob_path.with_file_name(format!("{digest}.meta.json"));
        write_file_atomic_durable(&meta_path, &raw_meta).map_err(internal_err)?;
        Ok(meta)
    }

    fn get_artifact(
        &self,
        owner: &str,
        name: &str,
        digest: &str,
    ) -> Result<(Vec<u8>, ArtifactMeta), RpcError> {
        match self.open_artifact_stream(owner, name, digest, None)? {
            graft_core::traits::ArtifactOpenOutcome::Stream(mut s) => {
                let mut data = Vec::with_capacity(s.total_size.min(64 * 1024) as usize);
                std::io::Read::read_to_end(&mut s.body, &mut data).map_err(internal_err)?;
                Ok((data, s.meta))
            }
            graft_core::traits::ArtifactOpenOutcome::Unsatisfiable { .. } => {
                Err(RpcError::NotFound("artifact not found".into()))
            }
        }
    }

    fn open_artifact_stream(
        &self,
        owner: &str,
        name: &str,
        digest: &str,
        range: Option<&str>,
    ) -> Result<graft_core::traits::ArtifactOpenOutcome, RpcError> {
        use std::io::{Read as _, Seek as _, SeekFrom};
        if !graft_core::model::valid_segment(owner) || !graft_core::model::valid_segment(name) {
            return Err(RpcError::NotFound("artifact not found".into()));
        }
        let raw = digest.strip_prefix("sha256:").unwrap_or(digest);
        if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(RpcError::NotFound("artifact not found".into()));
        }
        let norm = raw.to_ascii_lowercase();
        let blob_path = self.artifacts_dir(owner, name).join(&norm[..2]).join(&norm);
        let mut file = fs::File::open(&blob_path)
            .map_err(|_| RpcError::NotFound("artifact not found".into()))?;
        let total_size = file.metadata().map_err(internal_err)?.len();
        let mut meta = ArtifactMeta {
            digest: norm.clone(),
            filename: String::new(),
            content_type: "application/octet-stream".to_string(),
            size_bytes: total_size as i64,
            change_number: 0,
            created_at: Timestamp::now_utc(),
        };
        if let Ok(raw_meta) = fs::read(blob_path.with_file_name(format!("{norm}.meta.json")))
            && let Ok(m) = serde_json::from_slice::<ArtifactMeta>(&raw_meta)
        {
            meta = m;
        }
        if meta.digest.is_empty() {
            meta.digest = norm;
        }
        meta.size_bytes = total_size as i64;

        match graft_core::http_body::parse_http_range(range, total_size) {
            graft_core::http_body::RangeParseResult::Unsatisfiable {} => {
                Ok(graft_core::traits::ArtifactOpenOutcome::Unsatisfiable { total_size })
            }
            graft_core::http_body::RangeParseResult::Satisfiable { start, end } => {
                file.seek(SeekFrom::Start(start)).map_err(internal_err)?;
                let len = end - start + 1;
                Ok(graft_core::traits::ArtifactOpenOutcome::Stream(
                    graft_core::traits::ArtifactStream {
                        meta,
                        total_size,
                        range_start: start,
                        range_end_inclusive: end,
                        is_partial: true,
                        body: Box::new(file.take(len)),
                    },
                ))
            }
            graft_core::http_body::RangeParseResult::None {} => {
                Ok(graft_core::traits::ArtifactOpenOutcome::Stream(
                    graft_core::traits::ArtifactStream {
                        meta,
                        total_size,
                        range_start: 0,
                        range_end_inclusive: total_size.saturating_sub(1),
                        is_partial: false,
                        body: Box::new(file),
                    },
                ))
            }
        }
    }
}

fn write_file_atomic_durable(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("artifact");
    let tmp = path.with_file_name(format!(".{fname}.{}.{n}.tmp", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Some(dir) = path.parent()
        && let Ok(df) = fs::File::open(dir)
    {
        let _ = df.sync_all();
    }
    Ok(())
}

fn sweep_artifacts(root: &Path, cutoff: SystemTime, swept: &mut i64, swept_bytes: &mut i64) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            sweep_artifacts(&path, cutoff, swept, swept_bytes);
            continue;
        }
        let is_meta = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".meta.json"));
        if is_meta {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if modified >= cutoff {
            continue;
        }
        let size = meta.len() as i64;
        if fs::remove_file(&path).is_ok() {
            *swept += 1;
            *swept_bytes += size;
            let _ = fs::remove_file(format!("{}.meta.json", path.display()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn run_git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn diff_modes_prevent_unrelated_two_dot_bloat_and_skip_diff_tree_for_merge_base_only() {
        let root = std::env::temp_dir().join(format!("graft-dp-diff-mode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dp = DataPlane::new(
            root.join("data"),
            "http://127.0.0.1:0".into(),
            "tok".into(),
            None,
            None,
        )
        .unwrap();
        dp.ensure_repo(EnsureRepoRequest {
            owner: "o".into(),
            name: "r".into(),
            default_branch: "main".into(),
            bundle_uri: String::new(),
        })
        .unwrap();
        let bare = dp.git_dir("o", "r");

        // Build two commits on main, one related PR branch, and one unrelated orphan commit.
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();
        run_git(&work, &["init", "-b", "main"]);
        fs::write(work.join("base.txt"), "base\n").unwrap();
        run_git(&work, &["add", "base.txt"]);
        run_git(&work, &["commit", "-m", "base"]);
        let base_oid = run_git(&work, &["rev-parse", "HEAD"]);

        run_git(&work, &["checkout", "-b", "pr"]);
        fs::write(work.join("pr.txt"), "pr\n").unwrap();
        run_git(&work, &["add", "pr.txt"]);
        run_git(&work, &["commit", "-m", "pr change"]);
        let pr_oid = run_git(&work, &["rev-parse", "HEAD"]);

        run_git(&work, &["checkout", "main"]);
        fs::write(work.join("main_only.txt"), "m\n").unwrap();
        run_git(&work, &["add", "main_only.txt"]);
        run_git(&work, &["commit", "-m", "advance main"]);
        let main_oid = run_git(&work, &["rev-parse", "HEAD"]);

        run_git(&work, &["checkout", "--orphan", "unrelated"]);
        run_git(&work, &["rm", "-rf", "."]);
        fs::write(work.join("orphan.txt"), "orphan\n").unwrap();
        run_git(&work, &["add", "orphan.txt"]);
        run_git(&work, &["commit", "-m", "orphan"]);
        let orphan_oid = run_git(&work, &["rev-parse", "HEAD"]);

        run_git(
            &bare,
            &[
                "fetch",
                work.to_str().unwrap(),
                "main:refs/heads/main",
                "pr:refs/heads/pr",
                "unrelated:refs/heads/unrelated",
            ],
        );

        // RequireMergeBase on related PR returns exact merge-base diff (only pr.txt).
        let rel = dp
            .diff(DiffRequest {
                owner: "o".into(),
                name: "r".into(),
                base: main_oid.clone(),
                head: pr_oid.clone(),
                git_env: Vec::new(),
                mode: DiffMode::RequireMergeBase {},
            })
            .unwrap();
        assert!(rel.has_merge_base);
        assert_eq!(rel.merge_base, base_oid);
        assert_eq!(rel.all, vec!["pr.txt".to_string()]);

        // MergeBaseOnly on related PR returns merge-base with empty paths.
        let mb_only = dp
            .diff(DiffRequest {
                owner: "o".into(),
                name: "r".into(),
                base: main_oid.clone(),
                head: pr_oid,
                git_env: Vec::new(),
                mode: DiffMode::MergeBaseOnly {},
            })
            .unwrap();
        assert!(mb_only.has_merge_base);
        assert_eq!(mb_only.merge_base, base_oid);
        assert!(mb_only.all.is_empty());

        // RequireMergeBase on unrelated/shallow-clipped history returns empty paths.
        let req_mb = dp
            .diff(DiffRequest {
                owner: "o".into(),
                name: "r".into(),
                base: main_oid.clone(),
                head: orphan_oid.clone(),
                git_env: Vec::new(),
                mode: DiffMode::RequireMergeBase {},
            })
            .unwrap();
        assert!(!req_mb.has_merge_base);
        assert!(req_mb.all.is_empty());
        assert!(req_mb.deleted.is_empty());

        // FallbackTwoDot preserves legacy behavior for quarantine/compare.
        let fb = dp
            .diff(DiffRequest {
                owner: "o".into(),
                name: "r".into(),
                base: main_oid,
                head: orphan_oid,
                git_env: Vec::new(),
                mode: DiffMode::FallbackTwoDot {},
            })
            .unwrap();
        assert!(!fb.has_merge_base);
        assert!(!fb.all.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn refresh_static_bundle_fast_path_cleans_stale_tmp_lock() {
        let root = std::env::temp_dir().join(format!("graft-dp-lock-heal-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dp = DataPlane::new(
            root.join("data"),
            "http://127.0.0.1:0".into(),
            "tok".into(),
            None,
            None,
        )
        .unwrap();
        dp.ensure_repo(EnsureRepoRequest {
            owner: "o".into(),
            name: "r".into(),
            default_branch: "main".into(),
            bundle_uri: String::new(),
        })
        .unwrap();
        let bare = dp.git_dir("o", "r");
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();
        run_git(&work, &["init", "-b", "main"]);
        fs::write(work.join("a.txt"), "hello\n").unwrap();
        run_git(&work, &["add", "."]);
        run_git(&work, &["commit", "-m", "c1"]);
        run_git(
            &bare,
            &["fetch", work.to_str().unwrap(), "main:refs/heads/main"],
        );

        // First call builds base.bundle + manifest.json.
        let BundleRefreshOutcome::Refreshed {
            bundle_bytes: b1,
            bundle_uri: u1,
        } = dp.refresh_static_bundle("o", "r", "main").unwrap()
        else {
            panic!("expected Refreshed on initial bundle build");
        };
        assert!(b1 > 0);
        let stale_lock = dp.bundles_dir("o", "r").join("base.bundle.tmp.lock");
        fs::write(&stale_lock, b"stale").unwrap();
        // Second call hits unchanged-tip fast path and must still remove stale lock.
        let BundleRefreshOutcome::Refreshed {
            bundle_bytes: b2,
            bundle_uri: u2,
        } = dp.refresh_static_bundle("o", "r", "main").unwrap()
        else {
            panic!("expected Refreshed on fast path");
        };
        assert_eq!(b1, b2);
        assert_eq!(u1, u2);
        assert!(!stale_lock.exists(), "fast path must prune stale .tmp.lock");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn bundle_budget_evaluation_and_env_parsing() {
        assert_eq!(DEFAULT_BUNDLE_MAX_REPO_BYTES, 512 * 1024 * 1024);
        assert_eq!(
            evaluate_bundle_budget(i64::MAX, 0),
            BundleBudgetVerdict::WithinBudget {
                repo_bytes: i64::MAX
            }
        );
        assert_eq!(
            evaluate_bundle_budget(1024, -1),
            BundleBudgetVerdict::WithinBudget { repo_bytes: 1024 }
        );
        assert_eq!(
            evaluate_bundle_budget(1024, 1024),
            BundleBudgetVerdict::WithinBudget { repo_bytes: 1024 }
        );
        assert_eq!(
            evaluate_bundle_budget(1025, 1024),
            BundleBudgetVerdict::ExceedsBudget {
                repo_bytes: 1025,
                limit_bytes: 1024
            }
        );
        assert_eq!(
            parse_bundle_max_repo_bytes(None),
            DEFAULT_BUNDLE_MAX_REPO_BYTES
        );
        assert_eq!(
            parse_bundle_max_repo_bytes(Some("")),
            DEFAULT_BUNDLE_MAX_REPO_BYTES
        );
        assert_eq!(parse_bundle_max_repo_bytes(Some("0")), 0);
        assert_eq!(parse_bundle_max_repo_bytes(Some(" 65536 ")), 65_536);
        assert_eq!(
            parse_bundle_max_repo_bytes(Some("-1")),
            DEFAULT_BUNDLE_MAX_REPO_BYTES
        );
        assert_eq!(
            parse_bundle_max_repo_bytes(Some("bad")),
            DEFAULT_BUNDLE_MAX_REPO_BYTES
        );
        assert_eq!(
            parse_bundle_max_repo_bytes(Some("99999999999999999999999")),
            DEFAULT_BUNDLE_MAX_REPO_BYTES
        );
        assert!(bundle_max_repo_bytes() >= 0);
    }

    #[test]
    fn refresh_static_bundle_skips_and_reclaims_when_over_budget() {
        let root = std::env::temp_dir().join(format!("graft-dp-budget-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dp = DataPlane::new(
            root.join("data"),
            "http://127.0.0.1:0".into(),
            "tok".into(),
            None,
            None,
        )
        .unwrap();
        for name in ["r", "fresh"] {
            dp.ensure_repo(EnsureRepoRequest {
                owner: "o".into(),
                name: name.into(),
                default_branch: "main".into(),
                bundle_uri: String::new(),
            })
            .unwrap();
        }
        let bare = dp.git_dir("o", "r");
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();
        run_git(&work, &["init", "-b", "main"]);
        fs::write(work.join("base.txt"), "hello\n".repeat(400)).unwrap();
        run_git(&work, &["add", "."]);
        run_git(&work, &["commit", "-m", "c1"]);
        run_git(
            &bare,
            &["fetch", work.to_str().unwrap(), "main:refs/heads/main"],
        );
        let BundleRefreshOutcome::Refreshed {
            bundle_bytes: b1,
            bundle_uri: uri1,
        } = dp
            .refresh_static_bundle_with_limit("o", "r", "main", 0)
            .unwrap()
        else {
            panic!("expected Refreshed for initial bundle");
        };
        assert!(b1 > 0 && uri1.ends_with("/o/r/bundles/list"));

        fs::write(work.join("inc.txt"), "inc\n").unwrap();
        run_git(&work, &["add", "."]);
        run_git(&work, &["commit", "-m", "c2"]);
        run_git(
            &bare,
            &["fetch", work.to_str().unwrap(), "main:refs/heads/main"],
        );
        let BundleRefreshOutcome::Refreshed {
            bundle_bytes: b2, ..
        } = dp
            .refresh_static_bundle_with_limit("o", "r", "main", 0)
            .unwrap()
        else {
            panic!("expected Refreshed for incremental bundle");
        };
        assert!(b2 >= b1);

        let bdir = dp.bundles_dir("o", "r");
        let sentinel = dp.repo_dir("o", "r").join("keep.sentinel");
        fs::write(&sentinel, b"keep").unwrap();
        let repo_bytes = gitexec::dir_disk_bytes(&bare.display().to_string());
        assert!(repo_bytes > 1);

        let stale_names = [
            "base.bundle",
            "inc-2.bundle",
            "list",
            "manifest.json",
            "base.bundle.tmp.lock",
        ];

        // Exact boundary remains within budget; 1 byte below skips even on unchanged tip.
        let BundleRefreshOutcome::Refreshed {
            bundle_bytes: exact,
            ..
        } = dp
            .refresh_static_bundle_with_limit("o", "r", "main", repo_bytes)
            .unwrap()
        else {
            panic!("expected Refreshed at exact budget boundary");
        };
        assert!(exact > 0);
        fs::write(bdir.join("base.bundle.tmp.lock"), b"stale").unwrap();
        let expected_reclaimed_bytes: u64 = stale_names
            .iter()
            .map(|n| fs::symlink_metadata(bdir.join(n)).unwrap().len())
            .sum();
        let over = dp
            .refresh_static_bundle_with_limit("o", "r", "main", repo_bytes - 1)
            .unwrap();
        assert_eq!(
            over,
            BundleRefreshOutcome::SkippedBudget {
                repo_bytes,
                limit_bytes: repo_bytes - 1,
                reclaimed_files: stale_names.len() as u64,
                reclaimed_bytes: expected_reclaimed_bytes,
            }
        );
        for stale in stale_names {
            assert!(
                !bdir.join(stale).exists(),
                "stale {stale} must be reclaimed"
            );
        }
        assert_eq!(dp.default_bundle_uri("o", "r"), "");
        assert!(bare.join("HEAD").is_file() && sentinel.is_file());

        // Fresh repo over budget skips cleanly without creating bundles/.
        let fresh_repo_bytes =
            gitexec::dir_disk_bytes(&dp.git_dir("o", "fresh").display().to_string());
        let fresh = dp
            .refresh_static_bundle_with_limit("o", "fresh", "main", 1)
            .unwrap();
        assert_eq!(
            fresh,
            BundleRefreshOutcome::SkippedBudget {
                repo_bytes: fresh_repo_bytes,
                limit_bytes: 1,
                reclaimed_files: 0,
                reclaimed_bytes: 0,
            }
        );
        assert!(!dp.bundles_dir("o", "fresh").exists());
        let _ = fs::remove_dir_all(&root);
    }
}
