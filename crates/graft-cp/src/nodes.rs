//! Multi-Data-Plane node registry and per-repo routing (#17).
//!
//! `graft-cp` must stay decoupled from `graft-dp` at compile time, so the
//! registry and router only ever touch the [`DataPlaneClient`] trait. The
//! concrete `RemoteDataPlaneClient` factory is injected by `graftd` (which
//! depends on both crates).
//!
//! Routing rule:
//! * an empty `RepoConfig.data_plane_node_id` -> the injected default client
//!   (100% backward compatible with all-in-one / a single `--dp-url`);
//! * a set node id -> the live client cached for that registered node URL.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use graft_core::model::{DataPlaneNode, DataPlaneNodeStatus, Timestamp};
use graft_core::traits::{DataPlaneClient, RpcError};
use graft_core::wire::{
    BatchMergeTreeRequest, BatchMergeTreeResponse, COBListRequest, COBListResponse,
    COBWriteRequest, COBWriteResponse, CommitInfoRequest, CommitMeta, CommitTreeRequest,
    CommitTreeResponse, DiffRequest, DiffResponse, EnsureRepoRequest, FailoverRequest,
    FailoverResponse, LandRequest, LandResponse, ListCommitsRequest, ListCommitsResponse,
    ListTreeRequest, ListTreeResponse, MaintainRequest, MaintainResponse, PatchDiffRequest,
    PatchDiffResponse, PeerProbeRequest, PeerProbeResponse, PeerSyncRequest, PeerSyncResponse,
    ReadBlobPreviewRequest, ReadBlobPreviewResponse, ReadBlobRequest, ReadBlobResponse, Ref,
    RepoKey, ResolveRefRequest, ResolveRefResponse, ScanRequest, ScanResponse, ShadowFetchRequest,
    ShadowFetchResponse, SpawnBundleIngestDPRequest, SpawnBundleIngestDPResponse, UpdateRefRequest,
    UpstreamPushRequest, UpstreamPushResponse,
};

use crate::error::{CpError, CpResult};
use crate::store::Store;

/// Factory that builds a concrete DP client for a registered node URL.
pub type DpClientFactory = Arc<dyn Fn(&str) -> Arc<dyn DataPlaneClient> + Send + Sync>;

/// Persistent registry of DP nodes plus a live client cache keyed by node id.
pub struct NodeRegistry {
    path: PathBuf,
    nodes: RwLock<BTreeMap<String, DataPlaneNode>>,
    clients: Mutex<HashMap<String, Arc<dyn DataPlaneClient>>>,
    factory: Mutex<Option<DpClientFactory>>,
    counter: std::sync::atomic::AtomicU64,
}

impl NodeRegistry {
    /// Load the registry from `<data-dir>/cp-state/nodes.json` (missing file
    /// starts empty; a corrupt file logs loudly before starting empty rather
    /// than silently wiping routes without a trace).
    #[must_use]
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join("cp-state").join("nodes.json");
        let nodes = match fs::read_to_string(&path) {
            Ok(raw) => match serde_json::from_str::<BTreeMap<String, DataPlaneNode>>(&raw) {
                Ok(parsed) => parsed,
                Err(err) => {
                    crate::timex::log_line(format!(
                        "ERROR: corrupt node registry at {}: {err}; falling back to empty registry",
                        path.display()
                    ));
                    BTreeMap::new()
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(err) => {
                crate::timex::log_line(format!(
                    "ERROR: unreadable node registry at {}: {err}",
                    path.display()
                ));
                BTreeMap::new()
            }
        };
        Self {
            path,
            nodes: RwLock::new(nodes),
            clients: Mutex::new(HashMap::new()),
            factory: Mutex::new(None),
            counter: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Inject the concrete client factory (called once by the daemon wiring).
    pub fn set_factory(&self, factory: DpClientFactory) {
        *self.factory.lock().unwrap_or_else(|e| e.into_inner()) = Some(factory);
    }

    fn persist_locked(&self, nodes: &BTreeMap<String, DataPlaneNode>) -> CpResult<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let raw = serde_json::to_string_pretty(nodes)?;
        let n = self
            .counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = self
            .path
            .with_file_name(format!("nodes-{}-{n}.tmp", std::process::id()));
        {
            use std::io::Write as _;
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(raw.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &self.path)?;
        if let Some(dir) = self.path.parent()
            && let Ok(df) = fs::File::open(dir)
        {
            let _ = df.sync_all();
        }
        Ok(())
    }

    /// Register (or update) a node. The id is the primary key. A URL change
    /// evicts any cached client so the next call dials the new URL.
    pub fn register(&self, mut node: DataPlaneNode) -> CpResult<DataPlaneNode> {
        if node.id.trim().is_empty() {
            return Err(CpError::invalid("node id is required"));
        }
        if !node.url.starts_with("http://") && !node.url.starts_with("https://") {
            return Err(CpError::invalid(format!(
                "node {} url must be an http(s) URL: {}",
                node.id, node.url
            )));
        }
        let mut nodes = self.nodes.write().unwrap_or_else(|e| e.into_inner());
        let previous_url = nodes.get(&node.id).map(|n| n.url.clone());
        if node.registered_at.is_zero() {
            node.registered_at = Timestamp::now_utc();
        }
        if node.last_heartbeat.is_zero() {
            node.last_heartbeat = Timestamp::now_utc();
        }
        nodes.insert(node.id.clone(), node.clone());
        self.persist_locked(&nodes)?;
        drop(nodes);
        if previous_url.as_deref() != Some(node.url.as_str()) {
            self.clients
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&node.id);
        }
        Ok(node)
    }

    /// Refresh the heartbeat; a draining node stays draining, otherwise it
    /// returns to `Active` (so an unhealthy node recovers on heartbeat).
    pub fn heartbeat(&self, id: &str) -> CpResult<DataPlaneNode> {
        let mut nodes = self.nodes.write().unwrap_or_else(|e| e.into_inner());
        let node = nodes
            .get_mut(id)
            .ok_or_else(|| CpError::NotFound(format!("data plane node {id}")))?;
        node.last_heartbeat = Timestamp::now_utc();
        if !matches!(node.status, DataPlaneNodeStatus::Draining {}) {
            node.status = DataPlaneNodeStatus::Active {};
        }
        let updated = node.clone();
        self.persist_locked(&nodes)?;
        Ok(updated)
    }

    /// Mark a node `Draining`. Existing repos keep serving; only new pins are
    /// rejected.
    pub fn drain(&self, id: &str) -> CpResult<DataPlaneNode> {
        let mut nodes = self.nodes.write().unwrap_or_else(|e| e.into_inner());
        let node = nodes
            .get_mut(id)
            .ok_or_else(|| CpError::NotFound(format!("data plane node {id}")))?;
        node.status = DataPlaneNodeStatus::Draining {};
        node.last_heartbeat = Timestamp::now_utc();
        let updated = node.clone();
        self.persist_locked(&nodes)?;
        Ok(updated)
    }

    /// Mark a node unhealthy (admin/ops use).
    pub fn mark_unhealthy(&self, id: &str) -> CpResult<DataPlaneNode> {
        let mut nodes = self.nodes.write().unwrap_or_else(|e| e.into_inner());
        let node = nodes
            .get_mut(id)
            .ok_or_else(|| CpError::NotFound(format!("data plane node {id}")))?;
        node.status = DataPlaneNodeStatus::Unhealthy {};
        let updated = node.clone();
        self.persist_locked(&nodes)?;
        Ok(updated)
    }

    pub fn get(&self, id: &str) -> CpResult<DataPlaneNode> {
        let nodes = self.nodes.read().unwrap_or_else(|e| e.into_inner());
        nodes
            .get(id)
            .cloned()
            .ok_or_else(|| CpError::NotFound(format!("data plane node {id}")))
    }

    /// List nodes sorted by id for stable API output.
    #[must_use]
    pub fn list(&self) -> Vec<DataPlaneNode> {
        let nodes = self.nodes.read().unwrap_or_else(|e| e.into_inner());
        nodes.values().cloned().collect()
    }

    /// Enforce the create-repo placement rule. Unknown nodes are a 400;
    /// draining/unhealthy nodes are a 409.
    pub fn check_creatable(&self, id: &str) -> CpResult<()> {
        let node = match self.get(id) {
            Ok(node) => node,
            Err(CpError::NotFound(_)) => {
                return Err(CpError::invalid(format!("unknown data plane node {id}")));
            }
            Err(e) => return Err(e),
        };
        if node.status.accepts_new_repos() {
            return Ok(());
        }
        Err(CpError::NodeUnavailable(format!(
            "node {id} is {} and cannot accept new repositories",
            node.status.as_str()
        )))
    }

    /// Return a live client for a node, building and caching it on first use.
    pub fn client_for(&self, node: &DataPlaneNode) -> CpResult<Arc<dyn DataPlaneClient>> {
        {
            let cache = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(client) = cache.get(&node.id) {
                return Ok(Arc::clone(client));
            }
        }
        let factory = self
            .factory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| CpError::Storage("DP client factory is not configured".to_string()))?;
        let client = factory(&node.url);
        let mut cache = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        Ok(Arc::clone(cache.entry(node.id.clone()).or_insert(client)))
    }
}

/// Routes every DP call for a repository to its pinned node, or to the default
/// client when the repo has no pin.
pub struct DataPlaneRouter {
    store: Arc<Store>,
    registry: Arc<NodeRegistry>,
    default_dp: Arc<dyn DataPlaneClient>,
}

impl DataPlaneRouter {
    #[must_use]
    pub fn new(
        store: Arc<Store>,
        registry: Arc<NodeRegistry>,
        default_dp: Arc<dyn DataPlaneClient>,
    ) -> Self {
        Self {
            store,
            registry,
            default_dp,
        }
    }

    fn client_for(&self, owner: &str, name: &str) -> Result<Arc<dyn DataPlaneClient>, RpcError> {
        let node_id = match self.store.get_repo(owner, name) {
            Ok(cfg) => cfg.data_plane_node_id,
            Err(CpError::NotFound(_)) => String::new(),
            Err(e) => return Err(e.to_rpc()),
        };
        if node_id.is_empty() {
            return Ok(Arc::clone(&self.default_dp));
        }
        let node = self.registry.get(&node_id).map_err(|e| e.to_rpc())?;
        self.registry.client_for(&node).map_err(|e| e.to_rpc())
    }
}

macro_rules! route_simple {
    ($this:expr, $method:ident, $req:expr) => {{
        let client = $this.client_for(&$req.owner, &$req.name)?;
        client.$method($req)
    }};
}

impl DataPlaneClient for DataPlaneRouter {
    fn ensure_repo(&self, req: EnsureRepoRequest) -> Result<(), RpcError> {
        route_simple!(self, ensure_repo, req)
    }

    fn list_refs(&self, key: RepoKey) -> Result<Vec<Ref>, RpcError> {
        let client = self.client_for(&key.owner, &key.name)?;
        client.list_refs(key)
    }

    fn resolve_ref(&self, req: ResolveRefRequest) -> Result<ResolveRefResponse, RpcError> {
        route_simple!(self, resolve_ref, req)
    }

    fn commit_info(&self, req: CommitInfoRequest) -> Result<CommitMeta, RpcError> {
        route_simple!(self, commit_info, req)
    }

    fn diff(&self, req: DiffRequest) -> Result<DiffResponse, RpcError> {
        route_simple!(self, diff, req)
    }

    fn read_blob(&self, req: ReadBlobRequest) -> Result<ReadBlobResponse, RpcError> {
        route_simple!(self, read_blob, req)
    }

    fn list_tree(&self, req: ListTreeRequest) -> Result<ListTreeResponse, RpcError> {
        route_simple!(self, list_tree, req)
    }

    fn read_blob_preview(
        &self,
        req: ReadBlobPreviewRequest,
    ) -> Result<ReadBlobPreviewResponse, RpcError> {
        route_simple!(self, read_blob_preview, req)
    }

    fn read_git_blob(
        &self,
        req: graft_core::wire::ReadGitBlobRequest,
    ) -> Result<graft_core::wire::ReadGitBlobResponse, RpcError> {
        route_simple!(self, read_git_blob, req)
    }

    fn list_commits(&self, req: ListCommitsRequest) -> Result<ListCommitsResponse, RpcError> {
        route_simple!(self, list_commits, req)
    }

    fn patch_diff(&self, req: PatchDiffRequest) -> Result<PatchDiffResponse, RpcError> {
        route_simple!(self, patch_diff, req)
    }

    fn batch_merge_tree(
        &self,
        req: BatchMergeTreeRequest,
    ) -> Result<BatchMergeTreeResponse, RpcError> {
        route_simple!(self, batch_merge_tree, req)
    }

    fn scan_quarantine(&self, req: ScanRequest) -> Result<ScanResponse, RpcError> {
        route_simple!(self, scan_quarantine, req)
    }

    fn update_ref(&self, req: UpdateRefRequest) -> Result<(), RpcError> {
        route_simple!(self, update_ref, req)
    }

    fn commit_tree(&self, req: CommitTreeRequest) -> Result<CommitTreeResponse, RpcError> {
        route_simple!(self, commit_tree, req)
    }

    fn push_upstream(&self, req: UpstreamPushRequest) -> Result<UpstreamPushResponse, RpcError> {
        route_simple!(self, push_upstream, req)
    }

    fn land(&self, req: LandRequest) -> Result<LandResponse, RpcError> {
        route_simple!(self, land, req)
    }

    fn probe_peer_ref(&self, req: PeerProbeRequest) -> Result<PeerProbeResponse, RpcError> {
        route_simple!(self, probe_peer_ref, req)
    }

    fn shadow_fetch(&self, req: ShadowFetchRequest) -> Result<ShadowFetchResponse, RpcError> {
        route_simple!(self, shadow_fetch, req)
    }

    fn maintain(&self, req: MaintainRequest) -> Result<MaintainResponse, RpcError> {
        route_simple!(self, maintain, req)
    }

    fn write_cob(&self, req: COBWriteRequest) -> Result<COBWriteResponse, RpcError> {
        route_simple!(self, write_cob, req)
    }

    fn list_cobs(&self, req: COBListRequest) -> Result<COBListResponse, RpcError> {
        route_simple!(self, list_cobs, req)
    }

    fn sync_peer(&self, req: PeerSyncRequest) -> Result<PeerSyncResponse, RpcError> {
        route_simple!(self, sync_peer, req)
    }

    fn apply_failover(&self, req: FailoverRequest) -> Result<FailoverResponse, RpcError> {
        route_simple!(self, apply_failover, req)
    }

    fn ingest_bundle(
        &self,
        req: SpawnBundleIngestDPRequest,
    ) -> Result<SpawnBundleIngestDPResponse, RpcError> {
        route_simple!(self, ingest_bundle, req)
    }

    fn put_artifact(
        &self,
        owner: &str,
        name: &str,
        filename: &str,
        content_type: &str,
        change_num: i64,
        data: &[u8],
    ) -> Result<graft_core::model::ArtifactMeta, RpcError> {
        let client = self.client_for(owner, name)?;
        client.put_artifact(owner, name, filename, content_type, change_num, data)
    }

    fn get_artifact(
        &self,
        owner: &str,
        name: &str,
        digest: &str,
    ) -> Result<(Vec<u8>, graft_core::model::ArtifactMeta), RpcError> {
        let client = self.client_for(owner, name)?;
        client.get_artifact(owner, name, digest)
    }

    fn put_artifact_stream(
        &self,
        owner: &str,
        name: &str,
        filename: &str,
        content_type: &str,
        change_num: i64,
        reader: &mut dyn std::io::Read,
    ) -> Result<graft_core::model::ArtifactMeta, RpcError> {
        let client = self.client_for(owner, name)?;
        client.put_artifact_stream(owner, name, filename, content_type, change_num, reader)
    }

    fn open_artifact_stream(
        &self,
        owner: &str,
        name: &str,
        digest: &str,
        range: Option<&str>,
    ) -> Result<graft_core::traits::ArtifactOpenOutcome, RpcError> {
        let client = self.client_for(owner, name)?;
        client.open_artifact_stream(owner, name, digest, range)
    }
}
