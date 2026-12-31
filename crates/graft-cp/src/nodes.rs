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

type ClientCache = HashMap<String, (String, Arc<dyn DataPlaneClient>)>;

/// Persistent registry of DP nodes plus a live client cache keyed by node id.
pub struct NodeRegistry {
    path: PathBuf,
    nodes: RwLock<BTreeMap<String, DataPlaneNode>>,
    clients: Mutex<ClientCache>,
    factory: Mutex<Option<DpClientFactory>>,
    counter: std::sync::atomic::AtomicU64,
    /// Serializes registry mutations + persistence off the `nodes` lock so
    /// heartbeat/register fsync never blocks `DataPlaneRouter::client_for`.
    persist_lock: Mutex<()>,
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
            persist_lock: Mutex::new(()),
        }
    }

    /// Inject the concrete client factory (called once by the daemon wiring).
    pub fn set_factory(&self, factory: DpClientFactory) {
        *self.factory.lock().unwrap_or_else(|e| e.into_inner()) = Some(factory);
    }

    fn persist_map(&self, nodes: &BTreeMap<String, DataPlaneNode>) -> CpResult<()> {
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
        let _persist = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        if node.registered_at.is_zero() {
            node.registered_at = Timestamp::now_utc();
        }
        if node.last_heartbeat.is_zero() {
            node.last_heartbeat = Timestamp::now_utc();
        }
        let id = node.id.clone();
        let (previous_url, candidate) = {
            let nodes = self.nodes.read().unwrap_or_else(|e| e.into_inner());
            let previous_url = nodes.get(&id).map(|n| n.url.clone());
            let mut candidate = nodes.clone();
            candidate.insert(id.clone(), node.clone());
            (previous_url, candidate)
        };
        self.persist_map(&candidate)?;
        self.nodes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), node.clone());
        if previous_url.as_deref() != Some(node.url.as_str()) {
            self.clients
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
        }
        Ok(node)
    }

    fn mutate_node(
        &self,
        id: &str,
        update: impl FnOnce(&mut DataPlaneNode),
    ) -> CpResult<DataPlaneNode> {
        let _persist = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (candidate, updated) = {
            let nodes = self.nodes.read().unwrap_or_else(|e| e.into_inner());
            let mut updated = nodes
                .get(id)
                .ok_or_else(|| CpError::NotFound(format!("data plane node {id}")))?
                .clone();
            update(&mut updated);
            let mut candidate = nodes.clone();
            candidate.insert(id.to_string(), updated.clone());
            (candidate, updated)
        };
        self.persist_map(&candidate)?;
        self.nodes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_string(), updated.clone());
        Ok(updated)
    }

    /// Refresh the heartbeat; a draining node stays draining, otherwise it
    /// returns to `Active` (so an unhealthy node recovers on heartbeat).
    pub fn heartbeat(&self, id: &str) -> CpResult<DataPlaneNode> {
        self.mutate_node(id, |updated| {
            updated.last_heartbeat = Timestamp::now_utc();
            if !matches!(updated.status, DataPlaneNodeStatus::Draining {}) {
                updated.status = DataPlaneNodeStatus::Active {};
            }
        })
    }

    /// Mark a node `Draining`. Existing repos keep serving; only new pins are
    /// rejected.
    pub fn drain(&self, id: &str) -> CpResult<DataPlaneNode> {
        self.mutate_node(id, |updated| {
            updated.status = DataPlaneNodeStatus::Draining {};
            updated.last_heartbeat = Timestamp::now_utc();
        })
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

    /// Return a live client for a node, always routing to the current registered URL.
    pub fn client_for(&self, node: &DataPlaneNode) -> CpResult<Arc<dyn DataPlaneClient>> {
        let target_url = {
            let nodes = self.nodes.read().unwrap_or_else(|e| e.into_inner());
            nodes
                .get(&node.id)
                .map_or_else(|| node.url.clone(), |current| current.url.clone())
        };
        {
            let cache = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((cached_url, client)) = cache.get(&node.id)
                && cached_url == &target_url
            {
                return Ok(Arc::clone(client));
            }
        }
        let factory = self
            .factory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| CpError::Storage("DP client factory is not configured".to_string()))?;
        let client = factory(&target_url);
        let nodes = self.nodes.read().unwrap_or_else(|e| e.into_inner());
        if let Some(current) = nodes.get(&node.id)
            && current.url == target_url
        {
            let mut cache = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((cached_url, existing)) = cache.get(&node.id)
                && cached_url == &target_url
            {
                return Ok(Arc::clone(existing));
            }
            cache.insert(node.id.clone(), (target_url, Arc::clone(&client)));
        }
        Ok(client)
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
        let node_id = self.store.repo_dp_node_id(owner, name).unwrap_or_default();
        if node_id.is_empty() {
            return Ok(Arc::clone(&self.default_dp));
        }
        let node = self.registry.get(&node_id).map_err(|e| e.to_rpc())?;
        self.registry.client_for(&node).map_err(|e| e.to_rpc())
    }
}

macro_rules! delegate_dp_methods {
    (
        unary {
            $($unary_fn:ident($req_ty:ty) -> $unary_ret:ty),* $(,)?
        }
        scoped {
            $($scoped_fn:ident($($arg:ident: $arg_ty:ty),*) -> $scoped_ret:ty),* $(,)?
        }
    ) => {
        $(
            fn $unary_fn(&self, req: $req_ty) -> Result<$unary_ret, RpcError> {
                self.client_for(&req.owner, &req.name)?.$unary_fn(req)
            }
        )*
        $(
            fn $scoped_fn(
                &self,
                owner: &str,
                name: &str,
                $($arg: $arg_ty),*
            ) -> Result<$scoped_ret, RpcError> {
                self.client_for(owner, name)?.$scoped_fn(owner, name, $($arg),*)
            }
        )*
    };
}

impl DataPlaneClient for DataPlaneRouter {
    delegate_dp_methods! {
        unary {
            ensure_repo(EnsureRepoRequest) -> (),
            list_refs(RepoKey) -> Vec<Ref>,
            resolve_ref(ResolveRefRequest) -> ResolveRefResponse,
            commit_info(CommitInfoRequest) -> CommitMeta,
            diff(DiffRequest) -> DiffResponse,
            read_blob(ReadBlobRequest) -> ReadBlobResponse,
            batch_read_blobs(graft_core::wire::BatchReadBlobsRequest) -> graft_core::wire::BatchReadBlobsResponse,
            list_tree(ListTreeRequest) -> ListTreeResponse,
            read_blob_preview(ReadBlobPreviewRequest) -> ReadBlobPreviewResponse,
            read_git_blob(graft_core::wire::ReadGitBlobRequest) -> graft_core::wire::ReadGitBlobResponse,
            list_commits(ListCommitsRequest) -> ListCommitsResponse,
            patch_diff(PatchDiffRequest) -> PatchDiffResponse,
            batch_merge_tree(BatchMergeTreeRequest) -> BatchMergeTreeResponse,
            chain_merge_tree(graft_core::wire::ChainMergeTreeRequest) -> graft_core::wire::ChainMergeTreeResponse,
            scan_quarantine(ScanRequest) -> ScanResponse,
            scan_tree(graft_core::wire::ScanTreeRequest) -> graft_core::wire::TreeScanReport,
            update_ref(UpdateRefRequest) -> (),
            commit_tree(CommitTreeRequest) -> CommitTreeResponse,
            push_upstream(UpstreamPushRequest) -> UpstreamPushResponse,
            land(LandRequest) -> LandResponse,
            probe_peer_ref(PeerProbeRequest) -> PeerProbeResponse,
            shadow_fetch(ShadowFetchRequest) -> ShadowFetchResponse,
            maintain(MaintainRequest) -> MaintainResponse,
            write_cob(COBWriteRequest) -> COBWriteResponse,
            list_cobs(COBListRequest) -> COBListResponse,
            sync_peer(PeerSyncRequest) -> PeerSyncResponse,
            apply_failover(FailoverRequest) -> FailoverResponse,
            ingest_bundle(SpawnBundleIngestDPRequest) -> SpawnBundleIngestDPResponse,
        }
        scoped {
            put_artifact(filename: &str, content_type: &str, change_num: i64, data: &[u8]) -> graft_core::model::ArtifactMeta,
            get_artifact(digest: &str) -> (Vec<u8>, graft_core::model::ArtifactMeta),
            put_artifact_stream(filename: &str, content_type: &str, change_num: i64, reader: &mut dyn std::io::Read) -> graft_core::model::ArtifactMeta,
            open_artifact_stream(digest: &str, range: Option<&str>) -> graft_core::traits::ArtifactOpenOutcome,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyDp(String);

    macro_rules! stub_dp_methods {
        ($($fn_name:ident($($arg_ty:ty),*) -> $ret_ty:ty),* $(,)?) => {
            $(
                fn $fn_name(&self, $(_: $arg_ty),*) -> Result<$ret_ty, RpcError> {
                    Err(RpcError::Internal(self.0.clone()))
                }
            )*
        };
    }

    impl DataPlaneClient for DummyDp {
        stub_dp_methods! {
            ensure_repo(EnsureRepoRequest) -> (),
            list_refs(RepoKey) -> Vec<Ref>,
            resolve_ref(ResolveRefRequest) -> ResolveRefResponse,
            update_ref(UpdateRefRequest) -> (),
            read_blob(ReadBlobRequest) -> ReadBlobResponse,
            batch_read_blobs(graft_core::wire::BatchReadBlobsRequest) -> graft_core::wire::BatchReadBlobsResponse,
            read_blob_preview(ReadBlobPreviewRequest) -> ReadBlobPreviewResponse,
            read_git_blob(graft_core::wire::ReadGitBlobRequest) -> graft_core::wire::ReadGitBlobResponse,
            list_tree(ListTreeRequest) -> ListTreeResponse,
            list_commits(ListCommitsRequest) -> ListCommitsResponse,
            commit_info(CommitInfoRequest) -> CommitMeta,
            commit_tree(CommitTreeRequest) -> CommitTreeResponse,
            diff(DiffRequest) -> DiffResponse,
            patch_diff(PatchDiffRequest) -> PatchDiffResponse,
            batch_merge_tree(BatchMergeTreeRequest) -> BatchMergeTreeResponse,
            chain_merge_tree(graft_core::wire::ChainMergeTreeRequest) -> graft_core::wire::ChainMergeTreeResponse,
            land(LandRequest) -> LandResponse,
            scan_quarantine(ScanRequest) -> ScanResponse,
            scan_tree(graft_core::wire::ScanTreeRequest) -> graft_core::wire::TreeScanReport,
            write_cob(COBWriteRequest) -> COBWriteResponse,
            list_cobs(COBListRequest) -> COBListResponse,
            apply_failover(FailoverRequest) -> FailoverResponse,
            sync_peer(PeerSyncRequest) -> PeerSyncResponse,
            probe_peer_ref(PeerProbeRequest) -> PeerProbeResponse,
            shadow_fetch(ShadowFetchRequest) -> ShadowFetchResponse,
            push_upstream(UpstreamPushRequest) -> UpstreamPushResponse,
            maintain(MaintainRequest) -> MaintainResponse,
            ingest_bundle(SpawnBundleIngestDPRequest) -> SpawnBundleIngestDPResponse,
            put_artifact(&str, &str, &str, &str, i64, &[u8]) -> graft_core::model::ArtifactMeta,
            get_artifact(&str, &str, &str) -> (Vec<u8>, graft_core::model::ArtifactMeta),
        }
    }

    #[test]
    fn failed_persist_rolls_back_and_stale_client_cannot_poison_cache() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("graft-nodes-test-{}-{nanos}", std::process::id()));
        let reg = NodeRegistry::load(&dir);
        reg.set_factory(Arc::new(|url| Arc::new(DummyDp(url.to_string()))));
        let v1 = DataPlaneNode {
            id: "n1".to_string(),
            url: "http://127.0.0.1:1001".to_string(),
            status: DataPlaneNodeStatus::Active {},
            registered_at: Timestamp::default(),
            last_heartbeat: Timestamp::default(),
        };
        let saved_v1 = reg.register(v1).expect("register v1");
        let v2 = DataPlaneNode {
            url: "http://127.0.0.1:1002".to_string(),
            ..saved_v1.clone()
        };
        let saved_v2 = reg.register(v2).expect("register v2");
        let stale_client = reg
            .client_for(&saved_v1)
            .expect("stale snapshot routes live");
        assert!(
            stale_client
                .ensure_repo(EnsureRepoRequest {
                    owner: "o".into(),
                    name: "r".into(),
                    default_branch: "main".into(),
                    bundle_uri: String::new(),
                })
                .unwrap_err()
                .to_string()
                .contains("1002")
        );
        let live_client = reg.client_for(&saved_v2).expect("live client");
        assert!(
            live_client
                .ensure_repo(EnsureRepoRequest {
                    owner: "o".into(),
                    name: "r".into(),
                    default_branch: "main".into(),
                    bundle_uri: String::new(),
                })
                .unwrap_err()
                .to_string()
                .contains("1002")
        );

        // Make persist fail by replacing cp-state/nodes.json with a directory.
        let nodes_path = dir.join("cp-state").join("nodes.json");
        fs::remove_file(&nodes_path).unwrap();
        fs::create_dir(&nodes_path).unwrap();
        let err_reg = reg.register(DataPlaneNode {
            id: "n2".into(),
            url: "http://127.0.0.1:1003".into(),
            status: DataPlaneNodeStatus::Active {},
            registered_at: Timestamp::default(),
            last_heartbeat: Timestamp::default(),
        });
        assert!(err_reg.is_err());
        assert!(reg.get("n2").is_err(), "failed register must roll back");
        assert!(reg.drain("n1").is_err());
        assert_eq!(
            reg.get("n1").unwrap().status,
            DataPlaneNodeStatus::Active {},
            "failed drain must roll back"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
