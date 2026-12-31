//! Architectural boundary traits between Control Plane (`graft-cp`) and Data Plane (`graft-dp`).
//!
//! Because `graft-cp` depends ONLY on `graft-core` and NEVER on `graft-dp`,
//! Rust's crate dependency graph enforces the CP/DP separation invariant at compile time.

use thiserror::Error;

use crate::model::ArtifactMeta;
use crate::wire::{
    AuthorizeGitRequest, AuthorizeGitResponse, BatchMergeTreeRequest, BatchMergeTreeResponse,
    BatchReadBlobsRequest, BatchReadBlobsResponse, COBListRequest, COBListResponse,
    COBWriteRequest, COBWriteResponse, ChainMergeTreeRequest, ChainMergeTreeResponse,
    CommitInfoRequest, CommitMeta, CommitTreeRequest, CommitTreeResponse, DiffRequest,
    DiffResponse, EnsureRepoRequest, FailoverRequest, FailoverResponse, HookRequest, HookResponse,
    LandRequest, LandResponse, ListCommitsRequest, ListCommitsResponse, ListTreeRequest,
    ListTreeResponse, MaintainRequest, MaintainResponse, MergeTreeJob, MergeTreeResult,
    PatchDiffRequest, PatchDiffResponse, PeerProbeRequest, PeerProbeResponse, PeerSyncRequest,
    PeerSyncResponse, ReadBlobPreviewRequest, ReadBlobPreviewResponse, ReadBlobRequest,
    ReadBlobResponse, ReadGitBlobRequest, ReadGitBlobResponse, Ref, RepoKey, ResolveRefRequest,
    ResolveRefResponse, ScanRequest, ScanResponse, ScanTreeRequest, ShadowFetchRequest,
    ShadowFetchResponse, SpawnBundleIngestDPRequest, SpawnBundleIngestDPResponse, TreeScanReport,
    UpdateRefRequest, UpstreamPushRequest, UpstreamPushResponse,
};

/// Closed error sum type across CP <-> DP boundaries.
#[derive(Debug, Error)]
pub enum RpcError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("stale fencing epoch: {0}")]
    StaleEpoch(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("upstream error: {0}")]
    BadGateway(String),
    #[error("internal error: {0}")]
    Internal(String),
}

/// Streaming CAS artifact handle returned by [`DataPlaneClient::open_artifact_stream`] (#40).
pub struct ArtifactStream {
    pub meta: ArtifactMeta,
    pub total_size: u64,
    pub range_start: u64,
    pub range_end_inclusive: u64,
    pub is_partial: bool,
    pub body: Box<dyn std::io::Read + Send>,
}

/// Closed outcome of opening a CAS artifact stream with an optional HTTP `Range` (#40).
pub enum ArtifactOpenOutcome {
    Stream(ArtifactStream),
    Unsatisfiable { total_size: u64 },
}

/// Sole boundary through which Control Plane invokes Git ODB, merge compute, federation refs, and CAS I/O.
pub trait DataPlaneClient: Send + Sync {
    fn ensure_repo(&self, req: EnsureRepoRequest) -> Result<(), RpcError>;
    fn list_refs(&self, key: RepoKey) -> Result<Vec<Ref>, RpcError>;
    fn resolve_ref(&self, req: ResolveRefRequest) -> Result<ResolveRefResponse, RpcError>;
    fn commit_info(&self, req: CommitInfoRequest) -> Result<CommitMeta, RpcError>;
    fn diff(&self, req: DiffRequest) -> Result<DiffResponse, RpcError>;
    fn read_blob(&self, req: ReadBlobRequest) -> Result<ReadBlobResponse, RpcError>;
    /// Batch-read many `rev:path` blobs in one RPC / `git cat-file --batch`.
    fn batch_read_blobs(
        &self,
        req: BatchReadBlobsRequest,
    ) -> Result<BatchReadBlobsResponse, RpcError> {
        let blobs = req
            .items
            .into_iter()
            .map(|item| {
                let r = self.read_blob(ReadBlobRequest {
                    owner: req.owner.clone(),
                    name: req.name.clone(),
                    rev: item.rev,
                    path: item.path,
                    git_env: req.git_env.clone(),
                })?;
                Ok(
                    if req.max_bytes > 0 && r.found && r.content.len() > req.max_bytes {
                        ReadBlobResponse::missing()
                    } else {
                        r
                    },
                )
            })
            .collect::<Result<Vec<_>, RpcError>>()?;
        Ok(BatchReadBlobsResponse { blobs })
    }
    /// List a tree at a revision/path for the read-only code browser.
    fn list_tree(&self, req: ListTreeRequest) -> Result<ListTreeResponse, RpcError>;
    /// Read a size-bounded, binary-aware blob preview.
    fn read_blob_preview(
        &self,
        req: ReadBlobPreviewRequest,
    ) -> Result<ReadBlobPreviewResponse, RpcError>;
    /// Read a size-bounded raw Git blob as standard base64 by OID or path (#19).
    fn read_git_blob(&self, req: ReadGitBlobRequest) -> Result<ReadGitBlobResponse, RpcError>;
    /// Paginated commit log for the browser.
    fn list_commits(&self, req: ListCommitsRequest) -> Result<ListCommitsResponse, RpcError>;
    /// Bounded unified patch between two revisions (root commits supported).
    fn patch_diff(&self, req: PatchDiffRequest) -> Result<PatchDiffResponse, RpcError>;
    fn batch_merge_tree(
        &self,
        req: BatchMergeTreeRequest,
    ) -> Result<BatchMergeTreeResponse, RpcError>;
    /// Sequentially chain merge-tree steps on a cumulative tree in one RPC /
    /// persistent `git merge-tree --stdin` session.
    fn chain_merge_tree(
        &self,
        req: ChainMergeTreeRequest,
    ) -> Result<ChainMergeTreeResponse, RpcError> {
        let mut cur_tree = req.base_tree;
        let mut results = Vec::with_capacity(req.steps.len());
        for step in req.steps {
            let batch = self.batch_merge_tree(BatchMergeTreeRequest {
                owner: req.owner.clone(),
                name: req.name.clone(),
                git_env: req.git_env.clone(),
                jobs: vec![MergeTreeJob {
                    merge_base: step.merge_base,
                    tree_a: cur_tree.clone(),
                    tree_b: step.head,
                    resolutions: Vec::new(),
                }],
            })?;
            let res = batch
                .results
                .into_iter()
                .next()
                .unwrap_or_else(|| MergeTreeResult::error("empty merge-tree response"));
            if res.clean && res.error.is_empty() && !res.tree_oid.is_empty() {
                cur_tree = res.tree_oid.clone();
            }
            results.push(res);
        }
        Ok(ChainMergeTreeResponse { results })
    }
    fn scan_quarantine(&self, req: ScanRequest) -> Result<ScanResponse, RpcError>;
    /// Zero-checkout bare-ODB full-tree or delta content scan with
    /// content-addressed `(blob_oid, rules_digest)` verdict caching.
    fn scan_tree(&self, _req: ScanTreeRequest) -> Result<TreeScanReport, RpcError> {
        Err(RpcError::Internal("scan_tree not implemented".to_string()))
    }
    fn update_ref(&self, req: UpdateRefRequest) -> Result<(), RpcError>;
    fn commit_tree(&self, req: CommitTreeRequest) -> Result<CommitTreeResponse, RpcError>;
    fn push_upstream(&self, req: UpstreamPushRequest) -> Result<UpstreamPushResponse, RpcError>;
    fn land(&self, req: LandRequest) -> Result<LandResponse, RpcError>;
    /// Probe the peer's branch and compute the exact 4-way relation. The peer
    /// tip is fetched only into `refs/graft/peer-heads/...`; never into the
    /// tracked local branch.
    fn probe_peer_ref(&self, req: PeerProbeRequest) -> Result<PeerProbeResponse, RpcError>;
    fn shadow_fetch(&self, req: ShadowFetchRequest) -> Result<ShadowFetchResponse, RpcError>;
    fn maintain(&self, req: MaintainRequest) -> Result<MaintainResponse, RpcError>;
    fn write_cob(&self, req: COBWriteRequest) -> Result<COBWriteResponse, RpcError>;
    fn list_cobs(&self, req: COBListRequest) -> Result<COBListResponse, RpcError>;
    fn sync_peer(&self, req: PeerSyncRequest) -> Result<PeerSyncResponse, RpcError>;
    fn apply_failover(&self, req: FailoverRequest) -> Result<FailoverResponse, RpcError>;
    fn ingest_bundle(
        &self,
        req: SpawnBundleIngestDPRequest,
    ) -> Result<SpawnBundleIngestDPResponse, RpcError>;
    fn put_artifact(
        &self,
        owner: &str,
        name: &str,
        filename: &str,
        content_type: &str,
        change_num: i64,
        data: &[u8],
    ) -> Result<ArtifactMeta, RpcError>;
    fn get_artifact(
        &self,
        owner: &str,
        name: &str,
        digest: &str,
    ) -> Result<(Vec<u8>, ArtifactMeta), RpcError>;
    /// Stream an artifact payload directly into CAS without full-body RAM buffering (#40).
    fn put_artifact_stream(
        &self,
        owner: &str,
        name: &str,
        filename: &str,
        content_type: &str,
        change_num: i64,
        reader: &mut dyn std::io::Read,
    ) -> Result<ArtifactMeta, RpcError> {
        let mut buf = Vec::new();
        reader
            .read_to_end(&mut buf)
            .map_err(|e| RpcError::BadRequest(format!("read artifact body: {e}")))?;
        self.put_artifact(owner, name, filename, content_type, change_num, &buf)
    }
    /// Open a streaming CAS artifact reader supporting optional RFC 9110 `Range` (#40).
    fn open_artifact_stream(
        &self,
        owner: &str,
        name: &str,
        digest: &str,
        range: Option<&str>,
    ) -> Result<ArtifactOpenOutcome, RpcError> {
        let (data, meta) = self.get_artifact(owner, name, digest)?;
        let total_size = data.len() as u64;
        match crate::http_body::parse_http_range(range, total_size) {
            crate::http_body::RangeParseResult::Unsatisfiable {} => {
                Ok(ArtifactOpenOutcome::Unsatisfiable { total_size })
            }
            crate::http_body::RangeParseResult::Satisfiable { start, end } => {
                let slice = data[start as usize..=end as usize].to_vec();
                Ok(ArtifactOpenOutcome::Stream(ArtifactStream {
                    meta,
                    total_size,
                    range_start: start,
                    range_end_inclusive: end,
                    is_partial: true,
                    body: Box::new(std::io::Cursor::new(slice)),
                }))
            }
            crate::http_body::RangeParseResult::None {} => {
                Ok(ArtifactOpenOutcome::Stream(ArtifactStream {
                    meta,
                    total_size,
                    range_start: 0,
                    range_end_inclusive: total_size.saturating_sub(1),
                    is_partial: false,
                    body: Box::new(std::io::Cursor::new(data)),
                }))
            }
        }
    }
}

/// Sole boundary through which Data Plane queries authorization and receive hooks.
pub trait ControlPlaneClient: Send + Sync {
    fn authorize_git(&self, req: AuthorizeGitRequest) -> Result<AuthorizeGitResponse, RpcError>;
    fn handle_hook(&self, req: HookRequest) -> Result<HookResponse, RpcError>;
}
