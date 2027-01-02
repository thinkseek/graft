//! A scripted in-crate `DataPlaneClient` for integration tests. It never
//! touches git; every RPC returns deterministic canned values.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use sha2::Digest;

use graft_core::model::{ArtifactMeta, PeerRelation, Timestamp};
use graft_core::traits::{DataPlaneClient, RpcError};
use graft_core::wire::{
    COBListRequest, COBListResponse, COBWriteRequest, COBWriteResponse, CommitInfoRequest,
    CommitMeta, CommitTreeRequest, CommitTreeResponse, DiffRequest, DiffResponse,
    EnsureRepoRequest, FailoverRequest, FailoverResponse, LandRequest, LandResponse,
    ListCommitsRequest, ListCommitsResponse, ListTreeRequest, ListTreeResponse, MaintainRequest,
    MaintainResponse, MergeTreeResult, PatchDiffRequest, PatchDiffResponse, PeerProbeRequest,
    PeerProbeResponse, PeerSyncRequest, PeerSyncResponse, ReadBlobPreviewRequest,
    ReadBlobPreviewResponse, ReadBlobRequest, ReadBlobResponse, Ref, ResolveRefRequest,
    ResolveRefResponse, ScanRequest, ScanResponse, ShadowFetchRequest, ShadowFetchResponse,
    SpawnBundleIngestDPRequest, SpawnBundleIngestDPResponse, UpdateRefRequest, UpstreamPushPolicy,
    UpstreamPushRequest, UpstreamPushResponse,
};

pub type UpdateRefHook = Arc<dyn Fn(&UpdateRefRequest) + Send + Sync>;
/// Returns true to fail the `update_ref` call.
pub type UpdateRefFailHook = Arc<dyn Fn(&UpdateRefRequest) -> bool + Send + Sync>;
pub type LandHook = Arc<dyn Fn(&LandRequest) + Send + Sync>;
pub type PeerProbeHook = Arc<dyn Fn(&PeerProbeRequest) + Send + Sync>;
/// Returns true to fail the `ensure_repo` call.
pub type EnsureRepoHook = Arc<dyn Fn(&EnsureRepoRequest) -> bool + Send + Sync>;

#[derive(Default)]
pub struct MockDp {
    pub calls: Mutex<Vec<String>>,
    pub artifacts: Mutex<HashMap<String, (Vec<u8>, ArtifactMeta)>>,
    pub conflict: Mutex<bool>,
    pub probe_responses: Mutex<VecDeque<PeerProbeResponse>>,
    pub update_ref_requests: Mutex<Vec<UpdateRefRequest>>,
    pub update_ref_failures: Mutex<usize>,
    pub fail_staging_delete: Mutex<bool>,
    pub stale_epoch_failures: Mutex<VecDeque<u64>>,
    pub on_update_ref: Mutex<Option<UpdateRefHook>>,
    pub fail_update_ref: Mutex<Option<UpdateRefFailHook>>,
    pub resolve_ref_not_found: Mutex<bool>,
    pub resolve_ref_oid_override: Mutex<Option<String>>,
    pub fail_resolve_ref: Mutex<Option<String>>,
    pub fail_read_blob: Mutex<Option<String>>,
    pub on_probe_peer: Mutex<Option<PeerProbeHook>>,
    pub on_land: Mutex<Option<LandHook>>,
    pub read_blobs: Mutex<HashMap<String, String>>,
    pub fail_failover: Mutex<Option<String>>,
    pub fail_diff: Mutex<Option<String>>,
    pub ingest_bundle_requests: Mutex<Vec<SpawnBundleIngestDPRequest>>,
    pub fail_ingest_bundle: Mutex<Option<String>>,
    pub fail_ensure_repo: Mutex<bool>,
    pub on_ensure_repo: Mutex<Option<EnsureRepoHook>>,
    pub extra_refs: Mutex<Vec<Ref>>,
    pub git_blobs: Mutex<HashMap<String, Vec<u8>>>,
    pub failover_stale: Mutex<Option<String>>,
    pub browse_revs: Mutex<Vec<String>>,
}

impl MockDp {
    pub fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::default())
    }

    fn record(&self, name: &str) {
        self.calls.lock().unwrap().push(name.to_string());
    }
}

fn rpc_not_found() -> RpcError {
    RpcError::NotFound("mock".to_string())
}

impl DataPlaneClient for MockDp {
    fn ensure_repo(&self, req: EnsureRepoRequest) -> Result<(), RpcError> {
        self.record("ensure_repo");
        let hook = self.on_ensure_repo.lock().unwrap().clone();
        if let Some(hook) = hook
            && hook(&req)
        {
            return Err(RpcError::Internal(
                "injected ensure_repo failure".to_string(),
            ));
        }
        if *self.fail_ensure_repo.lock().unwrap() {
            return Err(RpcError::Internal(
                "injected ensure_repo failure".to_string(),
            ));
        }
        Ok(())
    }

    fn list_refs(&self, key: graft_core::wire::RepoKey) -> Result<Vec<Ref>, RpcError> {
        self.record("list_refs");
        let mut refs = vec![Ref {
            name: format!("refs/heads/{}", key.name),
            oid: "a".repeat(40),
        }];
        refs.extend(self.extra_refs.lock().unwrap().iter().cloned());
        Ok(refs)
    }

    fn resolve_ref(&self, req: ResolveRefRequest) -> Result<ResolveRefResponse, RpcError> {
        self.record("resolve_ref");
        if let Some(msg) = self.fail_resolve_ref.lock().unwrap().clone() {
            return Err(RpcError::BadGateway(msg));
        }
        if req.rev.ends_with("^{tree}") {
            return Ok(ResolveRefResponse {
                oid: "t".repeat(40),
                found: true,
            });
        }
        if *self.resolve_ref_not_found.lock().unwrap() {
            return Ok(ResolveRefResponse {
                oid: String::new(),
                found: false,
            });
        }
        if let Some(oid) = self.resolve_ref_oid_override.lock().unwrap().clone() {
            return Ok(ResolveRefResponse { oid, found: true });
        }
        if req.rev.starts_with("refs/") || req.rev.len() == 40 {
            return Ok(ResolveRefResponse {
                oid: "b".repeat(40),
                found: true,
            });
        }
        Ok(ResolveRefResponse {
            oid: String::new(),
            found: false,
        })
    }

    fn commit_info(&self, _req: CommitInfoRequest) -> Result<CommitMeta, RpcError> {
        self.record("commit_info");
        Ok(CommitMeta {
            oid: "h".repeat(40),
            tree_oid: "t".repeat(40),
            parents: vec!["b".repeat(40)],
            author_name: "Ada".to_string(),
            author_email: "ada@example.com".to_string(),
            author_date: "2026-01-01T00:00:00Z".to_string(),
            subject: "test subject".to_string(),
            body: String::new(),
        })
    }

    fn diff(&self, _req: DiffRequest) -> Result<DiffResponse, RpcError> {
        self.record("diff");
        if let Some(msg) = self.fail_diff.lock().unwrap().clone() {
            return Err(RpcError::Internal(msg));
        }
        Ok(DiffResponse {
            merge_base: "b".repeat(40),
            has_merge_base: true,
            added: vec!["server/internal/x/a.go".to_string()],
            modified: vec!["web/src/app.ts".to_string()],
            deleted: Vec::new(),
            all: vec![
                "server/internal/x/a.go".to_string(),
                "web/src/app.ts".to_string(),
            ],
        })
    }

    fn read_blob(&self, req: ReadBlobRequest) -> Result<ReadBlobResponse, RpcError> {
        self.record("read_blob");
        if let Some(msg) = self.fail_read_blob.lock().unwrap().clone() {
            return Err(RpcError::Internal(msg));
        }
        if let Some(content) = self.read_blobs.lock().unwrap().get(&req.path).cloned() {
            return Ok(ReadBlobResponse {
                content,
                found: true,
            });
        }
        Ok(ReadBlobResponse {
            content: String::new(),
            found: false,
        })
    }

    fn list_tree(&self, req: ListTreeRequest) -> Result<ListTreeResponse, RpcError> {
        self.record("list_tree");
        self.browse_revs.lock().unwrap().push(req.rev.clone());
        Ok(ListTreeResponse {
            rev: req.rev,
            resolved_oid: "t".repeat(40),
            path: req.path,
            entries: Vec::new(),
            truncated_at: None,
        })
    }

    fn read_blob_preview(
        &self,
        req: ReadBlobPreviewRequest,
    ) -> Result<ReadBlobPreviewResponse, RpcError> {
        self.record("read_blob_preview");
        self.browse_revs.lock().unwrap().push(req.rev.clone());
        Ok(ReadBlobPreviewResponse {
            rev: req.rev,
            resolved_oid: "t".repeat(40),
            path: req.path,
            size: 0,
            payload: graft_core::wire::BlobPayload::Binary {},
        })
    }

    fn read_git_blob(
        &self,
        req: graft_core::wire::ReadGitBlobRequest,
    ) -> Result<graft_core::wire::ReadGitBlobResponse, RpcError> {
        self.record("read_git_blob");
        if let graft_core::wire::BlobLookup::Oid { oid } = &req.lookup
            && let Some(bytes) = self.git_blobs.lock().unwrap().get(oid).cloned()
        {
            return Ok(graft_core::wire::ReadGitBlobResponse {
                oid: oid.clone(),
                size: bytes.len() as u64,
                content_base64: graft_core::wire::encode_base64(&bytes),
                truncated: false,
            });
        }
        Ok(graft_core::wire::ReadGitBlobResponse {
            oid: "b".repeat(40),
            size: 0,
            content_base64: String::new(),
            truncated: false,
        })
    }

    fn list_commits(&self, req: ListCommitsRequest) -> Result<ListCommitsResponse, RpcError> {
        self.record("list_commits");
        self.browse_revs.lock().unwrap().push(req.rev.clone());
        Ok(ListCommitsResponse {
            rev: req.rev,
            commits: Vec::new(),
            next_skip: None,
        })
    }

    fn patch_diff(&self, req: PatchDiffRequest) -> Result<PatchDiffResponse, RpcError> {
        self.record("patch_diff");
        Ok(PatchDiffResponse {
            base: req.base,
            head: req.head,
            diff: String::new(),
            files_changed: 0,
            truncated_at: None,
        })
    }

    fn batch_merge_tree(
        &self,
        req: graft_core::wire::BatchMergeTreeRequest,
    ) -> Result<graft_core::wire::BatchMergeTreeResponse, RpcError> {
        self.record("batch_merge_tree");
        let conflict = *self.conflict.lock().unwrap();
        let results = req
            .jobs
            .iter()
            .enumerate()
            .map(|(i, _)| MergeTreeResult {
                clean: !conflict,
                tree_oid: format!("{i:x}{}", "t".repeat(39)),
                conflict_paths: if conflict {
                    vec!["web/src/app.ts".to_string()]
                } else {
                    Vec::new()
                },
                error: String::new(),
                auto_resolved_paths: Vec::new(),
            })
            .collect();
        Ok(graft_core::wire::BatchMergeTreeResponse { results })
    }

    fn scan_quarantine(&self, _req: ScanRequest) -> Result<ScanResponse, RpcError> {
        self.record("scan");
        Ok(ScanResponse {
            allowed: true,
            code: String::new(),
            rule_id: String::new(),
            summary: String::new(),
            paths: Vec::new(),
        })
    }

    fn update_ref(&self, req: UpdateRefRequest) -> Result<(), RpcError> {
        self.record("update_ref");
        let epoch = req.fencing_epoch;
        let owner = req.owner.clone();
        let name = req.name.clone();
        let hook = self.on_update_ref.lock().unwrap().clone();
        if let Some(cb) = hook {
            cb(&req);
        }
        self.update_ref_requests.lock().unwrap().push(req.clone());
        let fail_hook = self.fail_update_ref.lock().unwrap().clone();
        if let Some(cb) = fail_hook
            && cb(&req)
        {
            return Err(RpcError::Conflict(
                "injected update_ref failure".to_string(),
            ));
        }
        if let Some(current) = self.stale_epoch_failures.lock().unwrap().pop_front() {
            return Err(RpcError::StaleEpoch(format!(
                "got {epoch} < current {current} for {owner}/{name}"
            )));
        }
        let mut failures = self.update_ref_failures.lock().unwrap();
        if *failures > 0 {
            *failures -= 1;
            return Err(RpcError::Conflict(
                "ref moved: stale expected_old_oid".to_string(),
            ));
        }
        Ok(())
    }

    fn commit_tree(&self, req: CommitTreeRequest) -> Result<CommitTreeResponse, RpcError> {
        self.record("commit_tree");
        Ok(CommitTreeResponse {
            commit_oid: format!("{:040x}", req.tree_oid.len() + 7),
        })
    }

    fn push_upstream(&self, req: UpstreamPushRequest) -> Result<UpstreamPushResponse, RpcError> {
        self.record("push_upstream");
        if matches!(req.policy, UpstreamPushPolicy::StagingRefDelete {})
            && *self.fail_staging_delete.lock().unwrap()
        {
            return Err(RpcError::BadGateway(
                "mock staging delete failed".to_string(),
            ));
        }
        Ok(UpstreamPushResponse {
            pushed: true,
            message: "mock push ok".to_string(),
        })
    }

    fn land(&self, req: LandRequest) -> Result<LandResponse, RpcError> {
        self.record("land");
        if let Some(cb) = self.on_land.lock().unwrap().clone() {
            cb(&req);
        }
        Ok(LandResponse {
            clean: true,
            commit_oid: "c".repeat(40),
            tree_oid: "t".repeat(40),
            conflict_paths: Vec::new(),
        })
    }

    fn probe_peer_ref(&self, _req: PeerProbeRequest) -> Result<PeerProbeResponse, RpcError> {
        self.record("probe_peer_ref");
        let hook = self.on_probe_peer.lock().unwrap().clone();
        if let Some(cb) = hook {
            cb(&_req);
        }
        if let Some(resp) = self.probe_responses.lock().unwrap().pop_front() {
            return Ok(resp);
        }
        Ok(PeerProbeResponse {
            local_oid: "a".repeat(40),
            peer_oid: "a".repeat(40),
            relation: PeerRelation::Equal {},
        })
    }

    fn shadow_fetch(&self, _req: ShadowFetchRequest) -> Result<ShadowFetchResponse, RpcError> {
        self.record("shadow_fetch");
        Ok(ShadowFetchResponse {
            base_oid: "b".repeat(40),
            upstream_ref_count: 3,
            kept_ref_count: 2,
            hidden_ref_count: 1,
            hidden_prefix_counts: std::collections::BTreeMap::from([(
                "refs/heads/artifacts/".to_string(),
                1,
            )]),
            kept_refs: vec![Ref {
                name: "refs/heads/main".to_string(),
                oid: "b".repeat(40),
            }],
            pr_heads: std::collections::BTreeMap::new(),
            pruned_pr_refs: 0,
            pr_fetch_warnings: Vec::new(),
            repo_disk_bytes: 1234,
        })
    }

    fn maintain(&self, _req: MaintainRequest) -> Result<MaintainResponse, RpcError> {
        self.record("maintain");
        Ok(MaintainResponse {
            disk_bytes_before: 1000,
            disk_bytes_after: 800,
            packs_before: 3,
            packs_after: 2,
            ref_tables_before: 3,
            ref_tables_after: 1,
            closed_changes_pruned: 0,
            artifacts_swept: 1,
            artifacts_bytes_swept: 100,
            commit_graph_written: true,
            bundle_bytes: 50,
            bundle_uri: "bundle".to_string(),
            bundle_outcome: None,
            duration_ms: 5,
        })
    }

    fn write_cob(&self, _req: COBWriteRequest) -> Result<COBWriteResponse, RpcError> {
        self.record("write_cob");
        Ok(COBWriteResponse {
            ref_name: "refs/graft/cob/change/x".to_string(),
            blob_oid: "o".repeat(40),
        })
    }

    fn list_cobs(&self, _req: COBListRequest) -> Result<COBListResponse, RpcError> {
        self.record("list_cobs");
        Ok(COBListResponse { cobs: Vec::new() })
    }

    fn sync_peer(&self, _req: PeerSyncRequest) -> Result<PeerSyncResponse, RpcError> {
        self.record("sync_peer");
        Ok(PeerSyncResponse {
            fetched_refs: 1,
            cobs: Vec::new(),
        })
    }

    fn apply_failover(&self, req: FailoverRequest) -> Result<FailoverResponse, RpcError> {
        self.record("failover");
        if let Some(msg) = self.failover_stale.lock().unwrap().clone() {
            return Err(RpcError::StaleEpoch(msg));
        }
        if let Some(msg) = self.fail_failover.lock().unwrap().clone() {
            return Err(RpcError::Internal(msg));
        }
        Ok(FailoverResponse {
            persisted_term: req.cert.term.max(7),
            node_id: "node".to_string(),
            boot_id: "boot".to_string(),
            leader_pub_key: "k".to_string(),
        })
    }

    fn ingest_bundle(
        &self,
        req: SpawnBundleIngestDPRequest,
    ) -> Result<SpawnBundleIngestDPResponse, RpcError> {
        self.record("ingest_bundle");
        self.ingest_bundle_requests.lock().unwrap().push(req);
        if let Some(msg) = self.fail_ingest_bundle.lock().unwrap().clone() {
            return Err(RpcError::Internal(msg));
        }
        Ok(SpawnBundleIngestDPResponse {
            ref_name: "refs/changes/spawn-task/head".to_string(),
            head_oid: "h".repeat(40),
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
        self.record("put_artifact");
        let hash = sha2::Sha256::digest(data);
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        let digest = format!("sha256:{hex}");
        let meta = ArtifactMeta {
            digest: digest.clone(),
            filename: filename.to_string(),
            content_type: content_type.to_string(),
            size_bytes: data.len() as i64,
            change_number: change_num,
            created_at: Timestamp::now_utc(),
        };
        self.artifacts.lock().unwrap().insert(
            format!("{owner}/{name}/{digest}"),
            (data.to_vec(), meta.clone()),
        );
        Ok(meta)
    }

    fn get_artifact(
        &self,
        owner: &str,
        name: &str,
        digest: &str,
    ) -> Result<(Vec<u8>, ArtifactMeta), RpcError> {
        self.record("get_artifact");
        let key = format!("{owner}/{name}/{digest}");
        self.artifacts
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .ok_or_else(rpc_not_found)
    }
}
