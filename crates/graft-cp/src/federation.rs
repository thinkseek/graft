//! Federation, signed COB projection, quorum failover and spawn-bundle ingest.
//!
//! Rust port of `internal/controlplane/federation.go`. Cryptographic
//! verification and canonicalization live in `graft_core::federation`; Git
//! ref/ODB operations go through [`graft_core::traits::DataPlaneClient`].

use sha2::{Digest, Sha256};

use graft_core::federation::{
    COBKind, DelegatesConfig, FedError, FencingVerdict, QuorumCert, SignedCOB, fingerprint_hex,
    parse_delegates_config, state_digest, valid_cob_id, verify_cob, verify_cob_authorized,
    verify_quorum_cert,
};
use graft_core::model::{
    Attestation, Change, ChangeStateKind, Principal, PrincipalKind, RepoConfig,
};
use graft_core::text::{base64_decode, hex_encode};
use graft_core::traits::RpcError;
use graft_core::wire::{
    BlobLookup, COBListRequest, COBWriteRequest, FailoverRequest, PeerSyncRequest,
    ReadGitBlobRequest, RepoKey, ResolveRefRequest, SpawnBundleIngestDPRequest,
    SpawnBundleIngestRequest, SpawnBundleIngestResponse, SpawnQuarantinePolicy,
};

use crate::controlplane::ControlPlane;
use crate::error::{CpError, CpResult};

fn authorize_projected_cob(
    dcfg: &DelegatesConfig,
    has_delegates: bool,
    cob: &SignedCOB,
) -> CpResult<()> {
    if !valid_cob_id(&cob.id) {
        return Err(CpError::Federation(FedError::InvalidSignature(format!(
            "invalid COB id {:?}: must be a single safe ref segment",
            cob.id
        ))));
    }
    match cob.kind {
        COBKind::Change => {
            if !has_delegates {
                return Err(CpError::Federation(FedError::InvalidDelegates(
                    "missing .graft/delegates.json trust root for change COB".to_string(),
                )));
            }
            verify_cob_authorized(dcfg, cob, "delegator")?;
        }
        COBKind::Attestation => {
            if !has_delegates {
                return Err(CpError::Federation(FedError::InvalidDelegates(
                    "missing .graft/delegates.json trust root for attestation COB".to_string(),
                )));
            }
            verify_cob_authorized(dcfg, cob, "attester")?;
        }
        COBKind::Review | COBKind::QuorumCert => {
            return Err(CpError::Federation(FedError::InvalidSignature(format!(
                "unsupported COB kind {} for projection",
                cob.kind.as_str()
            ))));
        }
    }
    Ok(())
}

fn reject_reserved_projected_change_id(change_id: &str, allow_spawn_prefix: bool) -> CpResult<()> {
    if crate::controlplane::is_reserved_change_id(change_id)
        && !(allow_spawn_prefix && change_id.starts_with("spawn-"))
    {
        return Err(CpError::invalid(format!(
            "change_id {change_id:?} uses a reserved server-managed prefix"
        )));
    }
    Ok(())
}

/// Parse the DP's higher persisted failover term from a `StaleEpoch` message
/// of the form `failover term N <= current persisted M`. Split deployments
/// deliver the message inside an HTTP 409 JSON error body, so stop at the
/// first non-digit (`9"}`) instead of splitting on whitespace.
fn parse_failover_persisted_term(msg: &str) -> Option<u64> {
    let marker = "current persisted ";
    let idx = msg.find(marker)?;
    let rest = &msg[idx + marker.len()..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

impl ControlPlane {
    fn load_trusted_delegates(
        &self,
        cfg: &RepoConfig,
    ) -> CpResult<(DelegatesConfig, String, bool)> {
        let base = self.dp.resolve_ref(graft_core::wire::ResolveRefRequest {
            owner: cfg.owner.clone(),
            name: cfg.name.clone(),
            rev: format!("refs/heads/{}", cfg.default_branch),
            git_env: Vec::new(),
        });
        let empty_delegates = || DelegatesConfig {
            version: 0,
            quorum: 0,
            sequencer_pub_key: String::new(),
            delegates: Vec::new(),
        };
        let base_res = match base {
            Ok(r) if r.found && !r.oid.is_empty() => r,
            Ok(r) if r.found => {
                return Err(CpError::Rpc(RpcError::BadGateway(
                    "resolve_ref returned found=true with empty oid".to_string(),
                )));
            }
            Ok(_) | Err(RpcError::NotFound(_)) => {
                return Ok((empty_delegates(), String::new(), false));
            }
            Err(e) => return Err(CpError::Rpc(e)),
        };
        let blob = self.dp.read_blob(graft_core::wire::ReadBlobRequest {
            owner: cfg.owner.clone(),
            name: cfg.name.clone(),
            rev: base_res.oid.clone(),
            path: ".graft/delegates.json".to_string(),
            git_env: Vec::new(),
        });
        let blob = match blob {
            Ok(b) if b.found => b,
            Ok(_) | Err(RpcError::NotFound(_)) => {
                return Ok((empty_delegates(), base_res.oid, false));
            }
            Err(e) => return Err(CpError::Rpc(e)),
        };
        let dcfg = parse_delegates_config(&blob.content)?;
        Ok((dcfg, base_res.oid, true))
    }

    /// Validate and persist a signed COB, then project it into CP state.
    pub fn record_signed_cob(
        &self,
        owner: &str,
        name: &str,
        cob: SignedCOB,
    ) -> CpResult<graft_core::wire::COBWriteResponse> {
        self.record_signed_cob_with_spawn_trust(owner, name, cob, false)
    }

    fn record_signed_cob_with_spawn_trust(
        &self,
        owner: &str,
        name: &str,
        mut cob: SignedCOB,
        allow_spawn_prefix: bool,
    ) -> CpResult<graft_core::wire::COBWriteResponse> {
        let cfg = self.store.get_repo(owner, name)?;
        if cob.repo.is_empty() {
            cob.repo = cfg.full_name();
        }
        if cob.repo != cfg.full_name() {
            return Err(CpError::Federation(FedError::InvalidSignature(format!(
                "cob repo {} != {}",
                cob.repo,
                cfg.full_name()
            ))));
        }
        verify_cob(&cob)?;

        let (dcfg, base_oid, has_delegates) = self.load_trusted_delegates(&cfg)?;
        authorize_projected_cob(&dcfg, has_delegates, &cob)?;
        if cob.kind == COBKind::Attestation {
            let att: Attestation = serde_json::from_value(cob.payload.clone())
                .map_err(|e| CpError::Invalid(format!("invalid attestation payload: {e}")))?;
            let tp = self.load_trusted_policy(&cfg, &base_oid, &[]);
            if !att.policy_hash.is_empty()
                && !tp.policy_hash.is_empty()
                && att.policy_hash != tp.policy_hash
            {
                return Err(CpError::Federation(FedError::InvalidSignature(format!(
                    "attestation policy_hash {} != trusted base {}",
                    att.policy_hash, tp.policy_hash
                ))));
            }
        }

        let written = self.dp.write_cob(COBWriteRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            cob: cob.clone(),
        })?;
        self.project_cob(&cfg, &dcfg, has_delegates, &cob, allow_spawn_prefix)?;
        Ok(written)
    }

    /// List COBs from the Data Plane.
    pub fn list_cobs(
        &self,
        owner: &str,
        name: &str,
        prefix: &str,
    ) -> CpResult<graft_core::wire::COBListResponse> {
        Ok(self.dp.list_cobs(COBListRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            prefix: prefix.to_string(),
        })?)
    }

    fn project_cob(
        &self,
        cfg: &RepoConfig,
        dcfg: &DelegatesConfig,
        has_delegates: bool,
        cob: &SignedCOB,
        allow_spawn_prefix: bool,
    ) -> CpResult<String> {
        // Serialize COB projection with other per-repo mutation paths in the
        // declared lock hierarchy (`shadow -> mutation -> epoch -> persist`).
        // Ingest callers drop their isolated spawn-bundle lock before reaching
        // here so no lock-order inversion is possible.
        let mutation_lock = self.repo_mutation_lock(&cfg.owner, &cfg.name);
        let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
        match cob.kind {
            COBKind::Change => {
                let mut incoming: Change = crate::compat::change_from_value(cob.payload.clone())?;
                let change_id = if incoming.change_id.is_empty() {
                    cob.id.clone()
                } else {
                    incoming.change_id.clone()
                };
                reject_reserved_projected_change_id(&change_id, allow_spawn_prefix)?;
                let existing = self
                    .store
                    .get_change_by_change_id(&cfg.owner, &cfg.name, &change_id)?;
                let c = if let Some(existing) = existing {
                    // Terminal changes are immutable history: a signed COB may
                    // never resurrect or rewrite a Merged/Closed change.
                    if matches!(
                        existing.state,
                        ChangeStateKind::Merged | ChangeStateKind::Closed
                    ) {
                        return Err(CpError::Federation(FedError::InvalidSignature(format!(
                            "change {change_id} is terminal ({}) and cannot be updated by COB projection",
                            existing.state.as_str()
                        ))));
                    }
                    // COBs may update content fields only; state, number,
                    // author, merged commit and speculative train fields are
                    // server-managed and derived from the local store.
                    let mut merged = existing;
                    merged.title = incoming.title;
                    merged.source_ref = incoming.source_ref;
                    if !incoming.target_branch.is_empty() {
                        merged.target_branch = incoming.target_branch;
                    }
                    merged.base_oid = incoming.base_oid;
                    merged.head_oid = incoming.head_oid;
                    merged.draft = incoming.draft;
                    merged.claim_issue = incoming.claim_issue;
                    merged.upstream_url = incoming.upstream_url;
                    merged.upstream_pr_number = incoming.upstream_pr_number;
                    if !incoming.updated_at.is_zero() {
                        merged.updated_at = incoming.updated_at;
                    }
                    merged
                } else {
                    incoming.change_id = change_id;
                    // New projected changes are server-numbered and always
                    // start open; never accept a COB-forged Merged/Closed state
                    // or train/merge bookkeeping.
                    incoming.number = 0;
                    incoming.state = ChangeStateKind::Open;
                    incoming.merged_commit_oid.clear();
                    incoming.train_position = 0;
                    incoming.speculative_tree_oid.clear();
                    incoming.speculative_commit_oid.clear();
                    incoming.train_evicted_head_oid.clear();
                    // Author identity is always derived from the verified COB
                    // signature key / author_id, never from the payload.
                    incoming.author = Principal {
                        kind: PrincipalKind::Agent,
                        login: fingerprint_hex(&cob.author_pub_key),
                        agent_id: cob.author_id.clone(),
                        ..crate::controlplane::zero_principal()
                    };
                    incoming
                };
                let (evaluated, _) = self.evaluate_change(&cfg.owner, &cfg.name, &[], c)?;
                self.store.upsert_change(&cfg.owner, &cfg.name, evaluated)?;
                Ok("change".to_string())
            }
            COBKind::Attestation => {
                // Defense in depth: every projected attestation (including
                // required-check passes) must be signed by a trusted attester
                // delegate; a self-signed COB with no trust root is rejected.
                if !has_delegates {
                    return Err(CpError::Federation(FedError::InvalidDelegates(
                        "missing .graft/delegates.json trust root for attestation COB".to_string(),
                    )));
                }
                verify_cob_authorized(dcfg, cob, "attester")?;
                let mut att: Attestation = serde_json::from_value(cob.payload.clone())
                    .map_err(|e| CpError::Invalid(e.to_string()))?;
                if att.id.is_empty() {
                    att.id = cob.id.clone();
                }
                // Never trust payload-controlled attribution: bind the
                // attestation creator to the verified COB signing key.
                att.created_by = fingerprint_hex(&cob.author_pub_key);
                self.store.add_attestation(&cfg.owner, &cfg.name, att)?;
                Ok("attestation".to_string())
            }
            _ => Ok(String::new()),
        }
    }

    /// Rebuild projection state deterministically from DP COBs.
    ///
    /// If the CP `cp-state` document was wiped (zero-JSON disaster recovery),
    /// a minimal repository config is recreated so trust roots (delegates and
    /// policy) are loaded from the Git ODB. The signed COBs themselves are
    /// recovered verbatim from `refs/graft/cob/*`.
    pub fn reconstruct_from_cobs(
        &self,
        owner: &str,
        name: &str,
    ) -> CpResult<graft_core::wire::FederationSyncResponse> {
        let cfg = match self.store.get_repo(owner, name) {
            Ok(cfg) => cfg,
            Err(CpError::NotFound(_)) => {
                let mut boot = RepoConfig::new(owner, name, None);
                boot.normalize()
                    .map_err(|e| CpError::invalid(e.to_string()))?;
                self.store.create_repo(boot.clone())?;
                boot
            }
            Err(e) => return Err(e),
        };
        let (dcfg, _base_oid, has_delegates) = self.load_trusted_delegates(&cfg)?;
        let archived_term = self.restore_quorum_term_from_archive(&cfg, &dcfg, has_delegates)?;
        if archived_term > 0 {
            self.store
                .advance_spawn_quorum_term(owner, name, archived_term)?;
            self.store.advance_ref_epoch(owner, name, archived_term)?;
        }
        let listed = self.dp.list_cobs(COBListRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            prefix: String::new(),
        })?;
        self.project_verified_cobs(&cfg, "", &listed.cobs, true)
    }

    /// Scan archived `refs/graft/cob/quorum_cert/term-*` blobs, verify each
    /// certificate against the trusted delegates, and return the highest valid
    /// term so CP fencing state can be restored after zero-JSON DR.
    fn restore_quorum_term_from_archive(
        &self,
        cfg: &RepoConfig,
        dcfg: &DelegatesConfig,
        has_delegates: bool,
    ) -> CpResult<u64> {
        if !has_delegates {
            return Ok(0);
        }
        let refs = self
            .dp
            .list_refs(RepoKey {
                owner: cfg.owner.clone(),
                name: cfg.name.clone(),
            })
            .unwrap_or_default();
        let mut max_term = 0u64;
        for r in refs {
            let Some(term_raw) = r.name.strip_prefix("refs/graft/cob/quorum_cert/term-") else {
                continue;
            };
            let Ok(term) = term_raw.parse::<u64>() else {
                continue;
            };
            if term == 0 || term <= max_term {
                continue;
            }
            let Ok(blob) = self.dp.read_git_blob(ReadGitBlobRequest {
                owner: cfg.owner.clone(),
                name: cfg.name.clone(),
                lookup: BlobLookup::Oid { oid: r.oid.clone() },
                max_bytes: 1024 * 1024,
            }) else {
                continue;
            };
            if blob.truncated {
                continue;
            }
            let Some(raw) = base64_decode(&blob.content_base64) else {
                continue;
            };
            let Ok(cert) = serde_json::from_slice::<QuorumCert>(&raw) else {
                continue;
            };
            if cert.term != term || cert.repo != cfg.full_name() {
                continue;
            }
            if verify_quorum_cert(dcfg, &cert).is_err() {
                continue;
            }
            max_term = term;
        }
        Ok(max_term)
    }

    /// Fetch from a peer and converge verified COBs.
    pub fn sync_peer_federation(
        &self,
        owner: &str,
        name: &str,
        peer_git_url: &str,
    ) -> CpResult<graft_core::wire::FederationSyncResponse> {
        graft_core::model::validate_repo_upstream_url(peer_git_url).map_err(CpError::Invalid)?;
        let cfg = self.store.get_repo(owner, name)?;
        let synced = self.dp.sync_peer(PeerSyncRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            peer_git_url: peer_git_url.to_string(),
        })?;
        self.project_verified_cobs(&cfg, peer_git_url, &synced.cobs, false)
    }

    fn project_verified_cobs(
        &self,
        cfg: &RepoConfig,
        peer_url: &str,
        cobs: &[SignedCOB],
        allow_spawn_prefix: bool,
    ) -> CpResult<graft_core::wire::FederationSyncResponse> {
        let (dcfg, base_oid, has_delegates) = self.load_trusted_delegates(cfg)?;
        let tp = self.load_trusted_policy(cfg, &base_oid, &[]);

        let mut out = graft_core::wire::FederationSyncResponse {
            repo: cfg.full_name(),
            peer_git_url: peer_url.to_string(),
            total_cobs: cobs.len() as i64,
            valid_cobs: 0,
            rejected_cobs: 0,
            projected_change: 0,
            projected_attest: 0,
            state_digest: String::new(),
        };
        let mut valid: Vec<SignedCOB> = Vec::new();
        for c in cobs {
            if c.repo != cfg.full_name() || verify_cob(c).is_err() {
                out.rejected_cobs += 1;
                continue;
            }
            if authorize_projected_cob(&dcfg, has_delegates, c).is_err() {
                out.rejected_cobs += 1;
                continue;
            }
            if c.kind == COBKind::Attestation {
                let att_ok =
                    serde_json::from_value::<Attestation>(c.payload.clone()).is_ok_and(|att| {
                        att.policy_hash.is_empty()
                            || tp.policy_hash.is_empty()
                            || att.policy_hash == tp.policy_hash
                    });
                if !att_ok {
                    out.rejected_cobs += 1;
                    continue;
                }
            }
            match self.project_cob(cfg, &dcfg, has_delegates, c, allow_spawn_prefix) {
                Ok(kind) => {
                    valid.push(c.clone());
                    out.valid_cobs += 1;
                    match kind.as_str() {
                        "change" => out.projected_change += 1,
                        "attestation" => out.projected_attest += 1,
                        _ => {}
                    }
                }
                Err(_) => {
                    out.rejected_cobs += 1;
                }
            }
        }
        out.state_digest = state_digest(&valid);
        Ok(out)
    }

    /// Verify a threshold quorum cert, apply failover on DP, advance epoch, rebuild.
    pub fn failover_sequencer(
        &self,
        owner: &str,
        name: &str,
        cert: QuorumCert,
    ) -> CpResult<(
        graft_core::wire::FailoverResponse,
        graft_core::wire::FederationSyncResponse,
    )> {
        let cfg = self.store.get_repo(owner, name)?;
        let (dcfg, _, has_delegates) = self.load_trusted_delegates(&cfg)?;
        if !has_delegates {
            return Err(CpError::Federation(FedError::InvalidDelegates(
                "missing .graft/delegates.json in trusted base".to_string(),
            )));
        }
        if cert.repo.is_empty() || cert.repo != cfg.full_name() {
            return Err(CpError::Federation(FedError::InvalidSignature(format!(
                "quorum cert repo {:?} does not match {}",
                cert.repo,
                cfg.full_name()
            ))));
        }
        verify_quorum_cert(&dcfg, &cert)?;
        // Durably persist the Spawn controller fencing term BEFORE the DP
        // accepts the failover so a crash cannot leave an accepted new term
        // with an old CP fencing floor.
        self.store
            .advance_spawn_quorum_term(owner, name, cert.term)?;
        let res = match self.dp.apply_failover(FailoverRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            cert: cert.clone(),
        }) {
            Ok(res) => res,
            Err(RpcError::StaleEpoch(msg)) => {
                // The DP's persisted term is authoritative. Never leave CP
                // spawn quorum fencing below it after a rejected failover.
                if let Some(persisted) = parse_failover_persisted_term(&msg) {
                    self.store
                        .advance_spawn_quorum_term(owner, name, persisted)?;
                    self.store.advance_ref_epoch(owner, name, persisted)?;
                }
                return Err(CpError::Rpc(RpcError::StaleEpoch(msg)));
            }
            Err(err) => return Err(CpError::Rpc(err)),
        };
        self.store
            .advance_ref_epoch(owner, name, res.persisted_term)?;
        let rebuilt = self.reconstruct_from_cobs(owner, name)?;
        Ok((res, rebuilt))
    }

    /// Ingest a thinkseek/spawn AgentReturn bundle through the DP boundary.
    pub fn ingest_spawn_bundle(
        &self,
        owner: &str,
        name: &str,
        req: SpawnBundleIngestRequest,
    ) -> CpResult<SpawnBundleIngestResponse> {
        let cfg = self.store.get_repo(owner, name)?;
        if !req.authority.holder().is_valid()
            || req.authority.lease_epoch == 0
            || req.authority.lease_epoch == u64::MAX
        {
            return Err(CpError::Federation(FedError::InvalidFencingToken));
        }
        let task_slug = req.task_id.trim();
        let task_slug = if task_slug.is_empty() {
            "spawn-task"
        } else {
            task_slug
        };
        crate::store::validate_spawn_task_slug(task_slug)?;
        let raw_bundle = base64_decode(req.bundle_base64.trim())
            .ok_or_else(|| CpError::invalid("invalid base64 bundle payload"))?;
        if raw_bundle.is_empty() {
            return Err(CpError::invalid("invalid base64 bundle payload"));
        }
        let bundle_hash = hex_encode(&Sha256::digest(&raw_bundle));
        let declared_sha = req.bundle_sha256.trim();
        if declared_sha.len() != 64
            || !declared_sha.bytes().all(|b| b.is_ascii_hexdigit())
            || !bundle_hash.eq_ignore_ascii_case(declared_sha)
        {
            return Err(CpError::invalid(format!(
                "invalid bundle_sha256: got {bundle_hash} want {declared_sha:?} (must be 64 hex chars matching bundle bytes)"
            )));
        }
        let lock = self.spawn_bundle_lock(&format!("spawn-bundle:{owner}/{name}:{task_slug}"));
        let spawn_guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        // Spawn fencing is decoupled from the DP `ref_epoch` mutation
        // sequence: the floor is the controller failover term plus this
        // task's own high-water lease epoch. Ordinary PeerReconcile/land/
        // shadow_sync churn must not fence fresh tasks that start at epoch 1.
        let floor = self.store.spawn_fencing_floor(owner, name, task_slug)?;
        let (recorded_epoch, recorded_hash) = self
            .store
            .spawn_task_bundle_fencing(owner, name, task_slug)?;
        if req.authority.lease_epoch < floor {
            let verdict = FencingVerdict::StaleEpoch {
                current_epoch: floor,
                reported_epoch: req.authority.lease_epoch,
            };
            return Err(CpError::FencingRejected {
                verdict,
                message: format!(
                    "stale spawn fencing token epoch {} < {floor}",
                    req.authority.lease_epoch
                ),
            });
        }
        if req.authority.lease_epoch == floor
            && recorded_epoch == floor
            && !recorded_hash.is_empty()
            && !recorded_hash.eq_ignore_ascii_case(&bundle_hash)
        {
            let verdict = FencingVerdict::StaleEpoch {
                current_epoch: floor,
                reported_epoch: req.authority.lease_epoch,
            };
            return Err(CpError::FencingRejected {
                verdict,
                message: format!(
                    "conflicting spawn bundle replay at epoch {} for task {task_slug}",
                    req.authority.lease_epoch
                ),
            });
        }
        let base_res = self
            .dp
            .resolve_ref(ResolveRefRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                rev: format!("refs/heads/{}", cfg.default_branch),
                git_env: Vec::new(),
            })
            .ok();
        let policy_base = base_res
            .filter(|r| r.found && !r.oid.is_empty())
            .map(|r| r.oid)
            .unwrap_or_default();
        let tp = self.load_trusted_policy(&cfg, &policy_base, &[]);
        let quarantine = SpawnQuarantinePolicy {
            privacy_literals: tp.privacy_literals,
            custom_rules: tp.custom_rules,
            scan_exclude_globs: tp.scan_exclude_globs,
            protected_paths: tp.protected_paths,
            reject_ai_trailer: tp.reject_ai_trailer,
            max_blob_bytes: tp.max_blob_bytes,
            max_scan_bytes: tp.max_scan_bytes,
        };
        let target_ref = format!("refs/changes/spawn-{task_slug}/head");
        // Resolve the target ref tip for a DP compare-and-swap update. A brand
        // new task ref expects the all-zero OID.
        let expected_old_oid = match self.dp.resolve_ref(ResolveRefRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            rev: target_ref.clone(),
            git_env: Vec::new(),
        }) {
            Ok(r) if r.found && !r.oid.is_empty() => r.oid,
            Ok(_) => "0000000000000000000000000000000000000000".to_string(),
            Err(e) => return Err(CpError::Rpc(e)),
        };
        // Crash-safe fencing persistence: durably record the accepted
        // (epoch, bundle hash) watermark BEFORE mutating the DP ref, so a
        // crash or CP store failure after the DP update can never lose the
        // fence or allow a conflicting same-epoch retry to silently overwrite
        // the accepted head. In-process DP failures roll the watermark back
        // so a rejected bundle never poisons the fencing floor.
        let prev_fencing = (recorded_epoch, recorded_hash.clone());
        self.store.record_spawn_task_bundle_epoch(
            owner,
            name,
            task_slug,
            req.authority.lease_epoch,
            &bundle_hash,
        )?;
        // The DP boundary still needs a monotonic fencing watermark for the
        // ref mutation, but it must be the CP ref-mutation sequence (same
        // source as every other DP update_ref), not Spawn's per-job epoch.
        let dp_res = match self.run_fenced_epoch(owner, name, |epoch| {
            self.dp.ingest_bundle(SpawnBundleIngestDPRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                target_ref: target_ref.clone(),
                bundle_sha256: bundle_hash.clone(),
                bundle_bytes: raw_bundle.clone(),
                fencing_epoch: epoch,
                expected_old_oid: expected_old_oid.clone(),
                quarantine: Some(quarantine.clone()),
            })
        }) {
            Ok(res) => res,
            Err(e) => {
                if let Err(rb) = self.store.rollback_spawn_task_bundle_epoch(
                    owner,
                    name,
                    task_slug,
                    (req.authority.lease_epoch, &bundle_hash),
                    (prev_fencing.0, &prev_fencing.1),
                ) {
                    crate::timex::log_line(format!(
                        "WARN: rollback of spawn bundle fencing for {owner}/{name} task {task_slug} failed: {rb}"
                    ));
                }
                return Err(CpError::Rpc(e));
            }
        };

        let title = if req.title.is_empty() {
            format!("spawn task {task_slug}")
        } else {
            req.title.clone()
        };
        let target_branch = if req.target_branch.is_empty() {
            cfg.default_branch.clone()
        } else {
            req.target_branch.clone()
        };
        let actor = if req.actor.is_empty() {
            req.authority.node_id.clone()
        } else {
            req.actor.clone()
        };
        let c = Change {
            change_id: format!("spawn-{task_slug}"),
            title,
            source_ref: dp_res.ref_name.clone(),
            target_branch,
            base_oid: req.base_oid.clone(),
            head_oid: dp_res.head_oid.clone(),
            state: graft_core::model::ChangeStateKind::Queued,
            author: Principal {
                kind: PrincipalKind::Agent,
                login: actor,
                agent_id: req.authority.node_id.clone(),
                machine_id: req.authority.boot_id.clone(),
                ..crate::controlplane::zero_principal()
            },
            ..crate::controlplane::zero_change()
        };
        let (evaluated, _) = self.evaluate_change(owner, name, &[], c)?;
        let saved = self.store.upsert_change(owner, name, evaluated)?;
        // Release the isolated spawn-bundle lock before COB projection takes
        // the per-repo mutation lock, avoiding lock-order inversion.
        drop(spawn_guard);
        let cob_ref = match &req.signed_change {
            Some(cob) => self
                .record_signed_cob_with_spawn_trust(owner, name, cob.clone(), true)
                .map(|w| w.ref_name)
                .unwrap_or_default(),
            None => String::new(),
        };
        Ok(SpawnBundleIngestResponse {
            fencing_verdict: FencingVerdict::Accepted {},
            change: saved,
            cob_ref,
        })
    }

    /// Spawn `/attest` surface: record a signed attestation COB (same path as
    /// the federation COB endpoint in the Go reference).
    pub fn record_spawn_attestation(
        &self,
        owner: &str,
        name: &str,
        cob: SignedCOB,
    ) -> CpResult<graft_core::wire::COBWriteResponse> {
        self.record_signed_cob(owner, name, cob)
    }
}

#[cfg(test)]
mod tests {
    use super::reject_reserved_projected_change_id;

    #[test]
    fn project_cob_rejects_reserved_change_id_prefixes() {
        for reserved in ["gh-pr-1", "peer-diverged-1", "chg-1", "spawn-job"] {
            assert!(
                reject_reserved_projected_change_id(reserved, false).is_err(),
                "project_cob must reject reserved change_id {reserved:?}"
            );
        }
        assert!(reject_reserved_projected_change_id("custom-id", false).is_ok());
        assert!(reject_reserved_projected_change_id("spawn-job", true).is_ok());
        assert!(reject_reserved_projected_change_id("gh-pr-1", true).is_err());
    }
}
