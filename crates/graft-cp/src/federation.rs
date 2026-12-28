//! Federation, signed COB projection, quorum failover and spawn-bundle ingest.
//!
//! Rust port of `internal/controlplane/federation.go`. Cryptographic
//! verification and canonicalization live in `graft_core::federation`; Git
//! ref/ODB operations go through [`graft_core::traits::DataPlaneClient`].

use graft_core::federation::{
    COBKind, DelegatesConfig, FedError, FencingVerdict, QuorumCert, SignedCOB, fingerprint_hex,
    parse_delegates_config, state_digest, verify_cob, verify_cob_authorized, verify_quorum_cert,
};
use graft_core::model::{Attestation, Change, Principal, PrincipalKind, RepoConfig};
use graft_core::text::base64_decode;
use graft_core::wire::{
    COBListRequest, COBWriteRequest, FailoverRequest, PeerSyncRequest, SpawnBundleIngestDPRequest,
    SpawnBundleIngestRequest, SpawnBundleIngestResponse,
};

use crate::controlplane::ControlPlane;
use crate::error::{CpError, CpResult};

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
            _ => return Ok((empty_delegates(), String::new(), false)),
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
            _ => return Ok((empty_delegates(), base_res.oid, false)),
        };
        let dcfg = parse_delegates_config(&blob.content)?;
        Ok((dcfg, base_res.oid, true))
    }

    /// Validate and persist a signed COB, then project it into CP state.
    pub fn record_signed_cob(
        &self,
        owner: &str,
        name: &str,
        mut cob: SignedCOB,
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
        if cob.kind == COBKind::Attestation {
            if has_delegates {
                verify_cob_authorized(&dcfg, &cob, "attester")?;
            }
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
        let _ = self.project_cob(&cfg, &cob);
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

    fn project_cob(&self, cfg: &RepoConfig, cob: &SignedCOB) -> CpResult<String> {
        match cob.kind {
            COBKind::Change => {
                let mut c: Change = serde_json::from_value(cob.payload.clone())
                    .map_err(|e| CpError::Invalid(e.to_string()))?;
                if c.change_id.is_empty() {
                    c.change_id = cob.id.clone();
                }
                if c.author.login.is_empty() {
                    c.author = Principal {
                        kind: PrincipalKind::Agent,
                        login: fingerprint_hex(&cob.author_pub_key),
                        agent_id: cob.author_id.clone(),
                        ..crate::controlplane::zero_principal()
                    };
                }
                if let Ok((evaluated, _)) =
                    self.evaluate_change(&cfg.owner, &cfg.name, &[], c.clone())
                {
                    c = evaluated;
                }
                self.store.upsert_change(&cfg.owner, &cfg.name, c)?;
                Ok("change".to_string())
            }
            COBKind::Attestation => {
                let mut att: Attestation = serde_json::from_value(cob.payload.clone())
                    .map_err(|e| CpError::Invalid(e.to_string()))?;
                if att.id.is_empty() {
                    att.id = cob.id.clone();
                }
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
        let listed = self.dp.list_cobs(COBListRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            prefix: String::new(),
        })?;
        self.project_verified_cobs(&cfg, "", &listed.cobs)
    }

    /// Fetch from a peer and converge verified COBs.
    pub fn sync_peer_federation(
        &self,
        owner: &str,
        name: &str,
        peer_git_url: &str,
    ) -> CpResult<graft_core::wire::FederationSyncResponse> {
        graft_core::model::validate_git_remote_url(peer_git_url).map_err(CpError::Invalid)?;
        let cfg = self.store.get_repo(owner, name)?;
        let synced = self.dp.sync_peer(PeerSyncRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            peer_git_url: peer_git_url.to_string(),
        })?;
        self.project_verified_cobs(&cfg, peer_git_url, &synced.cobs)
    }

    fn project_verified_cobs(
        &self,
        cfg: &RepoConfig,
        peer_url: &str,
        cobs: &[SignedCOB],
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
            if c.kind == COBKind::Attestation {
                if has_delegates && verify_cob_authorized(&dcfg, c, "attester").is_err() {
                    out.rejected_cobs += 1;
                    continue;
                }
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
            valid.push(c.clone());
            out.valid_cobs += 1;
            if let Ok(kind) = self.project_cob(cfg, c) {
                match kind.as_str() {
                    "change" => out.projected_change += 1,
                    "attestation" => out.projected_attest += 1,
                    _ => {}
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
        let res = self.dp.apply_failover(FailoverRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            cert: cert.clone(),
        })?;
        let _ = self
            .store
            .advance_ref_epoch(owner, name, res.persisted_term);
        // The failover term also fences Spawn controllers: an old partitioned
        // controller still reporting a lower per-task lease epoch is rejected
        // even though `ref_epoch` doubles as the DP ref-mutation sequence.
        let _ = self
            .store
            .advance_spawn_quorum_term(owner, name, res.persisted_term);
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
        if !req.authority.holder().is_valid() || req.authority.lease_epoch == 0 {
            return Err(CpError::Federation(FedError::InvalidFencingToken));
        }
        let task_slug = req.task_id.trim();
        let task_slug = if task_slug.is_empty() {
            "spawn-task"
        } else {
            task_slug
        };
        crate::store::validate_spawn_task_slug(task_slug)?;
        // Spawn fencing is decoupled from the DP `ref_epoch` mutation
        // sequence: the floor is the controller failover term plus this
        // task's own high-water lease epoch. Ordinary PeerReconcile/land/
        // shadow_sync churn must not fence fresh tasks that start at epoch 1.
        let floor = self.store.spawn_fencing_floor(owner, name, task_slug)?;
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
        let raw_bundle = base64_decode(req.bundle_base64.trim())
            .ok_or_else(|| CpError::invalid("invalid base64 bundle payload"))?;
        if raw_bundle.is_empty() {
            return Err(CpError::invalid("invalid base64 bundle payload"));
        }
        let target_ref = format!("refs/changes/spawn-{task_slug}/head");
        // The DP boundary still needs a monotonic fencing watermark for the
        // ref mutation, but it must be the CP ref-mutation sequence (same
        // source as every other DP update_ref), not Spawn's per-job epoch.
        let dp_res = self.run_fenced_epoch(owner, name, |epoch| {
            self.dp.ingest_bundle(SpawnBundleIngestDPRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                target_ref: target_ref.clone(),
                bundle_sha256: req.bundle_sha256.clone(),
                bundle_bytes: raw_bundle.clone(),
                fencing_epoch: epoch,
            })
        })?;
        let _ =
            self.store
                .record_spawn_task_epoch(owner, name, task_slug, req.authority.lease_epoch);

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
        let cob_ref = match &req.signed_change {
            Some(cob) => self
                .record_signed_cob(owner, name, cob.clone())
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
