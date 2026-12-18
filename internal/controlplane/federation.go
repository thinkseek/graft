package controlplane

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/nwverse/graft/internal/federation"
	"github.com/nwverse/graft/internal/model"
	"github.com/nwverse/graft/internal/wire"
)

func (cp *ControlPlane) loadTrustedDelegates(ctx context.Context, cfg model.RepoConfig) (federation.DelegatesConfig, string, bool, error) {
	baseRes, err := cp.DP.ResolveRef(ctx, wire.ResolveRefRequest{
		Owner: cfg.Owner, Name: cfg.Name, Rev: "refs/heads/" + cfg.DefaultBranch,
	})
	if err != nil || !baseRes.Found || baseRes.OID == "" {
		return federation.DelegatesConfig{}, "", false, nil
	}
	blob, err := cp.DP.ReadBlob(ctx, wire.ReadBlobRequest{
		Owner: cfg.Owner, Name: cfg.Name, Rev: baseRes.OID, Path: ".graft/delegates.json",
	})
	if err != nil || !blob.Found {
		return federation.DelegatesConfig{}, baseRes.OID, false, nil
	}
	dcfg, err := federation.ParseDelegatesConfig(blob.Content)
	if err != nil {
		return federation.DelegatesConfig{}, baseRes.OID, false, err
	}
	return dcfg, baseRes.OID, true, nil
}

// RecordSignedCOB validates Ed25519 signature (+ trusted .graft/delegates.json & policy_hash for attestations),
// writes the COB into hidden `refs/graft/cob/*` via Data Plane, and projects it into Control Plane state.
func (cp *ControlPlane) RecordSignedCOB(ctx context.Context, owner, name string, cob federation.SignedCOB) (wire.COBWriteResponse, error) {
	cfg, err := cp.Store.GetRepo(owner, name)
	if err != nil {
		return wire.COBWriteResponse{}, err
	}
	if cob.Repo == "" {
		cob.Repo = cfg.FullName()
	}
	if cob.Repo != cfg.FullName() {
		return wire.COBWriteResponse{}, fmt.Errorf("%w: cob repo %q != %q", federation.ErrInvalidSignature, cob.Repo, cfg.FullName())
	}
	if err := federation.VerifyCOB(cob); err != nil {
		return wire.COBWriteResponse{}, err
	}

	dcfg, baseOID, hasDelegates, err := cp.loadTrustedDelegates(ctx, cfg)
	if err != nil {
		return wire.COBWriteResponse{}, err
	}
	if cob.Kind == federation.COBAttestation {
		if hasDelegates {
			if err := federation.VerifyCOBAuthorized(dcfg, cob, "attester"); err != nil {
				return wire.COBWriteResponse{}, err
			}
		}
		var att model.Attestation
		if err := json.Unmarshal(cob.Payload, &att); err != nil {
			return wire.COBWriteResponse{}, fmt.Errorf("invalid attestation payload: %w", err)
		}
		tp := cp.loadTrustedPolicy(ctx, cfg, baseOID, nil)
		if att.PolicyHash != "" && tp.PolicyHash != "" && att.PolicyHash != tp.PolicyHash {
			return wire.COBWriteResponse{}, fmt.Errorf("%w: attestation policy_hash %q != trusted base %q",
				federation.ErrInvalidSignature, att.PolicyHash, tp.PolicyHash)
		}
	}

	written, err := cp.DP.WriteCOB(ctx, wire.COBWriteRequest{Owner: owner, Name: name, COB: cob})
	if err != nil {
		return wire.COBWriteResponse{}, err
	}
	_, _ = cp.projectCOB(ctx, cfg, cob)
	return written, nil
}

func (cp *ControlPlane) projectCOB(ctx context.Context, cfg model.RepoConfig, cob federation.SignedCOB) (string, error) {
	switch cob.Kind {
	case federation.COBChange:
		var c model.Change
		if err := json.Unmarshal(cob.Payload, &c); err != nil {
			return "", err
		}
		if c.ChangeID == "" {
			c.ChangeID = cob.ID
		}
		if c.Author.Login == "" {
			c.Author = model.Principal{
				Kind:    model.PrincipalAgent,
				Login:   federation.FingerprintHex(cob.AuthorPubKey),
				AgentID: cob.AuthorID,
			}
		}
		evaluated, _, err := cp.EvaluateChange(ctx, cfg.Owner, cfg.Name, nil, c)
		if err == nil {
			c = evaluated
		}
		_, err = cp.Store.UpsertChange(cfg.Owner, cfg.Name, c)
		return "change", err

	case federation.COBAttestation:
		var att model.Attestation
		if err := json.Unmarshal(cob.Payload, &att); err != nil {
			return "", err
		}
		if att.ID == "" {
			att.ID = cob.ID
		}
		_, err := cp.Store.RecordAttestation(cfg.Owner, cfg.Name, att)
		return "attestation", err

	default:
		return "", nil
	}
}

// ReconstructFromCOBs rebuilds Control Plane projection state deterministically from Git-native signed COBs.
func (cp *ControlPlane) ReconstructFromCOBs(ctx context.Context, owner, name string) (wire.FederationSyncResponse, error) {
	cfg, err := cp.Store.GetRepo(owner, name)
	if err != nil {
		return wire.FederationSyncResponse{}, err
	}
	listed, err := cp.DP.ListCOBs(ctx, wire.COBListRequest{Owner: owner, Name: name})
	if err != nil {
		return wire.FederationSyncResponse{}, err
	}
	return cp.projectVerifiedCOBs(ctx, cfg, "", listed.COBs)
}

// SyncFromPeer fetches refs/heads/*, refs/changes/*, and refs/graft/cob/* from another Graft node and converges state.
func (cp *ControlPlane) SyncFromPeer(ctx context.Context, owner, name, peerGitURL string) (wire.FederationSyncResponse, error) {
	cfg, err := cp.Store.GetRepo(owner, name)
	if err != nil {
		return wire.FederationSyncResponse{}, err
	}
	synced, err := cp.DP.SyncPeer(ctx, wire.PeerSyncRequest{Owner: owner, Name: name, PeerGitURL: peerGitURL})
	if err != nil {
		return wire.FederationSyncResponse{}, err
	}
	return cp.projectVerifiedCOBs(ctx, cfg, peerGitURL, synced.COBs)
}

func (cp *ControlPlane) projectVerifiedCOBs(ctx context.Context, cfg model.RepoConfig, peerURL string, cobs []federation.SignedCOB) (wire.FederationSyncResponse, error) {
	dcfg, baseOID, hasDelegates, _ := cp.loadTrustedDelegates(ctx, cfg)
	tp := cp.loadTrustedPolicy(ctx, cfg, baseOID, nil)

	out := wire.FederationSyncResponse{
		Repo:       cfg.FullName(),
		PeerGitURL: peerURL,
		TotalCOBs:  len(cobs),
	}
	var valid []federation.SignedCOB
	for _, c := range cobs {
		if c.Repo != cfg.FullName() || federation.VerifyCOB(c) != nil {
			out.RejectedCOBs++
			continue
		}
		if c.Kind == federation.COBAttestation {
			if hasDelegates && federation.VerifyCOBAuthorized(dcfg, c, "attester") != nil {
				out.RejectedCOBs++
				continue
			}
			var att model.Attestation
			if json.Unmarshal(c.Payload, &att) != nil || (att.PolicyHash != "" && tp.PolicyHash != "" && att.PolicyHash != tp.PolicyHash) {
				out.RejectedCOBs++
				continue
			}
		}
		valid = append(valid, c)
		out.ValidCOBs++
		kind, err := cp.projectCOB(ctx, cfg, c)
		if err == nil {
			switch kind {
			case "change":
				out.ProjectedChange++
			case "attestation":
				out.ProjectedAttest++
			}
		}
	}
	out.StateDigest = federation.StateDigest(valid)
	return out, nil
}

// FailoverSequencer verifies a threshold-signed QuorumCert against trusted `.graft/delegates.json`,
// atomically promotes the new sequencer Term on Data Plane (fencing out the old leader), and reconstructs CP state from COBs.
func (cp *ControlPlane) FailoverSequencer(ctx context.Context, owner, name string, cert federation.QuorumCert) (wire.FailoverResponse, wire.FederationSyncResponse, error) {
	cfg, err := cp.Store.GetRepo(owner, name)
	if err != nil {
		return wire.FailoverResponse{}, wire.FederationSyncResponse{}, err
	}
	dcfg, _, hasDelegates, err := cp.loadTrustedDelegates(ctx, cfg)
	if err != nil {
		return wire.FailoverResponse{}, wire.FederationSyncResponse{}, err
	}
	if !hasDelegates {
		return wire.FailoverResponse{}, wire.FederationSyncResponse{}, fmt.Errorf("%w: missing .graft/delegates.json in trusted base", federation.ErrInvalidDelegates)
	}
	if cert.Repo == "" {
		cert.Repo = cfg.FullName()
	}
	if err := federation.VerifyQuorumCert(dcfg, cert); err != nil {
		return wire.FailoverResponse{}, wire.FederationSyncResponse{}, err
	}
	res, err := cp.DP.ApplyFailover(ctx, wire.FailoverRequest{Owner: owner, Name: name, Cert: cert})
	if err != nil {
		return wire.FailoverResponse{}, wire.FederationSyncResponse{}, err
	}
	_, _ = cp.Store.AdvanceRefEpoch(owner, name, res.PersistedTerm)
	rebuilt, _ := cp.ReconstructFromCOBs(ctx, owner, name)
	return res, rebuilt, nil
}

// IngestSpawnBundle provides a 1:1 drop-in core component contract for thinkseek/spawn `AgentReturn` Git bundles:
// checks FencingToken epoch, verifies SHA-256, unbundles into bare Reftable ODB, evaluates Mergeability/Blast, and stores optional signed COB.
func (cp *ControlPlane) IngestSpawnBundle(ctx context.Context, owner, name string, req wire.SpawnBundleIngestRequest) (wire.SpawnBundleIngestResponse, error) {
	cfg, err := cp.Store.GetRepo(owner, name)
	if err != nil {
		return wire.SpawnBundleIngestResponse{}, err
	}
	if !req.Authority.Holder().Valid() || req.Authority.LeaseEpoch == 0 {
		return wire.SpawnBundleIngestResponse{}, federation.ErrInvalidFencingToken
	}
	curEpoch, _ := cp.Store.CurrentRefEpoch(owner, name)
	if req.Authority.LeaseEpoch < curEpoch {
		return wire.SpawnBundleIngestResponse{
			FencingVerdict: federation.FencingVerdict{
				Kind:          federation.FencingStaleEpoch,
				CurrentEpoch:  curEpoch,
				ReportedEpoch: req.Authority.LeaseEpoch,
			},
		}, fmt.Errorf("stale spawn fencing token epoch %d < %d", req.Authority.LeaseEpoch, curEpoch)
	}
	rawBundle, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.BundleBase64))
	if err != nil || len(rawBundle) == 0 {
		return wire.SpawnBundleIngestResponse{}, fmt.Errorf("invalid base64 bundle payload")
	}
	taskSlug := strings.TrimSpace(req.TaskID)
	if taskSlug == "" {
		taskSlug = "spawn-task"
	}
	targetRef := "refs/changes/spawn-" + taskSlug + "/head"
	dpRes, err := cp.DP.IngestBundle(ctx, wire.SpawnBundleIngestDPRequest{
		Owner:        owner,
		Name:         name,
		TargetRef:    targetRef,
		BundleSHA256: req.BundleSHA256,
		BundleBytes:  rawBundle,
		FencingEpoch: req.Authority.LeaseEpoch,
	})
	if err != nil {
		return wire.SpawnBundleIngestResponse{}, err
	}
	_, _ = cp.Store.AdvanceRefEpoch(owner, name, req.Authority.LeaseEpoch)

	title := req.Title
	if title == "" {
		title = "spawn task " + taskSlug
	}
	targetBranch := req.TargetBranch
	if targetBranch == "" {
		targetBranch = cfg.DefaultBranch
	}
	actor := req.Actor
	if actor == "" {
		actor = req.Authority.NodeID
	}
	c := model.Change{
		ChangeID:     "spawn-" + taskSlug,
		Title:        title,
		SourceRef:    dpRes.RefName,
		TargetBranch: targetBranch,
		BaseOID:      req.BaseOID,
		HeadOID:      dpRes.HeadOID,
		State:        model.ChangeQueued,
		Author: model.Principal{
			Kind:      model.PrincipalAgent,
			Login:     actor,
			AgentID:   req.Authority.NodeID,
			MachineID: req.Authority.BootID,
		},
	}
	evaluated, _, err := cp.EvaluateChange(ctx, owner, name, nil, c)
	if err != nil {
		return wire.SpawnBundleIngestResponse{}, err
	}
	saved, err := cp.Store.UpsertChange(owner, name, evaluated)
	if err != nil {
		return wire.SpawnBundleIngestResponse{}, err
	}
	cobRef := ""
	if req.SignedChange != nil {
		if w, err := cp.RecordSignedCOB(ctx, owner, name, *req.SignedChange); err == nil {
			cobRef = w.RefName
		}
	}
	return wire.SpawnBundleIngestResponse{
		FencingVerdict: federation.FencingVerdict{Kind: federation.FencingAccepted},
		Change:         saved,
		COBRef:         cobRef,
	}, nil
}

// HTTP handlers for Federation & Spawn Core Component routes.

func (cp *ControlPlane) handleRecordCOB(w http.ResponseWriter, r *http.Request) {
	var cob federation.SignedCOB
	if err := json.NewDecoder(r.Body).Decode(&cob); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := cp.RecordSignedCOB(r.Context(), r.PathValue("owner"), r.PathValue("repo"), cob)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, federation.ErrInvalidSignature) || errors.Is(err, federation.ErrUnauthorizedSigner) {
			code = http.StatusForbidden
		}
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (cp *ControlPlane) handleListCOBs(w http.ResponseWriter, r *http.Request) {
	res, err := cp.DP.ListCOBs(r.Context(), wire.COBListRequest{Owner: r.PathValue("owner"), Name: r.PathValue("repo")})
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (cp *ControlPlane) handleFederationSync(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PeerGitURL string `json:"peer_git_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.PeerGitURL == "" {
		writeErr(w, http.StatusBadRequest, "peer_git_url is required")
		return
	}
	res, err := cp.SyncFromPeer(r.Context(), r.PathValue("owner"), r.PathValue("repo"), body.PeerGitURL)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (cp *ControlPlane) handleFederationFailover(w http.ResponseWriter, r *http.Request) {
	var cert federation.QuorumCert
	if err := json.NewDecoder(r.Body).Decode(&cert); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res, rebuilt, err := cp.FailoverSequencer(r.Context(), r.PathValue("owner"), r.PathValue("repo"), cert)
	if err != nil {
		code := http.StatusConflict
		if errors.Is(err, federation.ErrInvalidSignature) || errors.Is(err, federation.ErrUnauthorizedSigner) || errors.Is(err, federation.ErrInsufficientQuorum) {
			code = http.StatusForbidden
		}
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"failover": res, "reconstructed": rebuilt})
}

func (cp *ControlPlane) handleSpawnIngestBundle(w http.ResponseWriter, r *http.Request) {
	var req wire.SpawnBundleIngestRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := cp.IngestSpawnBundle(r.Context(), r.PathValue("owner"), r.PathValue("repo"), req)
	if err != nil {
		code := http.StatusBadRequest
		if res.FencingVerdict.Kind != "" && res.FencingVerdict.Kind != federation.FencingAccepted {
			code = http.StatusConflict
		}
		writeJSON(w, code, map[string]any{"error": err.Error(), "fencing_verdict": res.FencingVerdict})
		return
	}
	writeJSON(w, http.StatusCreated, res)
}
