package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nwverse/graft/internal/model"
	"github.com/nwverse/graft/internal/policy"
	"github.com/nwverse/graft/internal/store"
	"github.com/nwverse/graft/internal/wire"
)

func (cp *ControlPlane) registerRoutes() {
	cp.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		role := model.RoleControlPlane
		if cp.GitHandler != nil {
			role = model.RoleAllInOne
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "role": role})
	})

	// Authenticated Data Plane -> Control Plane callbacks.
	cp.mux.HandleFunc("POST /internal/cp/authorize", cp.requireInternal(cp.rpcAuthorize))
	cp.mux.HandleFunc("POST /internal/cp/hooks", cp.requireInternal(cp.rpcHook))

	// In all-in-one mode, expose Data Plane's Git Smart HTTP routes on the same listener.
	if cp.GitHandler != nil {
		cp.mux.Handle("GET /{owner}/{repo}/info/refs", cp.GitHandler)
		cp.mux.Handle("POST /{owner}/{repo}/git-upload-pack", cp.GitHandler)
		cp.mux.Handle("POST /{owner}/{repo}/git-receive-pack", cp.GitHandler)
		cp.mux.Handle("GET /all/{owner}/{repo}/info/refs", cp.GitHandler)
		cp.mux.Handle("POST /all/{owner}/{repo}/git-upload-pack", cp.GitHandler)
		cp.mux.Handle("GET /{owner}/{repo}/bundles/{file}", cp.GitHandler)
		cp.mux.Handle("POST /internal/dp/hook-bridge", cp.GitHandler)
	}

	// GitHub-aligned Repos & Git Data REST API.
	cp.mux.HandleFunc("GET /api/v1/repos", cp.handleListRepos)
	cp.mux.HandleFunc("POST /api/v1/repos", cp.handleCreateRepo)
	cp.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}", cp.handleGetRepo)
	cp.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/git/refs", cp.handleGitRefs)
	cp.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/git/commits/{sha}", cp.handleGitCommit)
	cp.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/compare/{spec}", cp.handleCompare)

	// Unified Pulls / Changes API + Exact-Head Check-Runs / Attestations.
	cp.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/pulls", cp.handleListChanges)
	cp.mux.HandleFunc("POST /api/v1/repos/{owner}/{repo}/pulls", cp.handleCreateChange)
	cp.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/pulls/{number}", cp.handleGetChange)
	cp.mux.HandleFunc("POST /api/v1/repos/{owner}/{repo}/pulls/{number}/land", cp.handleLandChange)
	cp.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/commits/{sha}/check-runs", cp.handleListCheckRuns)
	cp.mux.HandleFunc("POST /api/v1/repos/{owner}/{repo}/commits/{sha}/check-runs", cp.handleCreateCheckRun)

	// Persona Code Host Adapter endpoint (aligned with nwverse/persona repositorywire).
	cp.mux.HandleFunc("GET /api/v1/persona/repos/{owner}/{repo}/pulls/{number}", cp.handlePersonaPRStatus)

	// Decentralized Federation & Spawn Core Component surfaces (RFC-002 / Ed25519 COBs / Quorum Failover / Bundle Ingest).
	cp.mux.HandleFunc("POST /api/v1/federation/repos/{owner}/{repo}/cobs", cp.handleRecordCOB)
	cp.mux.HandleFunc("GET /api/v1/federation/repos/{owner}/{repo}/cobs", cp.handleListCOBs)
	cp.mux.HandleFunc("POST /api/v1/federation/repos/{owner}/{repo}/sync", cp.handleFederationSync)
	cp.mux.HandleFunc("POST /api/v1/federation/repos/{owner}/{repo}/failover", cp.handleFederationFailover)
	cp.mux.HandleFunc("POST /api/v1/spawn/repos/{owner}/{repo}/ingest-bundle", cp.handleSpawnIngestBundle)
	cp.mux.HandleFunc("POST /api/v1/spawn/repos/{owner}/{repo}/attest", cp.handleRecordCOB)

	// AI-Native Coordination Plane: Leases, Radar, Speculative Merge Train, Shadow, Artifacts (proxied to DP CAS), SSE.
	cp.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/leases", cp.handleListLeases)
	cp.mux.HandleFunc("POST /api/v1/repos/{owner}/{repo}/leases", cp.handleAcquireLease)
	cp.mux.HandleFunc("DELETE /api/v1/repos/{owner}/{repo}/leases/{id}", cp.handleReleaseLease)
	cp.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/radar", cp.handleRadar)
	cp.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/train", cp.handleTrain)
	cp.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/shadow/status", cp.handleShadowStatus)
	cp.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/shadow/report", cp.handleShadowReport)
	cp.mux.HandleFunc("POST /api/v1/repos/{owner}/{repo}/shadow/sync", cp.handleShadowSync)
	cp.mux.HandleFunc("POST /api/v1/repos/{owner}/{repo}/maintenance", cp.handleMaintenance)
	cp.mux.HandleFunc("POST /api/v1/repos/{owner}/{repo}/artifacts", cp.handlePutArtifact)
	cp.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/artifacts/{digest}", cp.handleGetArtifact)
	cp.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/events", cp.handleEventsSSE)
}

func (cp *ControlPlane) requireInternal(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cp.InternalToken != "" && r.Header.Get(wire.InternalTokenHeader) != cp.InternalToken {
			writeErr(w, http.StatusForbidden, "invalid internal token")
			return
		}
		next(w, r)
	}
}

func (cp *ControlPlane) rpcAuthorize(w http.ResponseWriter, r *http.Request) {
	var req wire.AuthorizeGitRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := cp.AuthorizeGit(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (cp *ControlPlane) rpcHook(w http.ResponseWriter, r *http.Request) {
	var req wire.HookRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := cp.HandleHook(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (cp *ControlPlane) handleListRepos(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, cp.Store.ListRepos())
}

func (cp *ControlPlane) handleCreateRepo(w http.ResponseWriter, r *http.Request) {
	var cfg model.RepoConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	created, err := cp.CreateRepo(r.Context(), cfg)
	if err != nil {
		if errors.Is(err, store.ErrAlreadyExists) {
			writeErr(w, http.StatusConflict, "repository already exists")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (cp *ControlPlane) handleGetRepo(w http.ResponseWriter, r *http.Request) {
	cfg, err := cp.Store.GetRepo(r.PathValue("owner"), r.PathValue("repo"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (cp *ControlPlane) handleGitRefs(w http.ResponseWriter, r *http.Request) {
	owner, repo := r.PathValue("owner"), r.PathValue("repo")
	cfg, err := cp.Store.GetRepo(owner, repo)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	refs, err := cp.DP.ListRefs(r.Context(), wire.RepoKey{Owner: owner, Name: repo})
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	showAll := r.URL.Query().Get("view") == "all"
	filtered := make([]wire.Ref, 0, len(refs))
	for _, ref := range refs {
		if !showAll && (strings.HasPrefix(ref.Name, "refs/graft/") || hasAnyPrefix(ref.Name, cfg.HideRefPrefixes)) {
			continue
		}
		filtered = append(filtered, ref)
	}
	writeJSON(w, http.StatusOK, filtered)
}

func (cp *ControlPlane) handleGitCommit(w http.ResponseWriter, r *http.Request) {
	owner, repo, sha := r.PathValue("owner"), r.PathValue("repo"), r.PathValue("sha")
	if _, err := cp.Store.GetRepo(owner, repo); err != nil {
		writeStoreErr(w, err)
		return
	}
	meta, err := cp.DP.CommitInfo(r.Context(), wire.CommitInfoRequest{Owner: owner, Name: repo, Rev: sha})
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, meta)
}

func (cp *ControlPlane) handleCompare(w http.ResponseWriter, r *http.Request) {
	owner, repo, spec := r.PathValue("owner"), r.PathValue("repo"), r.PathValue("spec")
	cfg, err := cp.Store.GetRepo(owner, repo)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	base, head, ok := strings.Cut(spec, "...")
	if !ok {
		base, head, ok = strings.Cut(spec, "..")
	}
	if !ok || base == "" || head == "" {
		writeErr(w, http.StatusBadRequest, "compare spec must be base...head")
		return
	}
	bRes, _ := cp.DP.ResolveRef(r.Context(), wire.ResolveRefRequest{Owner: owner, Name: repo, Rev: base})
	hRes, _ := cp.DP.ResolveRef(r.Context(), wire.ResolveRefRequest{Owner: owner, Name: repo, Rev: head})
	if !bRes.Found || !hRes.Found {
		writeErr(w, http.StatusNotFound, "cannot resolve base or head revision")
		return
	}
	diff, err := cp.DP.Diff(r.Context(), wire.DiffRequest{Owner: owner, Name: repo, Base: bRes.OID, Head: hRes.OID})
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	tp := cp.loadTrustedPolicy(r.Context(), cfg, bRes.OID, nil)
	blast := policy.AnalyzeBlast(tp, diff.All)
	batch, err := cp.DP.BatchMergeTree(r.Context(), wire.BatchMergeTreeRequest{
		Owner: owner, Name: repo,
		Jobs: []wire.MergeTreeJob{{TreeA: bRes.OID, TreeB: hRes.OID}},
	})
	mergeability := model.Mergeability{Kind: model.MergeUnchecked, BaseOID: bRes.OID, HeadOID: hRes.OID}
	if err == nil && len(batch.Results) > 0 && batch.Results[0].Error == "" {
		mr := batch.Results[0]
		if mr.Clean {
			mergeability = model.Mergeability{Kind: model.MergeClean, BaseOID: bRes.OID, HeadOID: hRes.OID, ResultTreeOID: mr.TreeOID}
		} else {
			mergeability = model.Mergeability{
				Kind: model.MergeConflict, BaseOID: bRes.OID, HeadOID: hRes.OID, ResultTreeOID: mr.TreeOID,
				ConflictPaths: mr.ConflictPaths, MechanicalOnly: policy.IsMechanicalOnly(tp, mr.ConflictPaths),
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"base_oid": bRes.OID, "head_oid": hRes.OID, "merge_base": diff.MergeBase,
		"touched_paths": diff.All, "deleted_paths": diff.Deleted,
		"blast_modules": blast.Modules, "core_paths": blast.CorePaths,
		"hotspot_hits": blast.HotspotHits, "mergeability": mergeability,
	})
}

func (cp *ControlPlane) handleListChanges(w http.ResponseWriter, r *http.Request) {
	changes, err := cp.Store.ListChanges(r.PathValue("owner"), r.PathValue("repo"), model.ChangeStateKind(r.URL.Query().Get("state")))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, changes)
}

func (cp *ControlPlane) handleCreateChange(w http.ResponseWriter, r *http.Request) {
	owner, repo := r.PathValue("owner"), r.PathValue("repo")
	var req model.Change
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.HeadOID == "" && req.SourceRef != "" {
		if res, err := cp.DP.ResolveRef(r.Context(), wire.ResolveRefRequest{Owner: owner, Name: repo, Rev: req.SourceRef}); err == nil && res.Found {
			req.HeadOID = res.OID
		}
	}
	evaluated, _, err := cp.EvaluateChange(r.Context(), owner, repo, nil, req)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	saved, err := cp.Store.UpsertChange(owner, repo, evaluated)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (cp *ControlPlane) handleGetChange(w http.ResponseWriter, r *http.Request) {
	owner, repo := r.PathValue("owner"), r.PathValue("repo")
	num, err := strconv.Atoi(r.PathValue("number"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid change number")
		return
	}
	c, err := cp.Store.GetChange(owner, repo, num)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	atts, _ := cp.Store.LatestAttestations(owner, repo, c.HeadOID, c.BaseOID)
	writeJSON(w, http.StatusOK, map[string]any{"change": c, "attestations": atts})
}

// handlePersonaPRStatus exposes Persona repositorywire-compatible exact PR + DeliveryGate state.
func (cp *ControlPlane) handlePersonaPRStatus(w http.ResponseWriter, r *http.Request) {
	owner, repo := r.PathValue("owner"), r.PathValue("repo")
	num, err := strconv.Atoi(r.PathValue("number"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid change number")
		return
	}
	c, err := cp.Store.GetChange(owner, repo, num)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	atts, _ := cp.Store.LatestAttestations(owner, repo, c.HeadOID, c.BaseOID)
	ciState := "unknown"
	if len(atts) > 0 {
		ciState = "passed"
		for _, a := range atts {
			if a.Verdict == model.VerdictFail && !a.BaseAlsoFailed {
				ciState = "failed"
				break
			}
			if a.Verdict == model.VerdictInfraError {
				ciState = "pending"
			}
		}
	}
	state := string(c.State)
	if c.State == model.ChangeQueued {
		state = "open"
	}
	canonical := c.UpstreamURL
	if canonical == "" {
		canonical = fmt.Sprintf("https://%s/%s/%s/pull/%d", r.Host, owner, repo, c.Number)
	}
	writeJSON(w, http.StatusOK, wire.PersonaPRStatus{
		Number:        strconv.Itoa(c.Number),
		CanonicalURL:  canonical,
		Title:         c.Title,
		State:         state,
		Draft:         c.Draft,
		HeadSHA:       c.HeadOID,
		HeadRef:       strings.TrimPrefix(c.SourceRef, "refs/heads/"),
		BaseRef:       c.TargetBranch,
		BaseSHA:       c.BaseOID,
		MergeCommit:   c.MergedCommitOID,
		Mergeable:     string(c.Mergeability.Kind),
		CIState:       ciState,
		Author:        c.Author.Login,
		TrainPosition: c.TrainPosition,
		BlastModules:  c.BlastModules,
		HotspotHits:   c.HotspotHits,
		UpdatedAt:     c.UpdatedAt,
	})
}

func (cp *ControlPlane) handleLandChange(w http.ResponseWriter, r *http.Request) {
	owner, repo := r.PathValue("owner"), r.PathValue("repo")
	num, err := strconv.Atoi(r.PathValue("number"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid change number")
		return
	}
	merged, err := cp.LandChange(r.Context(), owner, repo, num, r.Header.Get("X-Graft-Actor"))
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, merged)
}

func (cp *ControlPlane) handleListCheckRuns(w http.ResponseWriter, r *http.Request) {
	atts, err := cp.Store.LatestAttestations(r.PathValue("owner"), r.PathValue("repo"), r.PathValue("sha"), r.URL.Query().Get("base_oid"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"head_oid": r.PathValue("sha"), "check_runs": atts})
}

func (cp *ControlPlane) handleCreateCheckRun(w http.ResponseWriter, r *http.Request) {
	var att model.Attestation
	if err := json.NewDecoder(r.Body).Decode(&att); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	att.HeadOID = r.PathValue("sha")
	saved, err := cp.Store.RecordAttestation(r.PathValue("owner"), r.PathValue("repo"), att)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (cp *ControlPlane) handleListLeases(w http.ResponseWriter, r *http.Request) {
	leases, err := cp.Store.ListActiveLeases(r.PathValue("owner"), r.PathValue("repo"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, leases)
}

func (cp *ControlPlane) handleAcquireLease(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ScopeKind  model.LeaseScopeKind `json:"scope_kind"`
		ScopeValue string               `json:"scope_value"`
		Holder     model.Principal      `json:"holder"`
		TTLSeconds int                  `json:"ttl_seconds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	lease, conflict, err := cp.Store.AcquireLease(r.PathValue("owner"), r.PathValue("repo"), model.Lease{
		ScopeKind: body.ScopeKind, ScopeValue: body.ScopeValue, Holder: body.Holder,
	}, time.Duration(body.TTLSeconds)*time.Second)
	if errors.Is(err, store.ErrLeaseConflict) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "lease conflict", "holder": conflict})
		return
	}
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, lease)
}

func (cp *ControlPlane) handleReleaseLease(w http.ResponseWriter, r *http.Request) {
	if err := cp.Store.ReleaseLease(r.PathValue("owner"), r.PathValue("repo"), r.PathValue("id")); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"released": true})
}

func (cp *ControlPlane) handleRadar(w http.ResponseWriter, r *http.Request) {
	report, err := cp.BuildRadar(r.Context(), r.PathValue("owner"), r.PathValue("repo"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (cp *ControlPlane) handleTrain(w http.ResponseWriter, r *http.Request) {
	report, err := cp.SimulateTrain(r.Context(), r.PathValue("owner"), r.PathValue("repo"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (cp *ControlPlane) handleShadowStatus(w http.ResponseWriter, r *http.Request) {
	st, err := cp.Store.GetShadowStatus(r.PathValue("owner"), r.PathValue("repo"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (cp *ControlPlane) handleShadowReport(w http.ResponseWriter, r *http.Request) {
	rep, err := cp.Store.BuildShadowReport(r.PathValue("owner"), r.PathValue("repo"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (cp *ControlPlane) handleShadowSync(w http.ResponseWriter, r *http.Request) {
	var opts ShadowSyncOptions
	_ = json.NewDecoder(r.Body).Decode(&opts)
	st, err := cp.ShadowSync(r.Context(), r.PathValue("owner"), r.PathValue("repo"), opts)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "status": st})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (cp *ControlPlane) handleMaintenance(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ArtifactMaxAgeSeconds int64 `json:"artifact_max_age_seconds"`
		RefreshBundle         bool  `json:"refresh_bundle"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	res, err := cp.MaintainRepo(r.Context(), r.PathValue("owner"), r.PathValue("repo"), body.ArtifactMaxAgeSeconds, body.RefreshBundle)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (cp *ControlPlane) handlePutArtifact(w http.ResponseWriter, r *http.Request) {
	owner, repo := r.PathValue("owner"), r.PathValue("repo")
	if _, err := cp.Store.GetRepo(owner, repo); err != nil {
		writeStoreErr(w, err)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	filename := r.URL.Query().Get("filename")
	if filename == "" {
		filename = "artifact.bin"
	}
	changeNum, _ := strconv.Atoi(r.URL.Query().Get("change"))
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	meta, err := cp.DP.PutArtifact(r.Context(), owner, repo, filename, ct, changeNum, data)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	_ = cp.Store.RecordArtifactMeta(owner, repo, meta)
	writeJSON(w, http.StatusCreated, meta)
}

func (cp *ControlPlane) handleGetArtifact(w http.ResponseWriter, r *http.Request) {
	owner, repo, digest := r.PathValue("owner"), r.PathValue("repo"), r.PathValue("digest")
	if _, err := cp.Store.GetRepo(owner, repo); err != nil {
		writeStoreErr(w, err)
		return
	}
	data, meta, err := cp.DP.GetArtifact(r.Context(), owner, repo, digest)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	w.Header().Set("Content-Type", meta.ContentType)
	w.Header().Set("X-Graft-Digest", meta.Digest)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (cp *ControlPlane) handleEventsSSE(w http.ResponseWriter, r *http.Request) {
	owner, repo := r.PathValue("owner"), r.PathValue("repo")
	if _, err := cp.Store.GetRepo(owner, repo); err != nil {
		writeStoreErr(w, err)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	ch, unsub := cp.Store.Subscribe(owner, repo)
	defer unsub()
	fmt.Fprintf(w, ": connected to %s/%s\n\n", owner, repo)
	flusher.Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			raw, _ := json.Marshal(ev)
			fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, ev.Type, raw)
			flusher.Flush()
		}
	}
}

// RemoteClient invokes a remote Control Plane server from Data Plane over authenticated HTTP/JSON RPC.
type RemoteClient struct {
	baseURL string
	token   string
	http    *http.Client
}

var _ wire.ControlPlaneClient = (*RemoteClient)(nil)

func NewRemoteClient(baseURL, internalToken string) *RemoteClient {
	return &RemoteClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   internalToken,
		http:    &http.Client{Timeout: 60 * time.Second},
	}
}

func (c *RemoteClient) post(ctx context.Context, path string, in, out any) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set(wire.InternalTokenHeader, c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("cp rpc %s HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.Unmarshal(body, out)
}

func (c *RemoteClient) AuthorizeGit(ctx context.Context, req wire.AuthorizeGitRequest) (wire.AuthorizeGitResponse, error) {
	var out wire.AuthorizeGitResponse
	return out, c.post(ctx, "/internal/cp/authorize", req, &out)
}

func (c *RemoteClient) HandleHook(ctx context.Context, req wire.HookRequest) (wire.HookResponse, error) {
	var out wire.HookResponse
	return out, c.post(ctx, "/internal/cp/hooks", req, &out)
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeStoreErr(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	if errors.Is(err, store.ErrAlreadyExists) {
		writeErr(w, http.StatusConflict, "already exists")
		return
	}
	writeErr(w, http.StatusBadRequest, err.Error())
}
