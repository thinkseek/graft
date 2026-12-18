package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nwverse/graft/internal/engine"
	"github.com/nwverse/graft/internal/gitexec"
	"github.com/nwverse/graft/internal/model"
	"github.com/nwverse/graft/internal/policy"
	"github.com/nwverse/graft/internal/shadow"
	"github.com/nwverse/graft/internal/store"
)

type Server struct {
	Store      *store.Store
	Engine     *engine.Engine
	Shadow     *shadow.Syncer
	HookBinary string

	mu        sync.RWMutex
	baseURL   string
	hookToken string
	mux       *http.ServeMux
}

func New(st *store.Store, hookBinary string) (*Server, error) {
	if hookBinary == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		hookBinary = exe
	}
	tokBytes := make([]byte, 24)
	if _, err := rand.Read(tokBytes); err != nil {
		return nil, err
	}
	eng := engine.New(st)
	s := &Server{
		Store:      st,
		Engine:     eng,
		Shadow:     shadow.NewSyncer(st, eng),
		HookBinary: hookBinary,
		hookToken:  hex.EncodeToString(tokBytes),
		mux:        http.NewServeMux(),
	}
	s.registerRoutes()
	// Ensure existing repos have up-to-date hook shims pointing to this server binary.
	for _, cfg := range st.ListRepos() {
		_ = s.ensureRepoGit(context.Background(), cfg)
	}
	return s, nil
}

// SetBaseURL sets the loopback base URL used by git-receive-pack hook callbacks (e.g. http://127.0.0.1:8420).
func (s *Server) SetBaseURL(u string) {
	s.mu.Lock()
	s.baseURL = strings.TrimRight(u, "/")
	s.mu.Unlock()
}

func (s *Server) hookURL() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.baseURL + "/internal/hooks"
}

func (s *Server) baseEnv() []string {
	return os.Environ()
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": "graftd"})
	})

	// Internal loopback hook bridge invoked by git-receive-pack.
	s.mux.HandleFunc("POST /internal/hooks", s.handleInternalHook)

	// Standard Git Smart HTTP v2 endpoints (100% compatible with unmodified git clients).
	s.mux.HandleFunc("GET /{owner}/{repo}/info/refs", s.handleGitInfoRefs)
	s.mux.HandleFunc("POST /{owner}/{repo}/git-upload-pack", s.handleGitRPC("git-upload-pack", false))
	s.mux.HandleFunc("POST /{owner}/{repo}/git-receive-pack", s.handleGitRPC("git-receive-pack", false))
	// Explicit full-ref view for operators auditing hidden artifact/shadow refs (standard Git URL compatible).
	s.mux.HandleFunc("GET /all/{owner}/{repo}/info/refs", s.handleGitInfoRefsAll)
	s.mux.HandleFunc("POST /all/{owner}/{repo}/git-upload-pack", s.handleGitRPC("git-upload-pack", true))

	// GitHub-aligned Repos & Git Data REST API.
	s.mux.HandleFunc("GET /api/v1/repos", s.handleListRepos)
	s.mux.HandleFunc("POST /api/v1/repos", s.handleCreateRepo)
	s.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}", s.handleGetRepo)
	s.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/git/refs", s.handleGitRefs)
	s.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/git/commits/{sha}", s.handleGitCommit)
	s.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/compare/{spec}", s.handleCompare)

	// Unified Pulls / Changes API + Exact-Head Check-Runs / Attestations.
	s.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/pulls", s.handleListChanges)
	s.mux.HandleFunc("POST /api/v1/repos/{owner}/{repo}/pulls", s.handleCreateChange)
	s.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/pulls/{number}", s.handleGetChange)
	s.mux.HandleFunc("POST /api/v1/repos/{owner}/{repo}/pulls/{number}/land", s.handleLandChange)
	s.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/commits/{sha}/check-runs", s.handleListCheckRuns)
	s.mux.HandleFunc("POST /api/v1/repos/{owner}/{repo}/commits/{sha}/check-runs", s.handleCreateCheckRun)

	// AI-Native Control Plane: Leases, Overlap Radar, Speculative Merge Train, Shadow Sync, Artifacts, SSE Events.
	s.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/leases", s.handleListLeases)
	s.mux.HandleFunc("POST /api/v1/repos/{owner}/{repo}/leases", s.handleAcquireLease)
	s.mux.HandleFunc("DELETE /api/v1/repos/{owner}/{repo}/leases/{id}", s.handleReleaseLease)
	s.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/radar", s.handleRadar)
	s.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/train", s.handleTrain)
	s.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/shadow/status", s.handleShadowStatus)
	s.mux.HandleFunc("POST /api/v1/repos/{owner}/{repo}/shadow/sync", s.handleShadowSync)
	s.mux.HandleFunc("POST /api/v1/repos/{owner}/{repo}/artifacts", s.handlePutArtifact)
	s.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/artifacts/{digest}", s.handleGetArtifact)
	s.mux.HandleFunc("GET /api/v1/repos/{owner}/{repo}/events", s.handleEventsSSE)
}

func (s *Server) ensureRepoGit(ctx context.Context, cfg model.RepoConfig) error {
	hooksDir := s.Store.HooksDir(cfg.Owner, cfg.Name)
	if err := InstallHooks(hooksDir, s.HookBinary); err != nil {
		return err
	}
	return gitexec.InitBare(ctx, s.Store.GitDir(cfg.Owner, cfg.Name), cfg.DefaultBranch, hooksDir)
}

func (s *Server) handleListRepos(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Store.ListRepos())
}

func (s *Server) handleCreateRepo(w http.ResponseWriter, r *http.Request) {
	var cfg model.RepoConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	created, err := s.Store.CreateRepo(cfg)
	if err != nil {
		if errors.Is(err, store.ErrAlreadyExists) {
			writeErr(w, http.StatusConflict, "repository already exists")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.ensureRepoGit(r.Context(), created); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleGetRepo(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.Store.GetRepo(r.PathValue("owner"), r.PathValue("repo"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleGitRefs(w http.ResponseWriter, r *http.Request) {
	owner, repo := r.PathValue("owner"), r.PathValue("repo")
	cfg, err := s.Store.GetRepo(owner, repo)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	refs, err := gitexec.ListRefs(r.Context(), s.Store.GitDir(owner, repo))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	showAll := r.URL.Query().Get("view") == "all"
	filtered := make([]gitexec.Ref, 0, len(refs))
	for _, ref := range refs {
		if !showAll {
			if strings.HasPrefix(ref.Name, "refs/graft/") || hasAnyPrefix(ref.Name, cfg.HideRefPrefixes) {
				continue
			}
		}
		filtered = append(filtered, ref)
	}
	writeJSON(w, http.StatusOK, filtered)
}

func (s *Server) handleGitCommit(w http.ResponseWriter, r *http.Request) {
	owner, repo, sha := r.PathValue("owner"), r.PathValue("repo"), r.PathValue("sha")
	if _, err := s.Store.GetRepo(owner, repo); err != nil {
		writeStoreErr(w, err)
		return
	}
	meta, err := gitexec.CommitInfo(r.Context(), s.Store.GitDir(owner, repo), nil, sha)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, meta)
}

func (s *Server) handleCompare(w http.ResponseWriter, r *http.Request) {
	owner, repo, spec := r.PathValue("owner"), r.PathValue("repo"), r.PathValue("spec")
	cfg, err := s.Store.GetRepo(owner, repo)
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
	gitDir := s.Store.GitDir(owner, repo)
	baseOID, okB, _ := gitexec.ResolveRef(r.Context(), gitDir, nil, base)
	headOID, okH, _ := gitexec.ResolveRef(r.Context(), gitDir, nil, head)
	if !okB || !okH {
		writeErr(w, http.StatusNotFound, "cannot resolve base or head revision")
		return
	}
	mb, hasMB, _ := gitexec.MergeBase(r.Context(), gitDir, nil, baseOID, headOID)
	diffBase := baseOID
	if hasMB && mb != "" {
		diffBase = mb
	}
	ds, err := gitexec.DiffPaths(r.Context(), gitDir, nil, diffBase, headOID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	tp := policy.LoadFromBase(r.Context(), gitDir, nil, cfg, baseOID)
	blast := policy.AnalyzeBlast(tp, ds.All)
	mr, err := gitexec.MergeTree(r.Context(), gitDir, nil, "", baseOID, headOID)
	mergeability := model.Mergeability{Kind: model.MergeUnchecked, BaseOID: baseOID, HeadOID: headOID}
	if err == nil {
		if mr.Clean {
			mergeability = model.Mergeability{Kind: model.MergeClean, BaseOID: baseOID, HeadOID: headOID, ResultTreeOID: mr.TreeOID}
		} else {
			mergeability = model.Mergeability{
				Kind: model.MergeConflict, BaseOID: baseOID, HeadOID: headOID, ResultTreeOID: mr.TreeOID,
				ConflictPaths: mr.ConflictPaths, MechanicalOnly: policy.IsMechanicalOnly(tp, mr.ConflictPaths),
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"base_oid":      baseOID,
		"head_oid":      headOID,
		"merge_base":    mb,
		"touched_paths": ds.All,
		"deleted_paths": ds.Deleted,
		"blast_modules": blast.Modules,
		"core_paths":    blast.CorePaths,
		"hotspot_hits":  blast.HotspotHits,
		"mergeability":  mergeability,
	})
}

func (s *Server) handleListChanges(w http.ResponseWriter, r *http.Request) {
	owner, repo := r.PathValue("owner"), r.PathValue("repo")
	state := model.ChangeStateKind(r.URL.Query().Get("state"))
	changes, err := s.Store.ListChanges(owner, repo, state)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, changes)
}

func (s *Server) handleCreateChange(w http.ResponseWriter, r *http.Request) {
	owner, repo := r.PathValue("owner"), r.PathValue("repo")
	var req model.Change
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.HeadOID == "" && req.SourceRef != "" {
		if oid, ok, _ := gitexec.ResolveRef(r.Context(), s.Store.GitDir(owner, repo), nil, req.SourceRef); ok {
			req.HeadOID = oid
		}
	}
	evaluated, _, err := s.Engine.EvaluateChange(r.Context(), owner, repo, nil, req)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	saved, err := s.Store.UpsertChange(owner, repo, evaluated)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleGetChange(w http.ResponseWriter, r *http.Request) {
	owner, repo := r.PathValue("owner"), r.PathValue("repo")
	num, err := strconv.Atoi(r.PathValue("number"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid change number")
		return
	}
	c, err := s.Store.GetChange(owner, repo, num)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	atts, _ := s.Store.LatestAttestations(owner, repo, c.HeadOID, c.BaseOID)
	writeJSON(w, http.StatusOK, map[string]any{
		"change":       c,
		"attestations": atts,
	})
}

func (s *Server) handleLandChange(w http.ResponseWriter, r *http.Request) {
	owner, repo := r.PathValue("owner"), r.PathValue("repo")
	num, err := strconv.Atoi(r.PathValue("number"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid change number")
		return
	}
	actor := r.Header.Get("X-Graft-Actor")
	merged, err := s.Engine.LandChange(r.Context(), owner, repo, num, actor)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, merged)
}

func (s *Server) handleListCheckRuns(w http.ResponseWriter, r *http.Request) {
	owner, repo, sha := r.PathValue("owner"), r.PathValue("repo"), r.PathValue("sha")
	base := r.URL.Query().Get("base_oid")
	atts, err := s.Store.LatestAttestations(owner, repo, sha, base)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"head_oid":   sha,
		"check_runs": atts,
	})
}

func (s *Server) handleCreateCheckRun(w http.ResponseWriter, r *http.Request) {
	owner, repo, sha := r.PathValue("owner"), r.PathValue("repo"), r.PathValue("sha")
	var att model.Attestation
	if err := json.NewDecoder(r.Body).Decode(&att); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	att.HeadOID = sha
	saved, err := s.Store.RecordAttestation(owner, repo, att)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleListLeases(w http.ResponseWriter, r *http.Request) {
	leases, err := s.Store.ListActiveLeases(r.PathValue("owner"), r.PathValue("repo"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, leases)
}

func (s *Server) handleAcquireLease(w http.ResponseWriter, r *http.Request) {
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
	ttl := time.Duration(body.TTLSeconds) * time.Second
	lease, conflict, err := s.Store.AcquireLease(r.PathValue("owner"), r.PathValue("repo"), model.Lease{
		ScopeKind:  body.ScopeKind,
		ScopeValue: body.ScopeValue,
		Holder:     body.Holder,
	}, ttl)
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

func (s *Server) handleReleaseLease(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.ReleaseLease(r.PathValue("owner"), r.PathValue("repo"), r.PathValue("id")); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"released": true})
}

func (s *Server) handleRadar(w http.ResponseWriter, r *http.Request) {
	report, err := s.Engine.BuildRadar(r.Context(), r.PathValue("owner"), r.PathValue("repo"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleTrain(w http.ResponseWriter, r *http.Request) {
	report, err := s.Engine.SimulateTrain(r.Context(), r.PathValue("owner"), r.PathValue("repo"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleShadowStatus(w http.ResponseWriter, r *http.Request) {
	st, err := s.Store.GetShadowStatus(r.PathValue("owner"), r.PathValue("repo"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleShadowSync(w http.ResponseWriter, r *http.Request) {
	var opts shadow.SyncOptions
	_ = json.NewDecoder(r.Body).Decode(&opts)
	st, err := s.Shadow.Sync(r.Context(), r.PathValue("owner"), r.PathValue("repo"), opts)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "status": st})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handlePutArtifact(w http.ResponseWriter, r *http.Request) {
	owner, repo := r.PathValue("owner"), r.PathValue("repo")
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
	meta, err := s.Store.PutArtifact(owner, repo, filename, ct, changeNum, data)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, meta)
}

func (s *Server) handleGetArtifact(w http.ResponseWriter, r *http.Request) {
	data, meta, err := s.Store.GetArtifact(r.PathValue("owner"), r.PathValue("repo"), r.PathValue("digest"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	w.Header().Set("Content-Type", meta.ContentType)
	w.Header().Set("X-Graft-Digest", meta.Digest)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleEventsSSE(w http.ResponseWriter, r *http.Request) {
	owner, repo := r.PathValue("owner"), r.PathValue("repo")
	if _, err := s.Store.GetRepo(owner, repo); err != nil {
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

	ch, unsub := s.Store.Subscribe(owner, repo)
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
