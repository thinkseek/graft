package dataplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nwverse/graft/internal/model"
	"github.com/nwverse/graft/internal/wire"
)

func (dp *DataPlane) registerRoutes() {
	dp.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "role": model.RoleDataPlane})
	})

	// Git Smart HTTP v2 front-door (default Virtual Ref View + explicit /all/ full view).
	dp.mux.HandleFunc("GET /{owner}/{repo}/info/refs", dp.handleGitInfoRefs(false))
	dp.mux.HandleFunc("POST /{owner}/{repo}/git-upload-pack", dp.handleGitRPC("git-upload-pack", false))
	dp.mux.HandleFunc("POST /{owner}/{repo}/git-receive-pack", dp.handleGitRPC("git-receive-pack", false))
	dp.mux.HandleFunc("GET /all/{owner}/{repo}/info/refs", dp.handleGitInfoRefs(true))
	dp.mux.HandleFunc("POST /all/{owner}/{repo}/git-upload-pack", dp.handleGitRPC("git-upload-pack", true))
	dp.mux.HandleFunc("GET /{owner}/{repo}/bundles/{file}", dp.handleStaticBundle)

	// Local hook bridge invoked by git-receive-pack child processes.
	dp.mux.HandleFunc("POST /internal/dp/hook-bridge", dp.handleHookBridge)

	// Authenticated Control Plane -> Data Plane RPC endpoints.
	dp.mux.HandleFunc("POST /internal/dp/repos/ensure", dp.requireInternal(dp.rpcEnsureRepo))
	dp.mux.HandleFunc("POST /internal/dp/git/refs", dp.requireInternal(dp.rpcListRefs))
	dp.mux.HandleFunc("POST /internal/dp/git/resolve", dp.requireInternal(dp.rpcResolveRef))
	dp.mux.HandleFunc("POST /internal/dp/git/commit", dp.requireInternal(dp.rpcCommitInfo))
	dp.mux.HandleFunc("POST /internal/dp/git/diff", dp.requireInternal(dp.rpcDiff))
	dp.mux.HandleFunc("POST /internal/dp/git/blob", dp.requireInternal(dp.rpcReadBlob))
	dp.mux.HandleFunc("POST /internal/dp/git/merge-tree", dp.requireInternal(dp.rpcBatchMergeTree))
	dp.mux.HandleFunc("POST /internal/dp/git/scan", dp.requireInternal(dp.rpcScanQuarantine))
	dp.mux.HandleFunc("POST /internal/dp/git/update-ref", dp.requireInternal(dp.rpcUpdateRef))
	dp.mux.HandleFunc("POST /internal/dp/git/land", dp.requireInternal(dp.rpcLand))
	dp.mux.HandleFunc("POST /internal/dp/shadow/fetch", dp.requireInternal(dp.rpcShadowFetch))
	dp.mux.HandleFunc("POST /internal/dp/maintenance", dp.requireInternal(dp.rpcMaintain))
	dp.mux.HandleFunc("POST /internal/dp/cob/write", dp.requireInternal(dp.rpcWriteCOB))
	dp.mux.HandleFunc("POST /internal/dp/cob/list", dp.requireInternal(dp.rpcListCOBs))
	dp.mux.HandleFunc("POST /internal/dp/federation/sync", dp.requireInternal(dp.rpcSyncPeer))
	dp.mux.HandleFunc("POST /internal/dp/federation/failover", dp.requireInternal(dp.rpcApplyFailover))
	dp.mux.HandleFunc("POST /internal/dp/spawn/ingest-bundle", dp.requireInternal(dp.rpcIngestBundle))
	dp.mux.HandleFunc("PUT /internal/dp/artifacts/{owner}/{repo}", dp.requireInternal(dp.rpcPutArtifact))
	dp.mux.HandleFunc("GET /internal/dp/artifacts/{owner}/{repo}/{digest}", dp.requireInternal(dp.rpcGetArtifact))
}

func (dp *DataPlane) requireInternal(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if dp.internalToken != "" && r.Header.Get(wire.InternalTokenHeader) != dp.internalToken {
			writeErr(w, http.StatusForbidden, "invalid internal token")
			return
		}
		next(w, r)
	}
}

func (dp *DataPlane) rpcEnsureRepo(w http.ResponseWriter, r *http.Request) {
	var req wire.EnsureRepoRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := dp.EnsureRepo(r.Context(), req); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (dp *DataPlane) rpcListRefs(w http.ResponseWriter, r *http.Request) {
	var req wire.RepoKey
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	refs, err := dp.ListRefs(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, refs)
}

func (dp *DataPlane) rpcResolveRef(w http.ResponseWriter, r *http.Request) {
	var req wire.ResolveRefRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := dp.ResolveRef(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (dp *DataPlane) rpcCommitInfo(w http.ResponseWriter, r *http.Request) {
	var req wire.CommitInfoRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := dp.CommitInfo(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (dp *DataPlane) rpcDiff(w http.ResponseWriter, r *http.Request) {
	var req wire.DiffRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := dp.Diff(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (dp *DataPlane) rpcReadBlob(w http.ResponseWriter, r *http.Request) {
	var req wire.ReadBlobRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := dp.ReadBlob(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (dp *DataPlane) rpcBatchMergeTree(w http.ResponseWriter, r *http.Request) {
	var req wire.BatchMergeTreeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := dp.BatchMergeTree(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (dp *DataPlane) rpcScanQuarantine(w http.ResponseWriter, r *http.Request) {
	var req wire.ScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := dp.ScanQuarantine(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (dp *DataPlane) rpcUpdateRef(w http.ResponseWriter, r *http.Request) {
	var req wire.UpdateRefRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := dp.UpdateRef(r.Context(), req); err != nil {
		code := http.StatusConflict
		if !errors.Is(err, ErrStaleEpoch) {
			code = http.StatusInternalServerError
		}
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (dp *DataPlane) rpcLand(w http.ResponseWriter, r *http.Request) {
	var req wire.LandRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := dp.Land(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (dp *DataPlane) rpcShadowFetch(w http.ResponseWriter, r *http.Request) {
	var req wire.ShadowFetchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := dp.ShadowFetch(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (dp *DataPlane) rpcMaintain(w http.ResponseWriter, r *http.Request) {
	var req wire.MaintainRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := dp.Maintain(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (dp *DataPlane) handleStaticBundle(w http.ResponseWriter, r *http.Request) {
	owner, repo, ok := splitRepoGit(r.PathValue("owner"), r.PathValue("repo"))
	file := r.PathValue("file")
	if !ok || (file != "list" && file != "base.bundle") {
		http.NotFound(w, r)
		return
	}
	actor := actorFromRequest(r)
	auth, err := dp.authorize(r, owner, repo, "git-upload-pack", actor, "default")
	if err != nil || !auth.Allowed {
		http.NotFound(w, r)
		return
	}
	p := dp.bundlesDir(owner, repo) + "/" + file
	if file == "list" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/x-git-bundle")
	}
	http.ServeFile(w, r, p)
}

func (dp *DataPlane) rpcWriteCOB(w http.ResponseWriter, r *http.Request) {
	var req wire.COBWriteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := dp.WriteCOB(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (dp *DataPlane) rpcListCOBs(w http.ResponseWriter, r *http.Request) {
	var req wire.COBListRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := dp.ListCOBs(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (dp *DataPlane) rpcSyncPeer(w http.ResponseWriter, r *http.Request) {
	var req wire.PeerSyncRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := dp.SyncPeer(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (dp *DataPlane) rpcApplyFailover(w http.ResponseWriter, r *http.Request) {
	var req wire.FailoverRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := dp.ApplyFailover(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (dp *DataPlane) rpcIngestBundle(w http.ResponseWriter, r *http.Request) {
	var req wire.SpawnBundleIngestDPRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp, err := dp.IngestBundle(r.Context(), req)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, ErrStaleEpoch) {
			code = http.StatusConflict
		}
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (dp *DataPlane) rpcPutArtifact(w http.ResponseWriter, r *http.Request) {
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
	meta, err := dp.PutArtifact(r.Context(), owner, repo, filename, ct, changeNum, data)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, meta)
}

func (dp *DataPlane) rpcGetArtifact(w http.ResponseWriter, r *http.Request) {
	data, meta, err := dp.GetArtifact(r.Context(), r.PathValue("owner"), r.PathValue("repo"), r.PathValue("digest"))
	if err != nil {
		if errors.Is(err, ErrArtifactNotFound) {
			writeErr(w, http.StatusNotFound, "artifact not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", meta.ContentType)
	w.Header().Set("X-Graft-Digest", meta.Digest)
	w.Header().Set("X-Graft-Filename", meta.Filename)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// RemoteClient invokes a remote Data Plane server over authenticated HTTP/JSON RPC.
type RemoteClient struct {
	baseURL string
	token   string
	http    *http.Client
}

var _ wire.DataPlaneClient = (*RemoteClient)(nil)

func NewRemoteClient(baseURL, internalToken string) *RemoteClient {
	return &RemoteClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   internalToken,
		http:    &http.Client{Timeout: 5 * time.Minute},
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
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("dp rpc %s HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out != nil {
		return json.Unmarshal(body, out)
	}
	return nil
}

func (c *RemoteClient) EnsureRepo(ctx context.Context, req wire.EnsureRepoRequest) error {
	return c.post(ctx, "/internal/dp/repos/ensure", req, nil)
}

func (c *RemoteClient) ListRefs(ctx context.Context, key wire.RepoKey) ([]wire.Ref, error) {
	var out []wire.Ref
	return out, c.post(ctx, "/internal/dp/git/refs", key, &out)
}

func (c *RemoteClient) ResolveRef(ctx context.Context, req wire.ResolveRefRequest) (wire.ResolveRefResponse, error) {
	var out wire.ResolveRefResponse
	return out, c.post(ctx, "/internal/dp/git/resolve", req, &out)
}

func (c *RemoteClient) CommitInfo(ctx context.Context, req wire.CommitInfoRequest) (wire.CommitMeta, error) {
	var out wire.CommitMeta
	return out, c.post(ctx, "/internal/dp/git/commit", req, &out)
}

func (c *RemoteClient) Diff(ctx context.Context, req wire.DiffRequest) (wire.DiffResponse, error) {
	var out wire.DiffResponse
	return out, c.post(ctx, "/internal/dp/git/diff", req, &out)
}

func (c *RemoteClient) ReadBlob(ctx context.Context, req wire.ReadBlobRequest) (wire.ReadBlobResponse, error) {
	var out wire.ReadBlobResponse
	return out, c.post(ctx, "/internal/dp/git/blob", req, &out)
}

func (c *RemoteClient) BatchMergeTree(ctx context.Context, req wire.BatchMergeTreeRequest) (wire.BatchMergeTreeResponse, error) {
	var out wire.BatchMergeTreeResponse
	return out, c.post(ctx, "/internal/dp/git/merge-tree", req, &out)
}

func (c *RemoteClient) ScanQuarantine(ctx context.Context, req wire.ScanRequest) (wire.ScanResponse, error) {
	var out wire.ScanResponse
	return out, c.post(ctx, "/internal/dp/git/scan", req, &out)
}

func (c *RemoteClient) UpdateRef(ctx context.Context, req wire.UpdateRefRequest) error {
	return c.post(ctx, "/internal/dp/git/update-ref", req, nil)
}

func (c *RemoteClient) Land(ctx context.Context, req wire.LandRequest) (wire.LandResponse, error) {
	var out wire.LandResponse
	return out, c.post(ctx, "/internal/dp/git/land", req, &out)
}

func (c *RemoteClient) ShadowFetch(ctx context.Context, req wire.ShadowFetchRequest) (wire.ShadowFetchResponse, error) {
	var out wire.ShadowFetchResponse
	return out, c.post(ctx, "/internal/dp/shadow/fetch", req, &out)
}

func (c *RemoteClient) Maintain(ctx context.Context, req wire.MaintainRequest) (wire.MaintainResponse, error) {
	var out wire.MaintainResponse
	return out, c.post(ctx, "/internal/dp/maintenance", req, &out)
}

func (c *RemoteClient) WriteCOB(ctx context.Context, req wire.COBWriteRequest) (wire.COBWriteResponse, error) {
	var out wire.COBWriteResponse
	return out, c.post(ctx, "/internal/dp/cob/write", req, &out)
}

func (c *RemoteClient) ListCOBs(ctx context.Context, req wire.COBListRequest) (wire.COBListResponse, error) {
	var out wire.COBListResponse
	return out, c.post(ctx, "/internal/dp/cob/list", req, &out)
}

func (c *RemoteClient) SyncPeer(ctx context.Context, req wire.PeerSyncRequest) (wire.PeerSyncResponse, error) {
	var out wire.PeerSyncResponse
	return out, c.post(ctx, "/internal/dp/federation/sync", req, &out)
}

func (c *RemoteClient) ApplyFailover(ctx context.Context, req wire.FailoverRequest) (wire.FailoverResponse, error) {
	var out wire.FailoverResponse
	return out, c.post(ctx, "/internal/dp/federation/failover", req, &out)
}

func (c *RemoteClient) IngestBundle(ctx context.Context, req wire.SpawnBundleIngestDPRequest) (wire.SpawnBundleIngestDPResponse, error) {
	var out wire.SpawnBundleIngestDPResponse
	return out, c.post(ctx, "/internal/dp/spawn/ingest-bundle", req, &out)
}

func (c *RemoteClient) PutArtifact(ctx context.Context, owner, name, filename, contentType string, changeNum int, data []byte) (model.ArtifactMeta, error) {
	u := fmt.Sprintf("%s/internal/dp/artifacts/%s/%s?filename=%s&change=%d",
		c.baseURL, owner, name, url.QueryEscape(filename), changeNum)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(data))
	if err != nil {
		return model.ArtifactMeta{}, err
	}
	req.Header.Set("Content-Type", contentType)
	if c.token != "" {
		req.Header.Set(wire.InternalTokenHeader, c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return model.ArtifactMeta{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return model.ArtifactMeta{}, fmt.Errorf("dp put artifact HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var meta model.ArtifactMeta
	return meta, json.NewDecoder(resp.Body).Decode(&meta)
}

func (c *RemoteClient) GetArtifact(ctx context.Context, owner, name, digest string) ([]byte, model.ArtifactMeta, error) {
	u := fmt.Sprintf("%s/internal/dp/artifacts/%s/%s/%s", c.baseURL, owner, name, digest)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, model.ArtifactMeta{}, err
	}
	if c.token != "" {
		req.Header.Set(wire.InternalTokenHeader, c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, model.ArtifactMeta{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, model.ArtifactMeta{}, ErrArtifactNotFound
	}
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, model.ArtifactMeta{}, fmt.Errorf("dp get artifact HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, model.ArtifactMeta{}, err
	}
	meta := model.ArtifactMeta{
		Digest:      digest,
		Filename:    resp.Header.Get("X-Graft-Filename"),
		ContentType: resp.Header.Get("Content-Type"),
		SizeBytes:   int64(len(data)),
	}
	return data, meta, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
