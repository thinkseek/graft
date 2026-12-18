package dataplane

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nwverse/graft/internal/gitexec"
	"github.com/nwverse/graft/internal/model"
	"github.com/nwverse/graft/internal/policy"
	"github.com/nwverse/graft/internal/wire"
)

var (
	ErrStaleEpoch       = errors.New("stale fencing epoch")
	ErrArtifactNotFound = errors.New("artifact not found")
)

// DataPlane owns Git bare ODBs (reftable), Smart HTTP v2 ingress/egress, batch merge-tree compute,
// quarantine scanning, shadow fetches, and CAS binary artifact storage. It holds zero business state.
type DataPlane struct {
	dataDir    string
	hookBinary string
	cp         wire.ControlPlaneClient

	internalToken string
	hookToken     string

	mu      sync.RWMutex
	baseURL string
	epochs  map[string]uint64
	mux     *http.ServeMux
}

var _ wire.DataPlaneClient = (*DataPlane)(nil)

func New(dataDir, hookBinary, internalToken string, cp wire.ControlPlaneClient) (*DataPlane, error) {
	if err := os.MkdirAll(filepath.Join(dataDir, "dp-repos"), 0o755); err != nil {
		return nil, err
	}
	if hookBinary == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		hookBinary = exe
	}
	ht := make([]byte, 24)
	if _, err := rand.Read(ht); err != nil {
		return nil, err
	}
	dp := &DataPlane{
		dataDir:       dataDir,
		hookBinary:    hookBinary,
		cp:            cp,
		internalToken: internalToken,
		hookToken:     hex.EncodeToString(ht),
		epochs:        map[string]uint64{},
		mux:           http.NewServeMux(),
	}
	dp.registerRoutes()
	return dp, nil
}

func (dp *DataPlane) SetControlPlane(cp wire.ControlPlaneClient) {
	dp.mu.Lock()
	dp.cp = cp
	dp.mu.Unlock()
}

func (dp *DataPlane) controlPlane() wire.ControlPlaneClient {
	dp.mu.RLock()
	defer dp.mu.RUnlock()
	return dp.cp
}

func (dp *DataPlane) SetBaseURL(u string) {
	dp.mu.Lock()
	dp.baseURL = strings.TrimRight(u, "/")
	dp.mu.Unlock()
}

func (dp *DataPlane) hookBridgeURL() string {
	dp.mu.RLock()
	defer dp.mu.RUnlock()
	return dp.baseURL + "/internal/dp/hook-bridge"
}

func (dp *DataPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	dp.mux.ServeHTTP(w, r)
}

func (dp *DataPlane) repoDir(owner, name string) string {
	return filepath.Join(dp.dataDir, "dp-repos", owner, name)
}

func (dp *DataPlane) GitDir(owner, name string) string {
	return filepath.Join(dp.repoDir(owner, name), "repo.git")
}

func (dp *DataPlane) hooksDir(owner, name string) string {
	return filepath.Join(dp.repoDir(owner, name), "hooks")
}

func (dp *DataPlane) checkEpoch(owner, name string, epoch uint64) error {
	if epoch == 0 {
		return nil
	}
	key := owner + "/" + name
	dp.mu.Lock()
	defer dp.mu.Unlock()
	if cur := dp.epochs[key]; epoch < cur {
		return fmt.Errorf("%w: got %d < current %d for %s", ErrStaleEpoch, epoch, cur, key)
	}
	dp.epochs[key] = epoch
	return nil
}

func (dp *DataPlane) EnsureRepo(ctx context.Context, req wire.EnsureRepoRequest) error {
	if !model.ValidSegment(req.Owner) || !model.ValidSegment(req.Name) {
		return fmt.Errorf("invalid repo %s/%s", req.Owner, req.Name)
	}
	if req.DefaultBranch == "" {
		req.DefaultBranch = "main"
	}
	hdir := dp.hooksDir(req.Owner, req.Name)
	if err := InstallHooks(hdir, dp.hookBinary); err != nil {
		return err
	}
	return gitexec.InitBare(ctx, dp.GitDir(req.Owner, req.Name), req.DefaultBranch, hdir, req.BundleURI)
}

func (dp *DataPlane) ListRefs(ctx context.Context, key wire.RepoKey) ([]wire.Ref, error) {
	return gitexec.ListRefs(ctx, dp.GitDir(key.Owner, key.Name))
}

func (dp *DataPlane) ResolveRef(ctx context.Context, req wire.ResolveRefRequest) (wire.ResolveRefResponse, error) {
	oid, found, err := gitexec.ResolveRef(ctx, dp.GitDir(req.Owner, req.Name), req.GitEnv, req.Rev)
	return wire.ResolveRefResponse{OID: oid, Found: found}, err
}

func (dp *DataPlane) CommitInfo(ctx context.Context, req wire.CommitInfoRequest) (wire.CommitMeta, error) {
	return gitexec.CommitInfo(ctx, dp.GitDir(req.Owner, req.Name), req.GitEnv, req.Rev)
}

func (dp *DataPlane) Diff(ctx context.Context, req wire.DiffRequest) (wire.DiffResponse, error) {
	gitDir := dp.GitDir(req.Owner, req.Name)
	var resp wire.DiffResponse
	diffBase := req.Base
	if req.Base != "" && req.Base != gitexec.ZeroOID {
		if mb, ok, err := gitexec.MergeBase(ctx, gitDir, req.GitEnv, req.Base, req.Head); err == nil && ok && mb != "" {
			resp.MergeBase = mb
			resp.HasMB = true
			diffBase = mb
		}
	}
	ds, err := gitexec.DiffPaths(ctx, gitDir, req.GitEnv, diffBase, req.Head)
	if err != nil {
		return wire.DiffResponse{}, err
	}
	resp.Added = ds.Added
	resp.Modified = ds.Modified
	resp.Deleted = ds.Deleted
	resp.All = ds.All
	return resp, nil
}

func (dp *DataPlane) ReadBlob(ctx context.Context, req wire.ReadBlobRequest) (wire.ReadBlobResponse, error) {
	content, found, err := gitexec.ReadBlob(ctx, dp.GitDir(req.Owner, req.Name), req.GitEnv, req.Rev, req.Path)
	return wire.ReadBlobResponse{Content: content, Found: found}, err
}

func (dp *DataPlane) BatchMergeTree(ctx context.Context, req wire.BatchMergeTreeRequest) (wire.BatchMergeTreeResponse, error) {
	results, err := gitexec.BatchMergeTree(ctx, dp.GitDir(req.Owner, req.Name), req.GitEnv, req.Jobs)
	if err != nil {
		return wire.BatchMergeTreeResponse{}, err
	}
	return wire.BatchMergeTreeResponse{Results: results}, nil
}

func (dp *DataPlane) ScanQuarantine(ctx context.Context, req wire.ScanRequest) (wire.ScanResponse, error) {
	gitDir := dp.GitDir(req.Owner, req.Name)
	msgs, _ := gitexec.CommitMessagesInRange(ctx, gitDir, req.GitEnv, req.BaseOID, req.HeadOID)
	diff, _ := gitexec.AddedLines(ctx, gitDir, req.GitEnv, req.BaseOID, req.HeadOID)
	finding := policy.ScanContent(msgs, diff, req.PrivacyLiterals, req.RejectAITrailer)
	return wire.ScanResponse{
		Allowed: finding.Allowed,
		Code:    finding.Code,
		RuleID:  finding.RuleID,
		Summary: finding.Summary,
		Paths:   finding.Paths,
	}, nil
}

func (dp *DataPlane) UpdateRef(ctx context.Context, req wire.UpdateRefRequest) error {
	if err := dp.checkEpoch(req.Owner, req.Name, req.FencingEpoch); err != nil {
		return err
	}
	return gitexec.UpdateRef(ctx, dp.GitDir(req.Owner, req.Name), req.Ref, req.NewOID, req.ExpectedOldOID)
}

func (dp *DataPlane) Land(ctx context.Context, req wire.LandRequest) (wire.LandResponse, error) {
	if err := dp.checkEpoch(req.Owner, req.Name, req.FencingEpoch); err != nil {
		return wire.LandResponse{}, err
	}
	gitDir := dp.GitDir(req.Owner, req.Name)
	results, err := gitexec.BatchMergeTree(ctx, gitDir, nil, []wire.MergeTreeJob{
		{TreeA: req.ExpectedBase, TreeB: req.HeadOID},
	})
	if err != nil {
		return wire.LandResponse{}, err
	}
	mr := results[0]
	if !mr.Clean {
		return wire.LandResponse{Clean: false, TreeOID: mr.TreeOID, ConflictPaths: mr.ConflictPaths}, nil
	}
	actor := req.Actor
	if actor == "" {
		actor = "graft-train"
	}
	commitOID, err := gitexec.CommitTree(ctx, gitDir, mr.TreeOID, req.ExpectedBase, actor, actor+"@nwverse.local", req.CommitMessage)
	if err != nil {
		return wire.LandResponse{}, err
	}
	if err := gitexec.UpdateRef(ctx, gitDir, "refs/heads/"+req.TargetBranch, commitOID, req.ExpectedBase); err != nil {
		return wire.LandResponse{}, fmt.Errorf("target branch moved during land: %w", err)
	}
	return wire.LandResponse{Clean: true, CommitOID: commitOID, TreeOID: mr.TreeOID}, nil
}

func (dp *DataPlane) ShadowFetch(ctx context.Context, req wire.ShadowFetchRequest) (wire.ShadowFetchResponse, error) {
	if err := dp.checkEpoch(req.Owner, req.Name, req.FencingEpoch); err != nil {
		return wire.ShadowFetchResponse{}, err
	}
	if err := dp.EnsureRepo(ctx, wire.EnsureRepoRequest{
		Owner: req.Owner, Name: req.Name, DefaultBranch: req.DefaultBranch,
	}); err != nil {
		return wire.ShadowFetchResponse{}, err
	}
	gitDir := dp.GitDir(req.Owner, req.Name)

	remoteHeads, err := gitexec.LsRemoteHeads(ctx, req.UpstreamURL)
	if err != nil {
		return wire.ShadowFetchResponse{}, err
	}
	hiddenCounts := map[string]int{}
	var keptRefs []wire.Ref
	hiddenTotal := 0
	for _, r := range remoteHeads {
		if pref := matchedPrefix(r.Name, req.HideRefPrefixes); pref != "" {
			hiddenCounts[pref]++
			hiddenTotal++
		} else {
			keptRefs = append(keptRefs, r)
		}
	}

	fetchArgs := []string{"fetch", "--no-tags", "--prune"}
	if req.ShallowDepth > 0 {
		fetchArgs = append(fetchArgs, fmt.Sprintf("--depth=%d", req.ShallowDepth))
	}
	fetchArgs = append(fetchArgs, req.UpstreamURL,
		fmt.Sprintf("+refs/heads/%s:refs/heads/%s", req.DefaultBranch, req.DefaultBranch))
	if req.FetchAllKept {
		for _, r := range keptRefs {
			if r.Name == "refs/heads/"+req.DefaultBranch {
				continue
			}
			fetchArgs = append(fetchArgs, fmt.Sprintf("+%s:%s", r.Name, r.Name))
		}
	}
	if _, err := gitexec.MustRun(ctx, gitDir, nil, fetchArgs...); err != nil {
		return wire.ShadowFetchResponse{}, err
	}
	baseOID, _, _ := gitexec.ResolveRef(ctx, gitDir, nil, "refs/heads/"+req.DefaultBranch)

	prHeads := map[int]string{}
	if len(req.PRNumbers) > 0 {
		prFetch := []string{"fetch", "--no-tags"}
		if req.ShallowDepth > 0 {
			prFetch = append(prFetch, fmt.Sprintf("--depth=%d", req.ShallowDepth))
		}
		prFetch = append(prFetch, req.UpstreamURL)
		for _, n := range req.PRNumbers {
			prFetch = append(prFetch, fmt.Sprintf("+refs/pull/%d/head:refs/graft/upstream-pr/%d", n, n))
		}
		_, _, _, _ = gitexec.Run(ctx, gitDir, nil, prFetch...)
		for _, n := range req.PRNumbers {
			if oid, ok, _ := gitexec.ResolveRef(ctx, gitDir, nil, fmt.Sprintf("refs/graft/upstream-pr/%d", n)); ok {
				prHeads[n] = oid
			}
		}
	}

	// Keep commit-graph warm so subsequent diff-tree / merge-base / upload-pack stay fast.
	gitexec.WriteCommitGraph(ctx, gitDir)

	return wire.ShadowFetchResponse{
		BaseOID:            baseOID,
		UpstreamRefCount:   len(remoteHeads),
		KeptRefCount:       len(keptRefs),
		HiddenRefCount:     hiddenTotal,
		HiddenPrefixCounts: hiddenCounts,
		KeptRefs:           keptRefs,
		PRHeads:            prHeads,
		RepoDiskBytes:      gitexec.DirDiskBytes(gitDir),
	}, nil
}

func (dp *DataPlane) PutArtifact(_ context.Context, owner, name, filename, contentType string, changeNum int, data []byte) (model.ArtifactMeta, error) {
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	artDir := filepath.Join(dp.repoDir(owner, name), "artifacts", digest[:2])
	if err := os.MkdirAll(artDir, 0o755); err != nil {
		return model.ArtifactMeta{}, err
	}
	blobPath := filepath.Join(artDir, digest)
	if _, err := os.Stat(blobPath); err != nil {
		if err := os.WriteFile(blobPath, data, 0o644); err != nil {
			return model.ArtifactMeta{}, err
		}
	}
	meta := model.ArtifactMeta{
		Digest:       digest,
		Filename:     filename,
		ContentType:  contentType,
		SizeBytes:    int64(len(data)),
		ChangeNumber: changeNum,
		CreatedAt:    time.Now().UTC(),
	}
	rawMeta, _ := json.Marshal(meta)
	_ = os.WriteFile(blobPath+".meta.json", rawMeta, 0o644)
	return meta, nil
}

func (dp *DataPlane) GetArtifact(_ context.Context, owner, name, digest string) ([]byte, model.ArtifactMeta, error) {
	if len(digest) != 64 {
		return nil, model.ArtifactMeta{}, ErrArtifactNotFound
	}
	blobPath := filepath.Join(dp.repoDir(owner, name), "artifacts", digest[:2], digest)
	data, err := os.ReadFile(blobPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, model.ArtifactMeta{}, ErrArtifactNotFound
		}
		return nil, model.ArtifactMeta{}, err
	}
	var meta model.ArtifactMeta
	if rawMeta, err := os.ReadFile(blobPath + ".meta.json"); err == nil {
		_ = json.Unmarshal(rawMeta, &meta)
	}
	if meta.Digest == "" {
		meta.Digest = digest
		meta.ContentType = "application/octet-stream"
		meta.SizeBytes = int64(len(data))
	}
	return data, meta, nil
}

func matchedPrefix(ref string, prefixes []string) string {
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(ref, p) {
			return p
		}
	}
	return ""
}
