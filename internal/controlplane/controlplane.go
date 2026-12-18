package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nwverse/graft/internal/model"
	"github.com/nwverse/graft/internal/policy"
	"github.com/nwverse/graft/internal/store"
	"github.com/nwverse/graft/internal/wire"
)

const zeroOID = "0000000000000000000000000000000000000000"

type ShadowSyncOptions struct {
	ShallowDepth  int    `json:"shallow_depth"`
	MaxPRs        int    `json:"max_prs"`
	FetchAllKept  bool   `json:"fetch_all_kept"`
	SkipGitHubAPI bool   `json:"skip_github_api"`
	GitHubRepo    string `json:"github_repo,omitempty"` // Optional owner/repo override for GitHub PR API lookup.
}

type cachedGitHubPRs struct {
	etag  string
	limit int
	prs   []githubPR
}

// ControlPlane owns coordination truth (Repos, RefEpochs, Changes, Leases, Attestations, Radar, Train,
// Shadow orchestration, and Events). It NEVER imports gitexec or touches .git directories directly.
type ControlPlane struct {
	Store            *store.Store
	DP               wire.DataPlaneClient
	InternalToken    string
	HTTPClient       *http.Client
	GitHandler       http.Handler // Optional in-process mount for all-in-one mode only.
	GitHubAPIBaseURL string       // Optional override (default https://api.github.com).
	mux              *http.ServeMux
	shadowMu         sync.Mutex
	shadowLocks      map[string]*sync.Mutex
	prCacheMu        sync.Mutex
	prCache          map[string]cachedGitHubPRs
}

var _ wire.ControlPlaneClient = (*ControlPlane)(nil)

func New(st *store.Store, dp wire.DataPlaneClient, internalToken string, gitHandler http.Handler) *ControlPlane {
	cp := &ControlPlane{
		Store:         st,
		DP:            dp,
		InternalToken: internalToken,
		HTTPClient:    &http.Client{Timeout: 30 * time.Second},
		GitHandler:    gitHandler,
		mux:           http.NewServeMux(),
		shadowLocks:   make(map[string]*sync.Mutex),
		prCache:       make(map[string]cachedGitHubPRs),
	}
	cp.registerRoutes()
	return cp
}

func (cp *ControlPlane) repoShadowLock(owner, name string) *sync.Mutex {
	key := owner + "/" + name
	cp.shadowMu.Lock()
	defer cp.shadowMu.Unlock()
	mu := cp.shadowLocks[key]
	if mu == nil {
		mu = &sync.Mutex{}
		cp.shadowLocks[key] = mu
	}
	return mu
}

func (cp *ControlPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cp.mux.ServeHTTP(w, r)
}

func (cp *ControlPlane) CreateRepo(ctx context.Context, cfg model.RepoConfig) (model.RepoConfig, error) {
	created, err := cp.Store.CreateRepo(cfg)
	if err != nil {
		return model.RepoConfig{}, err
	}
	if err := cp.DP.EnsureRepo(ctx, wire.EnsureRepoRequest{
		Owner:         created.Owner,
		Name:          created.Name,
		DefaultBranch: created.DefaultBranch,
		BundleURI:     created.BundleURI,
	}); err != nil {
		return model.RepoConfig{}, err
	}
	return created, nil
}

func (cp *ControlPlane) loadTrustedPolicy(ctx context.Context, cfg model.RepoConfig, baseOID string, gitEnv []string) policy.TrustedPolicy {
	var coreRaw, attrsRaw, overlayRaw string
	if baseOID != "" && baseOID != zeroOID {
		if r, err := cp.DP.ReadBlob(ctx, wire.ReadBlobRequest{Owner: cfg.Owner, Name: cfg.Name, Rev: baseOID, Path: "schema/core-paths.txt", GitEnv: gitEnv}); err == nil && r.Found {
			coreRaw = r.Content
		}
		if r, err := cp.DP.ReadBlob(ctx, wire.ReadBlobRequest{Owner: cfg.Owner, Name: cfg.Name, Rev: baseOID, Path: ".gitattributes", GitEnv: gitEnv}); err == nil && r.Found {
			attrsRaw = r.Content
		}
		if r, err := cp.DP.ReadBlob(ctx, wire.ReadBlobRequest{Owner: cfg.Owner, Name: cfg.Name, Rev: baseOID, Path: ".graft/policy.json", GitEnv: gitEnv}); err == nil && r.Found {
			overlayRaw = r.Content
		}
	}
	return policy.BuildTrustedPolicy(cfg, coreRaw, attrsRaw, overlayRaw)
}

// AuthorizeGit enforces repository access and computes the Virtual Ref View + BundleURI for Data Plane Git HTTP.
func (cp *ControlPlane) AuthorizeGit(_ context.Context, req wire.AuthorizeGitRequest) (wire.AuthorizeGitResponse, error) {
	cfg, err := cp.Store.GetRepo(req.Owner, req.Name)
	if err != nil {
		return wire.AuthorizeGitResponse{Allowed: false, Reason: "repository not found"}, nil
	}
	return wire.AuthorizeGitResponse{
		Allowed:         true,
		DefaultBranch:   cfg.DefaultBranch,
		Mode:            cfg.Mode,
		HideRefPrefixes: cfg.HideRefPrefixes,
		BundleURI:       cfg.BundleURI,
	}, nil
}

// EvaluateChange computes exact base-pinned mergeability, touched paths, blast radius, and hotspots via Data Plane RPCs.
func (cp *ControlPlane) EvaluateChange(ctx context.Context, owner, name string, gitEnv []string, c model.Change) (model.Change, policy.TrustedPolicy, error) {
	cfg, err := cp.Store.GetRepo(owner, name)
	if err != nil {
		return c, policy.TrustedPolicy{}, err
	}
	target := c.TargetBranch
	if target == "" {
		target = cfg.DefaultBranch
	}
	baseRes, err := cp.DP.ResolveRef(ctx, wire.ResolveRefRequest{Owner: owner, Name: name, Rev: "refs/heads/" + target, GitEnv: gitEnv})
	if err != nil {
		return c, policy.TrustedPolicy{}, err
	}
	tp := cp.loadTrustedPolicy(ctx, cfg, baseRes.OID, gitEnv)
	if c.HeadOID == "" || c.HeadOID == zeroOID {
		c.Mergeability = model.Mergeability{Kind: model.MergeUnchecked, Reason: "missing head commit"}
		return c, tp, nil
	}
	if !baseRes.Found || baseRes.OID == "" {
		diff, _ := cp.DP.Diff(ctx, wire.DiffRequest{Owner: owner, Name: name, Head: c.HeadOID, GitEnv: gitEnv})
		blast := policy.AnalyzeBlast(tp, diff.All)
		c.TouchedPaths = diff.All
		c.DeletedPaths = diff.Deleted
		c.BlastModules = blast.Modules
		c.CorePaths = blast.CorePaths
		c.HotspotHits = blast.HotspotHits
		c.ProtectedHits = blast.ProtectedPaths
		c.Mergeability = model.Mergeability{Kind: model.MergeClean, HeadOID: c.HeadOID}
		return c, tp, nil
	}

	c.BaseOID = baseRes.OID
	if diff, err := cp.DP.Diff(ctx, wire.DiffRequest{Owner: owner, Name: name, Base: baseRes.OID, Head: c.HeadOID, GitEnv: gitEnv}); err == nil {
		blast := policy.AnalyzeBlast(tp, diff.All)
		c.TouchedPaths = diff.All
		c.DeletedPaths = diff.Deleted
		c.BlastModules = blast.Modules
		c.CorePaths = blast.CorePaths
		c.HotspotHits = blast.HotspotHits
		c.ProtectedHits = blast.ProtectedPaths
	}

	batch, err := cp.DP.BatchMergeTree(ctx, wire.BatchMergeTreeRequest{
		Owner: owner, Name: name, GitEnv: gitEnv,
		Jobs: []wire.MergeTreeJob{{TreeA: baseRes.OID, TreeB: c.HeadOID}},
	})
	if err != nil || len(batch.Results) == 0 || batch.Results[0].Error != "" {
		reason := ""
		if err != nil {
			reason = err.Error()
		} else if len(batch.Results) > 0 {
			reason = batch.Results[0].Error
		}
		c.Mergeability = model.Mergeability{Kind: model.MergeUnchecked, BaseOID: baseRes.OID, HeadOID: c.HeadOID, Reason: reason}
		return c, tp, nil
	}
	mr := batch.Results[0]
	if mr.Clean {
		c.Mergeability = model.Mergeability{Kind: model.MergeClean, BaseOID: baseRes.OID, HeadOID: c.HeadOID, ResultTreeOID: mr.TreeOID}
	} else {
		c.Mergeability = model.Mergeability{
			Kind:           model.MergeConflict,
			BaseOID:        baseRes.OID,
			HeadOID:        c.HeadOID,
			ResultTreeOID:  mr.TreeOID,
			ConflictPaths:  mr.ConflictPaths,
			MechanicalOnly: policy.IsMechanicalOnly(tp, mr.ConflictPaths),
		}
	}
	return c, tp, nil
}

// BuildRadar detects file overlaps, pairwise 3-way conflicts (via batched DP merge-tree --stdin), and hotspot contention.
func (cp *ControlPlane) BuildRadar(ctx context.Context, owner, name string) (model.RadarReport, error) {
	cfg, err := cp.Store.GetRepo(owner, name)
	if err != nil {
		return model.RadarReport{}, err
	}
	baseRes, _ := cp.DP.ResolveRef(ctx, wire.ResolveRefRequest{Owner: owner, Name: name, Rev: "refs/heads/" + cfg.DefaultBranch})
	tp := cp.loadTrustedPolicy(ctx, cfg, baseRes.OID, nil)

	changes, err := cp.activeChanges(owner, name)
	if err != nil {
		return model.RadarReport{}, err
	}

	pathSets := make([]map[string]bool, len(changes))
	hotspots := map[string][]int{}
	for i, c := range changes {
		set := make(map[string]bool, len(c.TouchedPaths))
		for _, p := range c.TouchedPaths {
			set[p] = true
		}
		pathSets[i] = set
		for _, h := range c.HotspotHits {
			hotspots[h] = append(hotspots[h], c.Number)
		}
	}

	type candidate struct {
		idxA, idxB int
		pair       model.OverlapPair
	}
	var cands []candidate
	for i := 0; i < len(changes); i++ {
		for j := i + 1; j < len(changes); j++ {
			shared := intersectSorted(pathSets[i], pathSets[j])
			if len(shared) == 0 {
				continue
			}
			cands = append(cands, candidate{
				idxA: i,
				idxB: j,
				pair: model.OverlapPair{
					ChangeA:     changes[i].Number,
					ChangeB:     changes[j].Number,
					TitleA:      changes[i].Title,
					TitleB:      changes[j].Title,
					SharedPaths: shared,
				},
			})
		}
	}

	// Batch stage 1: check each overlapping candidate pair with ONE DP merge-tree --stdin call!
	if baseRes.Found && len(cands) > 0 {
		// Resolve per-change merge-bases and merged trees on top of base first (1 batch RPC).
		involved := map[int]bool{}
		for _, c := range cands {
			involved[c.idxA] = true
			involved[c.idxB] = true
		}
		mbByIdx := map[int]string{}
		treeByIdx := map[int]string{}
		var stage1Indices []int
		var stage1Jobs []wire.MergeTreeJob
		for idx := range involved {
			c := changes[idx]
			if c.HeadOID == "" {
				continue
			}
			diff, err := cp.DP.Diff(ctx, wire.DiffRequest{Owner: owner, Name: name, Base: baseRes.OID, Head: c.HeadOID})
			if err == nil && diff.HasMB {
				mbByIdx[idx] = diff.MergeBase
				stage1Indices = append(stage1Indices, idx)
				stage1Jobs = append(stage1Jobs, wire.MergeTreeJob{MergeBase: diff.MergeBase, TreeA: baseRes.OID + "^{tree}", TreeB: c.HeadOID})
			}
		}
		if len(stage1Jobs) > 0 {
			if r1, err := cp.DP.BatchMergeTree(ctx, wire.BatchMergeTreeRequest{Owner: owner, Name: name, Jobs: stage1Jobs}); err == nil {
				for k, res := range r1.Results {
					if res.Clean && res.TreeOID != "" {
						treeByIdx[stage1Indices[k]] = res.TreeOID
					}
				}
			}
		}
		// Batch stage 2: test every overlapping pair (treeA + headB) in ONE single DP merge-tree --stdin RPC!
		var stage2CandIdx []int
		var stage2Jobs []wire.MergeTreeJob
		for k, c := range cands {
			treeA := treeByIdx[c.idxA]
			mbB := mbByIdx[c.idxB]
			headB := changes[c.idxB].HeadOID
			if treeA != "" && mbB != "" && headB != "" {
				stage2CandIdx = append(stage2CandIdx, k)
				stage2Jobs = append(stage2Jobs, wire.MergeTreeJob{MergeBase: mbB, TreeA: treeA, TreeB: headB})
			}
		}
		if len(stage2Jobs) > 0 {
			if r2, err := cp.DP.BatchMergeTree(ctx, wire.BatchMergeTreeRequest{Owner: owner, Name: name, Jobs: stage2Jobs}); err == nil {
				for k, res := range r2.Results {
					if res.Error == "" && !res.Clean {
						ci := stage2CandIdx[k]
						cands[ci].pair.MergeConflict = true
						cands[ci].pair.ConflictPaths = res.ConflictPaths
						cands[ci].pair.MechanicalOnly = policy.IsMechanicalOnly(tp, res.ConflictPaths)
					}
				}
			}
		}
	}

	pairs := make([]model.OverlapPair, 0, len(cands))
	for _, c := range cands {
		pairs = append(pairs, c.pair)
	}
	var contention []model.HotspotContention
	for h, nums := range hotspots {
		if len(nums) >= 2 {
			sort.Ints(nums)
			contention = append(contention, model.HotspotContention{Hotspot: h, Changes: nums})
		}
	}
	sort.Slice(contention, func(i, j int) bool { return contention[i].Hotspot < contention[j].Hotspot })

	return model.RadarReport{
		Repo:              cfg.FullName(),
		BaseBranch:        cfg.DefaultBranch,
		BaseOID:           baseRes.OID,
		ActiveChanges:     len(changes),
		PairOverlaps:      pairs,
		HotspotContention: contention,
		GeneratedAt:       time.Now().UTC(),
	}, nil
}

// SimulateTrain chains non-draft active changes sequentially onto main using zero-worktree DP merge-tree RPCs.
func (cp *ControlPlane) SimulateTrain(ctx context.Context, owner, name string) (model.TrainReport, error) {
	cfg, err := cp.Store.GetRepo(owner, name)
	if err != nil {
		return model.TrainReport{}, err
	}
	baseRes, err := cp.DP.ResolveRef(ctx, wire.ResolveRefRequest{Owner: owner, Name: name, Rev: "refs/heads/" + cfg.DefaultBranch})
	if err != nil {
		return model.TrainReport{}, err
	}
	report := model.TrainReport{
		Repo:              cfg.FullName(),
		BaseBranch:        cfg.DefaultBranch,
		BaseOID:           baseRes.OID,
		CumulativeHotspot: map[string][]int{},
		GeneratedAt:       time.Now().UTC(),
	}
	if !baseRes.Found || baseRes.OID == "" {
		return report, nil
	}
	treeRes, err := cp.DP.ResolveRef(ctx, wire.ResolveRefRequest{Owner: owner, Name: name, Rev: baseRes.OID + "^{tree}"})
	if err != nil || !treeRes.Found {
		return report, fmt.Errorf("cannot resolve base tree for %s", baseRes.OID)
	}
	tp := cp.loadTrustedPolicy(ctx, cfg, baseRes.OID, nil)
	changes, err := cp.activeChanges(owner, name)
	if err != nil {
		return model.TrainReport{}, err
	}
	sort.Slice(changes, func(i, j int) bool {
		qi := changes[i].State == model.ChangeQueued
		qj := changes[j].State == model.ChangeQueued
		if qi != qj {
			return qi
		}
		return changes[i].Number < changes[j].Number
	})

	curTree := treeRes.OID
	pos := 0
	for _, c := range changes {
		if c.Draft {
			report.Entries = append(report.Entries, model.TrainEntry{
				ChangeNumber: c.Number, ChangeID: c.ChangeID, Title: c.Title,
				BaseOID: baseRes.OID, HeadOID: c.HeadOID, Status: model.TrainSkipped, Reason: "draft",
			})
			continue
		}
		diff, err := cp.DP.Diff(ctx, wire.DiffRequest{Owner: owner, Name: name, Base: baseRes.OID, Head: c.HeadOID})
		if err != nil || !diff.HasMB {
			report.BlockedCount++
			report.Entries = append(report.Entries, model.TrainEntry{
				ChangeNumber: c.Number, ChangeID: c.ChangeID, Title: c.Title,
				BaseOID: baseRes.OID, HeadOID: c.HeadOID, Status: model.TrainBlocked,
				Reason: "no common merge-base with " + cfg.DefaultBranch,
			})
			continue
		}
		batch, err := cp.DP.BatchMergeTree(ctx, wire.BatchMergeTreeRequest{
			Owner: owner, Name: name,
			Jobs: []wire.MergeTreeJob{{MergeBase: diff.MergeBase, TreeA: curTree, TreeB: c.HeadOID}},
		})
		if err != nil || len(batch.Results) == 0 || batch.Results[0].Error != "" {
			report.BlockedCount++
			reason := "merge-tree error"
			if err != nil {
				reason = err.Error()
			} else if len(batch.Results) > 0 {
				reason = batch.Results[0].Error
			}
			report.Entries = append(report.Entries, model.TrainEntry{
				ChangeNumber: c.Number, ChangeID: c.ChangeID, Title: c.Title,
				BaseOID: baseRes.OID, HeadOID: c.HeadOID, Status: model.TrainBlocked, Reason: reason,
			})
			continue
		}
		mr := batch.Results[0]
		if !mr.Clean {
			report.BlockedCount++
			report.Entries = append(report.Entries, model.TrainEntry{
				ChangeNumber: c.Number, ChangeID: c.ChangeID, Title: c.Title,
				BaseOID: baseRes.OID, HeadOID: c.HeadOID, Status: model.TrainBlocked,
				ConflictPaths: mr.ConflictPaths, MechanicalOnly: policy.IsMechanicalOnly(tp, mr.ConflictPaths),
				HotspotHits: c.HotspotHits, Reason: "conflicts with speculative train tree",
			})
			continue
		}
		pos++
		curTree = mr.TreeOID
		report.CleanCount++
		for _, h := range c.HotspotHits {
			report.CumulativeHotspot[h] = append(report.CumulativeHotspot[h], c.Number)
		}
		report.Entries = append(report.Entries, model.TrainEntry{
			Position: pos, ChangeNumber: c.Number, ChangeID: c.ChangeID, Title: c.Title,
			BaseOID: baseRes.OID, HeadOID: c.HeadOID, Status: model.TrainClean,
			CumulativeTreeOID: curTree, HotspotHits: c.HotspotHits,
		})
	}
	report.FinalTreeOID = curTree
	return report, nil
}

// LandChange mints a monotonic FencingEpoch and instructs Data Plane to execute an atomic worktree-free land.
func (cp *ControlPlane) LandChange(ctx context.Context, owner, name string, number int, actor string) (model.Change, error) {
	cfg, err := cp.Store.GetRepo(owner, name)
	if err != nil {
		return model.Change{}, err
	}
	if cfg.Mode == model.ModeShadowReadOnly {
		return model.Change{}, fmt.Errorf("repository %s is in shadow_read_only mode; upstream owns %s", cfg.FullName(), cfg.DefaultBranch)
	}
	c, err := cp.Store.GetChange(owner, name, number)
	if err != nil {
		return model.Change{}, err
	}
	if c.State == model.ChangeMerged {
		return c, nil
	}
	target := c.TargetBranch
	if target == "" {
		target = cfg.DefaultBranch
	}
	baseRes, err := cp.DP.ResolveRef(ctx, wire.ResolveRefRequest{Owner: owner, Name: name, Rev: "refs/heads/" + target})
	if err != nil || !baseRes.Found {
		return model.Change{}, fmt.Errorf("target branch %s does not exist", target)
	}
	epoch, err := cp.Store.NextRefEpoch(owner, name)
	if err != nil {
		return model.Change{}, err
	}
	msg := fmt.Sprintf("%s (#%d)\n\nChange-Id: %s", c.Title, c.Number, c.ChangeID)
	landRes, err := cp.DP.Land(ctx, wire.LandRequest{
		Owner: owner, Name: name, TargetBranch: target,
		ExpectedBase: baseRes.OID, HeadOID: c.HeadOID,
		Actor: actor, CommitMessage: msg, FencingEpoch: epoch,
	})
	if err != nil {
		return model.Change{}, err
	}
	if !landRes.Clean {
		return model.Change{}, fmt.Errorf("change #%d conflicts on %v", c.Number, landRes.ConflictPaths)
	}
	c.State = model.ChangeMerged
	c.BaseOID = baseRes.OID
	c.MergedCommitOID = landRes.CommitOID
	c.UpdatedAt = time.Now().UTC()
	return cp.Store.UpsertChange(owner, name, c)
}

// HandleHook adjudicates Data Plane receive-pack hooks (`pre-receive`, `proc-receive`, `post-receive`).
func (cp *ControlPlane) HandleHook(ctx context.Context, req wire.HookRequest) (wire.HookResponse, error) {
	owner, name, ok := strings.Cut(req.Repo, "/")
	if !ok {
		return wire.HookResponse{Allowed: false, Messages: []string{"[graft] invalid repo"}}, nil
	}
	switch req.Kind {
	case "pre-receive":
		return cp.evalPreReceive(ctx, owner, name, req), nil
	case "proc-receive":
		return cp.evalProcReceive(ctx, owner, name, req), nil
	case "post-receive":
		return cp.evalPostReceive(ctx, owner, name, req), nil
	default:
		return wire.HookResponse{Allowed: false, Messages: []string{"[graft] unknown hook kind"}}, nil
	}
}

func (cp *ControlPlane) evalPreReceive(ctx context.Context, owner, name string, req wire.HookRequest) wire.HookResponse {
	cfg, err := cp.Store.GetRepo(owner, name)
	if err != nil {
		return wire.HookResponse{Allowed: false, Messages: []string{"[graft] repository not found"}}
	}
	opts := parsePushOptions(req.PushOptions)
	principal := principalFromHook(req.Actor, opts)
	allowProtected := opts["allow-protected"] == "true"
	baseRes, _ := cp.DP.ResolveRef(ctx, wire.ResolveRefRequest{Owner: owner, Name: name, Rev: "refs/heads/" + cfg.DefaultBranch, GitEnv: req.GitEnv})
	tp := cp.loadTrustedPolicy(ctx, cfg, baseRes.OID, req.GitEnv)

	var msgs []string
	for _, u := range req.Updates {
		for _, pref := range cfg.HideRefPrefixes {
			if pref != "" && strings.HasPrefix(u.RefName, pref) {
				return wire.HookResponse{
					Allowed: false,
					Messages: []string{
						fmt.Sprintf("[graft] REJECT %s: binary/artifact branches are blocked; upload via POST /api/v1/repos/%s/artifacts instead", u.RefName, cfg.FullName()),
					},
				}
			}
		}
		if cfg.Mode == model.ModeShadowReadOnly && u.RefName == "refs/heads/"+cfg.DefaultBranch {
			return wire.HookResponse{
				Allowed: false,
				Messages: []string{
					fmt.Sprintf("[graft] REJECT %s: repo is in shadow_read_only mode; push to a feature branch or refs/for/%s", u.RefName, cfg.DefaultBranch),
				},
			}
		}
		if u.NewOID == zeroOID {
			continue
		}
		diff, _ := cp.DP.Diff(ctx, wire.DiffRequest{Owner: owner, Name: name, Base: baseRes.OID, Head: u.NewOID, GitEnv: req.GitEnv})
		pathVerdict := policy.EvaluatePathPolicy(tp, diff.All, allowProtected)
		if pathVerdict.Kind == model.PolicyReject {
			return wire.HookResponse{
				Allowed:  false,
				Messages: []string{fmt.Sprintf("[graft] REJECT (%s / %s): %s", pathVerdict.Code, pathVerdict.RuleID, pathVerdict.Summary)},
			}
		}
		// Content scan runs inside Data Plane quarantine so raw diffs never leave Data Plane!
		diffBase := baseRes.OID
		if diff.HasMB && diff.MergeBase != "" {
			diffBase = diff.MergeBase
		}
		scan, err := cp.DP.ScanQuarantine(ctx, wire.ScanRequest{
			Owner: owner, Name: name, BaseOID: diffBase, HeadOID: u.NewOID,
			PrivacyLiterals: tp.PrivacyLiterals, RejectAITrailer: tp.RejectAITrailer,
			GitEnv: req.GitEnv,
		})
		if err != nil {
			return wire.HookResponse{Allowed: false, Messages: []string{"[graft] quarantine scan error: " + err.Error()}}
		}
		if !scan.Allowed {
			return wire.HookResponse{
				Allowed:  false,
				Messages: []string{fmt.Sprintf("[graft] REJECT (%s / %s): %s", scan.Code, scan.RuleID, scan.Summary)},
			}
		}
		for _, w := range pathVerdict.Warnings {
			msgs = append(msgs, "[graft] WARN: "+w)
		}
		conflicts, _ := cp.Store.CheckLeaseContention(owner, name, opts["claim"], diff.All, principal)
		for _, l := range conflicts {
			if opts["strict-lease"] == "true" {
				return wire.HookResponse{
					Allowed: false,
					Messages: []string{
						fmt.Sprintf("[graft] REJECT lease conflict: %s:%s is held by %s (agent=%s) until %s",
							l.ScopeKind, l.ScopeValue, l.Holder.Login, l.Holder.AgentID, l.ExpiresAt.Format(time.RFC3339)),
					},
				}
			}
			msgs = append(msgs, fmt.Sprintf("[graft] WARN lease overlap: %s:%s held by %s (agent=%s)",
				l.ScopeKind, l.ScopeValue, l.Holder.Login, l.Holder.AgentID))
		}
		if active, err := cp.Store.ListChanges(owner, name, ""); err == nil {
			pushed := make(map[string]bool, len(diff.All))
			for _, p := range diff.All {
				pushed[p] = true
			}
			for _, ex := range active {
				if (ex.State != model.ChangeOpen && ex.State != model.ChangeQueued) || ex.SourceRef == u.RefName {
					continue
				}
				var shared []string
				for _, p := range ex.TouchedPaths {
					if pushed[p] {
						shared = append(shared, p)
					}
				}
				if len(shared) > 0 {
					msgs = append(msgs, fmt.Sprintf("[graft] RADAR overlap with #%d (%s): %s",
						ex.Number, ex.Title, strings.Join(shared, ", ")))
				}
			}
		}
	}
	return wire.HookResponse{Allowed: true, Messages: msgs}
}

func (cp *ControlPlane) evalProcReceive(ctx context.Context, owner, name string, req wire.HookRequest) wire.HookResponse {
	opts := parsePushOptions(req.PushOptions)
	principal := principalFromHook(req.Actor, opts)

	var msgs []string
	var results []wire.HookRefResult
	for _, u := range req.Updates {
		target, ok := strings.CutPrefix(u.RefName, "refs/for/")
		if !ok || target == "" {
			results = append(results, wire.HookRefResult{RefName: u.RefName, OK: false, Reason: "unsupported virtual ref"})
			continue
		}
		meta, err := cp.DP.CommitInfo(ctx, wire.CommitInfoRequest{Owner: owner, Name: name, Rev: u.NewOID})
		title := opts["title"]
		if title == "" && err == nil {
			title = meta.Subject
		}
		if title == "" {
			title = "change for " + target
		}
		changeID := opts["change-id"]
		if changeID == "" && err == nil {
			changeID = extractTrailer(meta.Body, "Change-Id:")
		}
		c := model.Change{
			ChangeID:     changeID,
			Title:        title,
			TargetBranch: target,
			HeadOID:      u.NewOID,
			State:        model.ChangeQueued,
			Author:       principal,
			ClaimIssue:   opts["claim"],
			UpdatedAt:    time.Now().UTC(),
		}
		c, _, err = cp.EvaluateChange(ctx, owner, name, nil, c)
		if err != nil {
			results = append(results, wire.HookRefResult{RefName: u.RefName, OK: false, Reason: err.Error()})
			continue
		}
		saved, err := cp.Store.UpsertChange(owner, name, c)
		if err != nil {
			results = append(results, wire.HookRefResult{RefName: u.RefName, OK: false, Reason: err.Error()})
			continue
		}
		actualRef := fmt.Sprintf("refs/changes/%d/head", saved.Number)
		saved.SourceRef = actualRef
		saved, _ = cp.Store.UpsertChange(owner, name, saved)
		epoch, _ := cp.Store.NextRefEpoch(owner, name)
		if err := cp.DP.UpdateRef(ctx, wire.UpdateRefRequest{
			Owner: owner, Name: name, Ref: actualRef, NewOID: u.NewOID, FencingEpoch: epoch,
		}); err != nil {
			results = append(results, wire.HookRefResult{RefName: u.RefName, OK: false, Reason: err.Error()})
			continue
		}
		train, _ := cp.SimulateTrain(ctx, owner, name)
		trainInfo := "unscheduled"
		for _, entry := range train.Entries {
			if entry.ChangeNumber == saved.Number {
				trainInfo = fmt.Sprintf("status=%s pos=%d", entry.Status, entry.Position)
				saved.TrainPosition = entry.Position
				saved.SpeculativeTreeOID = entry.CumulativeTreeOID
				_, _ = cp.Store.UpsertChange(owner, name, saved)
				break
			}
		}
		msgs = append(msgs, fmt.Sprintf("[graft] queued #%d (%s) -> %s | merge=%s | train=(%s) | modules=%v",
			saved.Number, saved.ChangeID, actualRef, saved.Mergeability.Kind, trainInfo, saved.BlastModules))
		results = append(results, wire.HookRefResult{RefName: u.RefName, OK: true, ActualRef: actualRef, NewOID: u.NewOID})
	}
	return wire.HookResponse{Allowed: true, Messages: msgs, Results: results}
}

func (cp *ControlPlane) evalPostReceive(ctx context.Context, owner, name string, req wire.HookRequest) wire.HookResponse {
	cfg, err := cp.Store.GetRepo(owner, name)
	if err != nil {
		return wire.HookResponse{Allowed: true}
	}
	opts := parsePushOptions(req.PushOptions)
	principal := principalFromHook(req.Actor, opts)

	var msgs []string
	for _, u := range req.Updates {
		if u.NewOID == zeroOID || u.RefName == "refs/heads/"+cfg.DefaultBranch || !strings.HasPrefix(u.RefName, "refs/heads/") {
			continue
		}
		meta, err := cp.DP.CommitInfo(ctx, wire.CommitInfoRequest{Owner: owner, Name: name, Rev: u.NewOID})
		title := opts["title"]
		if title == "" && err == nil {
			title = meta.Subject
		}
		c := model.Change{
			ChangeID:     opts["change-id"],
			Title:        title,
			SourceRef:    u.RefName,
			TargetBranch: cfg.DefaultBranch,
			HeadOID:      u.NewOID,
			State:        model.ChangeOpen,
			Author:       principal,
			ClaimIssue:   opts["claim"],
			UpdatedAt:    time.Now().UTC(),
		}
		c, _, err = cp.EvaluateChange(ctx, owner, name, nil, c)
		if err != nil {
			continue
		}
		saved, err := cp.Store.UpsertChange(owner, name, c)
		if err != nil {
			continue
		}
		msgs = append(msgs, fmt.Sprintf("[graft] change #%d (%s) synced | merge=%s | files=%d | modules=%v",
			saved.Number, saved.ChangeID, saved.Mergeability.Kind, len(saved.TouchedPaths), saved.BlastModules))
	}
	return wire.HookResponse{Allowed: true, Messages: msgs}
}

type githubPR struct {
	Number    int       `json:"number"`
	Title     string    `json:"title"`
	Draft     bool      `json:"draft"`
	HTMLURL   string    `json:"html_url"`
	UpdatedAt time.Time `json:"updated_at"`
	User      struct {
		Login string `json:"login"`
	} `json:"user"`
	Head struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"base"`
}

// ShadowSync coordinates GitHub PR metadata lookup (CP) + filtered Git object fetch (DP) + Radar & Train evaluation.
func (cp *ControlPlane) ShadowSync(ctx context.Context, owner, name string, opts ShadowSyncOptions) (model.ShadowStatus, error) {
	syncStart := time.Now()
	mu := cp.repoShadowLock(owner, name)
	mu.Lock()
	defer mu.Unlock()

	cfg, err := cp.Store.GetRepo(owner, name)
	if err != nil {
		return model.ShadowStatus{}, err
	}
	if cfg.UpstreamURL == "" {
		return model.ShadowStatus{}, fmt.Errorf("repo %s has no upstream_url configured", cfg.FullName())
	}
	if opts.MaxPRs <= 0 {
		opts.MaxPRs = 25
	}

	ghOwner, ghRepo, isGitHub := parseGitHubRepo(cfg.UpstreamURL)
	if !isGitHub && opts.GitHubRepo != "" {
		if o, r, ok := strings.Cut(opts.GitHubRepo, "/"); ok && o != "" && r != "" {
			ghOwner, ghRepo, isGitHub = o, r, true
		}
	}
	var prs []githubPR
	var prNums []int
	etagHit := false
	if isGitHub && !opts.SkipGitHubAPI {
		prs, etagHit, err = cp.fetchGitHubOpenPRs(ctx, ghOwner, ghRepo, opts.MaxPRs)
		if err != nil {
			return cp.recordShadowErr(owner, name, cfg, fmt.Errorf("fetch github PRs: %w", err))
		}
		for _, pr := range prs {
			prNums = append(prNums, pr.Number)
		}
	}

	epoch, _ := cp.Store.NextRefEpoch(owner, name)
	fetched, err := cp.DP.ShadowFetch(ctx, wire.ShadowFetchRequest{
		Owner: owner, Name: name, UpstreamURL: cfg.UpstreamURL,
		DefaultBranch: cfg.DefaultBranch, HideRefPrefixes: cfg.HideRefPrefixes,
		ShallowDepth: opts.ShallowDepth, FetchAllKept: opts.FetchAllKept,
		PRNumbers: prNums, FencingEpoch: epoch,
	})
	if err != nil {
		return cp.recordShadowErr(owner, name, cfg, err)
	}

	if isGitHub && !opts.SkipGitHubAPI {
		openNums := map[int]bool{}
		for _, pr := range prs {
			openNums[pr.Number] = true
			headOID := fetched.PRHeads[pr.Number]
			if headOID == "" {
				headOID = pr.Head.SHA
			}
			c := model.Change{
				Number: pr.Number, ChangeID: fmt.Sprintf("gh-pr-%d", pr.Number),
				Title: pr.Title, SourceRef: "refs/heads/" + pr.Head.Ref,
				TargetBranch: pr.Base.Ref, BaseOID: fetched.BaseOID, HeadOID: headOID,
				State: model.ChangeOpen, Draft: pr.Draft,
				Author:      model.Principal{Kind: model.PrincipalHuman, Login: pr.User.Login},
				UpstreamURL: pr.HTMLURL, UpdatedAt: pr.UpdatedAt,
			}
			c, _, _ = cp.EvaluateChange(ctx, owner, name, nil, c)
			_, _ = cp.Store.UpsertChange(owner, name, c)
		}
		existing, _ := cp.Store.ListChanges(owner, name, model.ChangeOpen)
		for _, ex := range existing {
			if strings.HasPrefix(ex.ChangeID, "gh-pr-") && !openNums[ex.Number] {
				ex.State = model.ChangeClosed
				ex.UpdatedAt = time.Now().UTC()
				_, _ = cp.Store.UpsertChange(owner, name, ex)
			}
		}
	} else if opts.FetchAllKept {
		for _, r := range fetched.KeptRefs {
			if r.Name == "refs/heads/"+cfg.DefaultBranch {
				continue
			}
			meta, err := cp.DP.CommitInfo(ctx, wire.CommitInfoRequest{Owner: owner, Name: name, Rev: r.OID})
			title := strings.TrimPrefix(r.Name, "refs/heads/")
			author := "upstream"
			if err == nil {
				if meta.Subject != "" {
					title = meta.Subject
				}
				if meta.AuthorName != "" {
					author = meta.AuthorName
				}
			}
			c := model.Change{
				SourceRef: r.Name, TargetBranch: cfg.DefaultBranch, BaseOID: fetched.BaseOID, HeadOID: r.OID,
				Title: title, State: model.ChangeOpen, Author: model.Principal{Kind: model.PrincipalHuman, Login: author},
			}
			c, _, _ = cp.EvaluateChange(ctx, owner, name, nil, c)
			_, _ = cp.Store.UpsertChange(owner, name, c)
		}
	}

	openChanges, _ := cp.Store.ListChanges(owner, name, model.ChangeOpen)
	radar, _ := cp.BuildRadar(ctx, owner, name)
	train, _ := cp.SimulateTrain(ctx, owner, name)

	cleanCount, conflictCount := 0, 0
	var alerts []string
	alertedMap := map[int][]string{}
	addAlert := func(pr int, msg string) {
		alerts = append(alerts, msg)
		alertedMap[pr] = append(alertedMap[pr], msg)
	}
	for _, c := range openChanges {
		switch c.Mergeability.Kind {
		case model.MergeClean:
			cleanCount++
		case model.MergeConflict:
			conflictCount++
			tag := "semantic"
			if c.Mergeability.MechanicalOnly {
				tag = "mechanical"
			}
			addAlert(c.Number, fmt.Sprintf("PR #%d conflicts with %s (%s): %s",
				c.Number, cfg.DefaultBranch, tag, strings.Join(c.Mergeability.ConflictPaths, ", ")))
		}
	}
	for _, p := range radar.PairOverlaps {
		if p.MergeConflict {
			msg := fmt.Sprintf("PR #%d <-> PR #%d pairwise conflict: %s",
				p.ChangeA, p.ChangeB, strings.Join(p.ConflictPaths, ", "))
			alerts = append(alerts, msg)
			alertedMap[p.ChangeA] = append(alertedMap[p.ChangeA], msg)
			alertedMap[p.ChangeB] = append(alertedMap[p.ChangeB], msg)
		}
	}
	for _, hc := range radar.HotspotContention {
		msg := fmt.Sprintf("Hotspot contention on %s across PRs %v", hc.Hotspot, hc.Changes)
		alerts = append(alerts, msg)
		for _, pr := range hc.Changes {
			alertedMap[pr] = append(alertedMap[pr], msg)
		}
	}
	sort.Strings(alerts)
	alertedPRs := make([]int, 0, len(alertedMap))
	for pr := range alertedMap {
		alertedPRs = append(alertedPRs, pr)
	}
	sort.Ints(alertedPRs)

	now := time.Now().UTC()
	durMS := time.Since(syncStart).Milliseconds()
	status := model.ShadowStatus{
		Repo: cfg.FullName(), UpstreamURL: cfg.UpstreamURL, Mode: cfg.Mode,
		LastSyncAt: now, BaseBranch: cfg.DefaultBranch, BaseOID: fetched.BaseOID,
		UpstreamRefCount: fetched.UpstreamRefCount, KeptRefCount: fetched.KeptRefCount,
		HiddenRefCount: fetched.HiddenRefCount, HiddenPrefixCounts: fetched.HiddenPrefixCounts,
		RepoDiskBytes: fetched.RepoDiskBytes, OpenPRCount: len(openChanges),
		CleanPRCount: cleanCount, ConflictPRCount: conflictCount,
		OverlapPairCount: len(radar.PairOverlaps), HotspotContention: len(radar.HotspotContention),
		TrainCleanCount: train.CleanCount, TrainBlockedCount: train.BlockedCount,
		PrunedPRRefs: fetched.PrunedPRRefs, ETagHit: etagHit, SyncDurationMS: durMS,
		Warnings: fetched.PRFetchWarnings, DriftAlerts: alerts,
	}
	if len(fetched.PRFetchWarnings) > 0 {
		status.LastError = strings.Join(fetched.PRFetchWarnings, "; ")
	}
	_ = cp.Store.SetShadowStatus(owner, name, status)
	_ = cp.Store.AppendShadowSample(owner, name, model.ShadowSnapshot{
		SyncedAt:          now,
		BaseOID:           fetched.BaseOID,
		RepoDiskBytes:     fetched.RepoDiskBytes,
		HiddenRefCount:    fetched.HiddenRefCount,
		OpenPRCount:       len(openChanges),
		ConflictPRCount:   conflictCount,
		OverlapPairCount:  len(radar.PairOverlaps),
		HotspotContention: len(radar.HotspotContention),
		TrainCleanCount:   train.CleanCount,
		TrainBlockedCount: train.BlockedCount,
		ETagHit:           etagHit,
		PrunedPRRefs:      fetched.PrunedPRRefs,
		SyncDurationMS:    durMS,
		AlertedPRs:        alertedPRs,
	}, alertedMap)
	return status, nil
}

func (cp *ControlPlane) MaintainRepo(ctx context.Context, owner, name string, artifactMaxAgeSec int64, refreshBundle bool) (wire.MaintainResponse, error) {
	cfg, err := cp.Store.GetRepo(owner, name)
	if err != nil {
		return wire.MaintainResponse{}, err
	}
	mu := cp.repoShadowLock(owner, name)
	mu.Lock()
	defer mu.Unlock()
	return cp.DP.Maintain(ctx, wire.MaintainRequest{
		Owner:                 owner,
		Name:                  name,
		DefaultBranch:         cfg.DefaultBranch,
		ArtifactMaxAgeSeconds: artifactMaxAgeSec,
		RefreshBundle:         refreshBundle,
	})
}

func (cp *ControlPlane) recordShadowErr(owner, name string, cfg model.RepoConfig, err error) (model.ShadowStatus, error) {
	prev, _ := cp.Store.GetShadowStatus(owner, name)
	prev.Repo = cfg.FullName()
	prev.UpstreamURL = cfg.UpstreamURL
	prev.Mode = cfg.Mode
	prev.LastError = err.Error()
	_ = cp.Store.SetShadowStatus(owner, name, prev)
	return prev, err
}

func (cp *ControlPlane) fetchGitHubOpenPRs(ctx context.Context, owner, repo string, limit int) ([]githubPR, bool, error) {
	if limit <= 0 {
		limit = 25
	}
	cacheKey := owner + "/" + repo
	cp.prCacheMu.Lock()
	cached, hasCached := cp.prCache[cacheKey]
	cp.prCacheMu.Unlock()

	perPage := limit
	if perPage > 100 {
		perPage = 100
	}
	baseURL := strings.TrimRight(cp.GitHubAPIBaseURL, "/")
	useGH := baseURL == ""
	if useGH {
		if _, err := exec.LookPath("gh"); err != nil {
			useGH = false
			baseURL = "https://api.github.com"
		}
	}

	nextPath := fmt.Sprintf("repos/%s/%s/pulls?state=open&sort=updated&direction=desc&per_page=%d", owner, repo, perPage)
	var all []githubPR
	var page1ETag string

	for page := 1; nextPath != "" && len(all) < limit; page++ {
		ifNoneMatch := ""
		if page == 1 && hasCached && cached.etag != "" && cached.limit == limit {
			ifNoneMatch = cached.etag
		}
		var (
			status int
			etag   string
			link   string
			body   []byte
			err    error
		)
		if useGH {
			status, etag, link, body, err = fetchGitHubPageViaGH(ctx, nextPath, ifNoneMatch)
		} else {
			reqURL := nextPath
			if !strings.HasPrefix(reqURL, "http://") && !strings.HasPrefix(reqURL, "https://") {
				reqURL = baseURL + "/" + strings.TrimPrefix(reqURL, "/")
			}
			status, etag, link, body, err = cp.fetchGitHubPageViaHTTP(ctx, reqURL, ifNoneMatch)
		}
		if err != nil {
			return nil, false, err
		}
		if status == http.StatusNotModified && page == 1 && hasCached {
			out := make([]githubPR, len(cached.prs))
			copy(out, cached.prs)
			return out, true, nil
		}
		if status != http.StatusOK {
			return nil, false, fmt.Errorf("github api HTTP %d: %s", status, strings.TrimSpace(string(body)))
		}
		if page == 1 && etag != "" {
			page1ETag = etag
		}
		var pagePRs []githubPR
		if err := json.Unmarshal(body, &pagePRs); err != nil {
			return nil, false, fmt.Errorf("decode github pulls page %d: %w", page, err)
		}
		all = append(all, pagePRs...)
		if len(pagePRs) < perPage || len(all) >= limit {
			break
		}
		nextPath = parseNextLink(link)
	}
	if len(all) > limit {
		all = all[:limit]
	}
	if page1ETag != "" {
		cp.prCacheMu.Lock()
		cp.prCache[cacheKey] = cachedGitHubPRs{etag: page1ETag, limit: limit, prs: append([]githubPR(nil), all...)}
		cp.prCacheMu.Unlock()
	}
	return all, false, nil
}

func (cp *ControlPlane) fetchGitHubPageViaHTTP(ctx context.Context, reqURL, ifNoneMatch string) (int, string, string, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return 0, "", "", nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	if tok := firstNonEmpty(os.Getenv("GH_TOKEN"), os.Getenv("GITHUB_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := cp.HTTPClient.Do(req)
	if err != nil {
		return 0, "", "", nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, "", "", nil, err
	}
	return resp.StatusCode, resp.Header.Get("ETag"), resp.Header.Get("Link"), body, nil
}

func fetchGitHubPageViaGH(ctx context.Context, endpoint, ifNoneMatch string) (int, string, string, []byte, error) {
	args := []string{"api", "-i"}
	if ifNoneMatch != "" {
		args = append(args, "-H", "If-None-Match: "+ifNoneMatch)
	}
	args = append(args, endpoint)
	cmd := exec.CommandContext(ctx, "gh", args...)
	out, err := cmd.CombinedOutput()
	status, etag, link, body, ok := parseRawHTTPResponse(out)
	if ok && (status == http.StatusOK || status == http.StatusNotModified) {
		return status, etag, link, body, nil
	}
	if ok && status >= 400 {
		return status, etag, link, body, nil
	}
	if err != nil {
		return 0, "", "", nil, fmt.Errorf("gh api %s: %w (%s)", endpoint, err, strings.TrimSpace(string(out)))
	}
	return 0, "", "", nil, fmt.Errorf("gh api %s: unparseable HTTP response", endpoint)
}

func parseRawHTTPResponse(raw []byte) (status int, etag, link string, body []byte, ok bool) {
	// Skip any leading gh hint lines before the HTTP status line.
	idx := bytes.Index(raw, []byte("HTTP/"))
	if idx < 0 {
		return 0, "", "", nil, false
	}
	raw = raw[idx:]
	sep := []byte("\r\n\r\n")
	split := bytes.Index(raw, sep)
	if split < 0 {
		sep = []byte("\n\n")
		split = bytes.Index(raw, sep)
	}
	hdrRaw := raw
	if split >= 0 {
		hdrRaw = raw[:split]
		body = raw[split+len(sep):]
	}
	lines := strings.Split(strings.ReplaceAll(string(hdrRaw), "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return 0, "", "", nil, false
	}
	fields := strings.Fields(lines[0])
	if len(fields) < 2 {
		return 0, "", "", nil, false
	}
	var err error
	if _, err = fmt.Sscanf(fields[1], "%d", &status); err != nil {
		return 0, "", "", nil, false
	}
	for _, line := range lines[1:] {
		k, v, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "etag":
			etag = strings.TrimSpace(v)
		case "link":
			link = strings.TrimSpace(v)
		}
	}
	return status, etag, link, body, true
}

func parseNextLink(linkHeader string) string {
	for _, part := range strings.Split(linkHeader, ",") {
		part = strings.TrimSpace(part)
		if !strings.Contains(part, `rel="next"`) {
			continue
		}
		if start := strings.IndexByte(part, '<'); start >= 0 {
			if end := strings.IndexByte(part[start+1:], '>'); end >= 0 {
				return part[start+1 : start+1+end]
			}
		}
	}
	return ""
}

func (cp *ControlPlane) activeChanges(owner, name string) ([]model.Change, error) {
	all, err := cp.Store.ListChanges(owner, name, "")
	if err != nil {
		return nil, err
	}
	var out []model.Change
	for _, c := range all {
		if c.State == model.ChangeOpen || c.State == model.ChangeQueued {
			out = append(out, c)
		}
	}
	return out, nil
}

func intersectSorted(a, b map[string]bool) []string {
	var out []string
	for k := range a {
		if b[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func parsePushOptions(raw []string) map[string]string {
	m := map[string]string{}
	for _, o := range raw {
		if k, v, ok := strings.Cut(o, "="); ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		} else if s := strings.TrimSpace(o); s != "" {
			m[s] = "true"
		}
	}
	return m
}

func principalFromHook(actor string, opts map[string]string) model.Principal {
	if actor == "" {
		actor = "anonymous"
	}
	if opts["agent"] != "" {
		return model.Principal{
			Kind: model.PrincipalAgent, Login: actor,
			AgentID: opts["agent"], MachineID: opts["machine"], SessionID: opts["session"],
		}
	}
	return model.Principal{Kind: model.PrincipalHuman, Login: actor}
}

func extractTrailer(body, prefix string) string {
	for _, line := range strings.Split(body, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), prefix); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

func parseGitHubRepo(rawURL string) (string, string, bool) {
	u := strings.TrimSuffix(strings.TrimSpace(rawURL), ".git")
	for _, pref := range []string{"https://github.com/", "http://github.com/", "git@github.com:"} {
		if rest, ok := strings.CutPrefix(u, pref); ok {
			parts := strings.Split(strings.Trim(rest, "/"), "/")
			if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
				return parts[0], parts[1], true
			}
		}
	}
	return "", "", false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
