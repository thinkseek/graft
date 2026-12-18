package shadow

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/nwverse/graft/internal/engine"
	"github.com/nwverse/graft/internal/gitexec"
	"github.com/nwverse/graft/internal/model"
	"github.com/nwverse/graft/internal/store"
)

type SyncOptions struct {
	ShallowDepth  int  // >0 performs fast shallow fetch of default branch & PR heads; 0 fetches full history.
	MaxPRs        int  // Max open GitHub PRs to shadow-evaluate (default 25).
	FetchAllKept  bool // Also fetch all non-hidden upstream branches (useful for local mirrors/tests).
	SkipGitHubAPI bool // Skip GitHub PR API (local bare upstream mode).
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

type Syncer struct {
	Store  *store.Store
	Engine *engine.Engine
	Client *http.Client
}

func NewSyncer(st *store.Store, eng *engine.Engine) *Syncer {
	return &Syncer{
		Store:  st,
		Engine: eng,
		Client: &http.Client{Timeout: 30 * time.Second},
	}
}

// Sync shadows an upstream Git repository (e.g. https://github.com/nwverse/persona.git),
// stripping hidden binary/artifact branches, syncing open PRs, and computing live radar + merge train.
func (sy *Syncer) Sync(ctx context.Context, owner, name string, opts SyncOptions) (model.ShadowStatus, error) {
	cfg, err := sy.Store.GetRepo(owner, name)
	if err != nil {
		return model.ShadowStatus{}, err
	}
	if cfg.UpstreamURL == "" {
		return model.ShadowStatus{}, fmt.Errorf("repo %s has no upstream_url configured", cfg.FullName())
	}
	if opts.MaxPRs <= 0 {
		opts.MaxPRs = 25
	}
	gitDir := sy.Store.GitDir(owner, name)

	// 1. Inventory upstream branches and quantify stripped binary/artifact trash refs.
	remoteHeads, err := gitexec.LsRemoteHeads(ctx, cfg.UpstreamURL)
	if err != nil {
		return sy.recordError(owner, name, cfg, err)
	}
	hiddenCounts := map[string]int{}
	var keptRefs []gitexec.Ref
	hiddenTotal := 0
	for _, r := range remoteHeads {
		if pref := matchedHiddenPrefix(r.Name, cfg.HideRefPrefixes); pref != "" {
			hiddenCounts[pref]++
			hiddenTotal++
		} else {
			keptRefs = append(keptRefs, r)
		}
	}

	// 2. Fetch clean default branch (and optionally all kept non-artifact branches).
	fetchArgs := []string{"fetch", "--no-tags", "--prune"}
	if opts.ShallowDepth > 0 {
		fetchArgs = append(fetchArgs, fmt.Sprintf("--depth=%d", opts.ShallowDepth))
	}
	fetchArgs = append(fetchArgs, cfg.UpstreamURL,
		fmt.Sprintf("+refs/heads/%s:refs/heads/%s", cfg.DefaultBranch, cfg.DefaultBranch))
	if opts.FetchAllKept {
		for _, r := range keptRefs {
			if r.Name == "refs/heads/"+cfg.DefaultBranch {
				continue
			}
			fetchArgs = append(fetchArgs, fmt.Sprintf("+%s:%s", r.Name, r.Name))
		}
	}
	if _, err := gitexec.MustRun(ctx, gitDir, nil, fetchArgs...); err != nil {
		return sy.recordError(owner, name, cfg, err)
	}
	baseOID, _, _ := gitexec.ResolveRef(ctx, gitDir, nil, "refs/heads/"+cfg.DefaultBranch)

	// 3. Shadow open PRs from GitHub (or evaluate non-default local branches in local-mirror mode).
	ghOwner, ghRepo, isGitHub := parseGitHubRepo(cfg.UpstreamURL)
	if isGitHub && !opts.SkipGitHubAPI {
		prs, err := sy.fetchGitHubOpenPRs(ctx, ghOwner, ghRepo, opts.MaxPRs)
		if err != nil {
			return sy.recordError(owner, name, cfg, fmt.Errorf("fetch github PRs: %w", err))
		}
		if len(prs) > 0 {
			prFetch := []string{"fetch", "--no-tags"}
			if opts.ShallowDepth > 0 {
				prFetch = append(prFetch, fmt.Sprintf("--depth=%d", opts.ShallowDepth))
			}
			prFetch = append(prFetch, cfg.UpstreamURL)
			for _, pr := range prs {
				prFetch = append(prFetch, fmt.Sprintf("+refs/pull/%d/head:refs/graft/upstream-pr/%d", pr.Number, pr.Number))
			}
			// Best-effort batch fetch; individual closed/deleted PR refs shouldn't abort the rest.
			_, _, _, _ = gitexec.Run(ctx, gitDir, nil, prFetch...)
		}
		openNums := map[int]bool{}
		for _, pr := range prs {
			openNums[pr.Number] = true
			prRef := fmt.Sprintf("refs/graft/upstream-pr/%d", pr.Number)
			headOID, ok, _ := gitexec.ResolveRef(ctx, gitDir, nil, prRef)
			if !ok {
				headOID = pr.Head.SHA
			}
			c := model.Change{
				Number:       pr.Number,
				ChangeID:     fmt.Sprintf("gh-pr-%d", pr.Number),
				Title:        pr.Title,
				SourceRef:    "refs/heads/" + pr.Head.Ref,
				TargetBranch: pr.Base.Ref,
				BaseOID:      baseOID,
				HeadOID:      headOID,
				State:        model.ChangeOpen,
				Draft:        pr.Draft,
				Author:       model.Principal{Kind: model.PrincipalHuman, Login: pr.User.Login},
				UpstreamURL:  pr.HTMLURL,
				UpdatedAt:    pr.UpdatedAt,
			}
			c, _, _ = sy.Engine.EvaluateChange(ctx, owner, name, nil, c)
			_, _ = sy.Store.UpsertChange(owner, name, c)
		}
		// Mark previously shadowed PRs no longer open on GitHub as closed.
		existing, _ := sy.Store.ListChanges(owner, name, model.ChangeOpen)
		for _, ex := range existing {
			if strings.HasPrefix(ex.ChangeID, "gh-pr-") && !openNums[ex.Number] {
				ex.State = model.ChangeClosed
				ex.UpdatedAt = time.Now().UTC()
				_, _ = sy.Store.UpsertChange(owner, name, ex)
			}
		}
	} else if opts.FetchAllKept {
		for _, r := range keptRefs {
			if r.Name == "refs/heads/"+cfg.DefaultBranch {
				continue
			}
			meta, err := gitexec.CommitInfo(ctx, gitDir, nil, r.OID)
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
				SourceRef:    r.Name,
				TargetBranch: cfg.DefaultBranch,
				BaseOID:      baseOID,
				HeadOID:      r.OID,
				Title:        title,
				State:        model.ChangeOpen,
				Author:       model.Principal{Kind: model.PrincipalHuman, Login: author},
			}
			c, _, _ = sy.Engine.EvaluateChange(ctx, owner, name, nil, c)
			_, _ = sy.Store.UpsertChange(owner, name, c)
		}
	}

	// 4. Compute Shadow Intelligence (Mergeability breakdown, Overlap Radar, Speculative Merge Train).
	openChanges, _ := sy.Store.ListChanges(owner, name, model.ChangeOpen)
	radar, _ := sy.Engine.BuildRadar(ctx, owner, name)
	train, _ := sy.Engine.SimulateTrain(ctx, owner, name)

	cleanCount, conflictCount := 0, 0
	var alerts []string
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
			alerts = append(alerts, fmt.Sprintf("PR #%d conflicts with %s (%s): %s",
				c.Number, cfg.DefaultBranch, tag, strings.Join(c.Mergeability.ConflictPaths, ", ")))
		}
	}
	for _, p := range radar.PairOverlaps {
		if p.MergeConflict {
			alerts = append(alerts, fmt.Sprintf("PR #%d <-> PR #%d pairwise conflict: %s",
				p.ChangeA, p.ChangeB, strings.Join(p.ConflictPaths, ", ")))
		}
	}
	for _, hc := range radar.HotspotContention {
		alerts = append(alerts, fmt.Sprintf("Hotspot contention on %s across PRs %v", hc.Hotspot, hc.Changes))
	}
	sort.Strings(alerts)

	status := model.ShadowStatus{
		Repo:               cfg.FullName(),
		UpstreamURL:        cfg.UpstreamURL,
		Mode:               cfg.Mode,
		LastSyncAt:         time.Now().UTC(),
		BaseBranch:         cfg.DefaultBranch,
		BaseOID:            baseOID,
		UpstreamRefCount:   len(remoteHeads),
		KeptRefCount:       len(keptRefs),
		HiddenRefCount:     hiddenTotal,
		HiddenPrefixCounts: hiddenCounts,
		RepoDiskBytes:      gitexec.DirDiskBytes(gitDir),
		OpenPRCount:        len(openChanges),
		CleanPRCount:       cleanCount,
		ConflictPRCount:    conflictCount,
		OverlapPairCount:   len(radar.PairOverlaps),
		HotspotContention:  len(radar.HotspotContention),
		TrainCleanCount:    train.CleanCount,
		TrainBlockedCount:  train.BlockedCount,
		DriftAlerts:        alerts,
	}
	_ = sy.Store.SetShadowStatus(owner, name, status)
	return status, nil
}

func (sy *Syncer) recordError(owner, name string, cfg model.RepoConfig, err error) (model.ShadowStatus, error) {
	prev, _ := sy.Store.GetShadowStatus(owner, name)
	prev.Repo = cfg.FullName()
	prev.UpstreamURL = cfg.UpstreamURL
	prev.Mode = cfg.Mode
	prev.LastError = err.Error()
	_ = sy.Store.SetShadowStatus(owner, name, prev)
	return prev, err
}

func (sy *Syncer) fetchGitHubOpenPRs(ctx context.Context, owner, repo string, limit int) ([]githubPR, error) {
	if limit > 100 {
		limit = 100
	}
	endpoint := fmt.Sprintf("repos/%s/%s/pulls?state=open&sort=updated&direction=desc&per_page=%d", owner, repo, limit)
	// Prefer gh CLI when available (inherits node egress-proxy / auth cleanly without plaintext tokens).
	if _, err := exec.LookPath("gh"); err == nil {
		cmd := exec.CommandContext(ctx, "gh", "api", endpoint)
		out, err := cmd.Output()
		if err == nil {
			var prs []githubPR
			if json.Unmarshal(out, &prs) == nil {
				return prs, nil
			}
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/"+endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if tok := firstNonEmpty(os.Getenv("GH_TOKEN"), os.Getenv("GITHUB_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := sy.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github api HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var prs []githubPR
	if err := json.Unmarshal(body, &prs); err != nil {
		return nil, err
	}
	return prs, nil
}

func matchedHiddenPrefix(ref string, prefixes []string) string {
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(ref, p) {
			return p
		}
	}
	return ""
}

func parseGitHubRepo(rawURL string) (string, string, bool) {
	u := strings.TrimSpace(rawURL)
	u = strings.TrimSuffix(u, ".git")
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
