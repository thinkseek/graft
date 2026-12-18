package engine

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/nwverse/graft/internal/gitexec"
	"github.com/nwverse/graft/internal/model"
	"github.com/nwverse/graft/internal/policy"
	"github.com/nwverse/graft/internal/store"
)

type Engine struct {
	Store *store.Store
}

func New(st *store.Store) *Engine {
	return &Engine{Store: st}
}

// EvaluateChange computes exact base-pinned mergeability, touched files, blast radius, and hotspots.
func (e *Engine) EvaluateChange(ctx context.Context, owner, name string, extraEnv []string, c model.Change) (model.Change, policy.TrustedPolicy, error) {
	cfg, err := e.Store.GetRepo(owner, name)
	if err != nil {
		return c, policy.TrustedPolicy{}, err
	}
	gitDir := e.Store.GitDir(owner, name)
	target := c.TargetBranch
	if target == "" {
		target = cfg.DefaultBranch
	}
	baseOID, baseOK, err := gitexec.ResolveRef(ctx, gitDir, extraEnv, "refs/heads/"+target)
	if err != nil {
		return c, policy.TrustedPolicy{}, err
	}
	tp := policy.LoadFromBase(ctx, gitDir, extraEnv, cfg, baseOID)
	if c.HeadOID == "" || c.HeadOID == gitexec.ZeroOID {
		c.Mergeability = model.Mergeability{Kind: model.MergeUnchecked, Reason: "missing head commit"}
		return c, tp, nil
	}
	if !baseOK || baseOID == "" {
		ds, _ := gitexec.DiffPaths(ctx, gitDir, extraEnv, "", c.HeadOID)
		blast := policy.AnalyzeBlast(tp, ds.All)
		c.TouchedPaths = ds.All
		c.DeletedPaths = ds.Deleted
		c.BlastModules = blast.Modules
		c.CorePaths = blast.CorePaths
		c.HotspotHits = blast.HotspotHits
		c.ProtectedHits = blast.ProtectedPaths
		c.Mergeability = model.Mergeability{Kind: model.MergeClean, HeadOID: c.HeadOID}
		return c, tp, nil
	}

	c.BaseOID = baseOID
	mb, hasMB, err := gitexec.MergeBase(ctx, gitDir, extraEnv, baseOID, c.HeadOID)
	if err != nil {
		return c, tp, err
	}
	diffBase := baseOID
	if hasMB && mb != "" {
		diffBase = mb
	}
	ds, err := gitexec.DiffPaths(ctx, gitDir, extraEnv, diffBase, c.HeadOID)
	if err == nil {
		blast := policy.AnalyzeBlast(tp, ds.All)
		c.TouchedPaths = ds.All
		c.DeletedPaths = ds.Deleted
		c.BlastModules = blast.Modules
		c.CorePaths = blast.CorePaths
		c.HotspotHits = blast.HotspotHits
		c.ProtectedHits = blast.ProtectedPaths
	}

	mr, err := gitexec.MergeTree(ctx, gitDir, extraEnv, "", baseOID, c.HeadOID)
	if err != nil {
		c.Mergeability = model.Mergeability{
			Kind:    model.MergeUnchecked,
			BaseOID: baseOID,
			HeadOID: c.HeadOID,
			Reason:  err.Error(),
		}
		return c, tp, nil
	}
	if mr.Clean {
		c.Mergeability = model.Mergeability{
			Kind:          model.MergeClean,
			BaseOID:       baseOID,
			HeadOID:       c.HeadOID,
			ResultTreeOID: mr.TreeOID,
		}
	} else {
		c.Mergeability = model.Mergeability{
			Kind:           model.MergeConflict,
			BaseOID:        baseOID,
			HeadOID:        c.HeadOID,
			ResultTreeOID:  mr.TreeOID,
			ConflictPaths:  mr.ConflictPaths,
			MechanicalOnly: policy.IsMechanicalOnly(tp, mr.ConflictPaths),
		}
	}
	return c, tp, nil
}

// BuildRadar detects file overlaps, pairwise 3-way merge conflicts, and shared budget/ratchet contention across all open changes.
func (e *Engine) BuildRadar(ctx context.Context, owner, name string) (model.RadarReport, error) {
	cfg, err := e.Store.GetRepo(owner, name)
	if err != nil {
		return model.RadarReport{}, err
	}
	gitDir := e.Store.GitDir(owner, name)
	baseOID, _, _ := gitexec.ResolveRef(ctx, gitDir, nil, "refs/heads/"+cfg.DefaultBranch)
	tp := policy.LoadFromBase(ctx, gitDir, nil, cfg, baseOID)

	changes, err := e.activeChanges(owner, name)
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

	var pairs []model.OverlapPair
	for i := 0; i < len(changes); i++ {
		for j := i + 1; j < len(changes); j++ {
			shared := intersectSorted(pathSets[i], pathSets[j])
			if len(shared) == 0 {
				continue
			}
			pair := model.OverlapPair{
				ChangeA:     changes[i].Number,
				ChangeB:     changes[j].Number,
				TitleA:      changes[i].Title,
				TitleB:      changes[j].Title,
				SharedPaths: shared,
			}
			// Verify true 3-way conflict against live base tree without any worktree.
			if baseOID != "" && changes[i].HeadOID != "" && changes[j].HeadOID != "" {
				mbA, okA, _ := gitexec.MergeBase(ctx, gitDir, nil, baseOID, changes[i].HeadOID)
				mbB, okB, _ := gitexec.MergeBase(ctx, gitDir, nil, baseOID, changes[j].HeadOID)
				if okA && okB {
					if m1, err1 := gitexec.MergeTree(ctx, gitDir, nil, mbA, baseOID+"^{tree}", changes[i].HeadOID); err1 == nil && m1.Clean {
						if m2, err2 := gitexec.MergeTree(ctx, gitDir, nil, mbB, m1.TreeOID, changes[j].HeadOID); err2 == nil && !m2.Clean {
							pair.MergeConflict = true
							pair.ConflictPaths = m2.ConflictPaths
							pair.MechanicalOnly = policy.IsMechanicalOnly(tp, m2.ConflictPaths)
						}
					}
				}
			}
			pairs = append(pairs, pair)
		}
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
		BaseOID:           baseOID,
		ActiveChanges:     len(changes),
		PairOverlaps:      pairs,
		HotspotContention: contention,
		GeneratedAt:       time.Now().UTC(),
	}, nil
}

// SimulateTrain chains open/queued changes onto main in-memory via git merge-tree --write-tree --merge-base.
// Conflicting changes are isolated without blocking independent changes behind them.
func (e *Engine) SimulateTrain(ctx context.Context, owner, name string) (model.TrainReport, error) {
	cfg, err := e.Store.GetRepo(owner, name)
	if err != nil {
		return model.TrainReport{}, err
	}
	gitDir := e.Store.GitDir(owner, name)
	baseOID, baseOK, err := gitexec.ResolveRef(ctx, gitDir, nil, "refs/heads/"+cfg.DefaultBranch)
	if err != nil {
		return model.TrainReport{}, err
	}
	report := model.TrainReport{
		Repo:              cfg.FullName(),
		BaseBranch:        cfg.DefaultBranch,
		BaseOID:           baseOID,
		CumulativeHotspot: map[string][]int{},
		GeneratedAt:       time.Now().UTC(),
	}
	if !baseOK || baseOID == "" {
		return report, nil
	}
	baseTree, ok, err := gitexec.ResolveRef(ctx, gitDir, nil, baseOID+"^{tree}")
	if err != nil || !ok {
		return report, fmt.Errorf("cannot resolve base tree for %s", baseOID)
	}
	tp := policy.LoadFromBase(ctx, gitDir, nil, cfg, baseOID)
	changes, err := e.activeChanges(owner, name)
	if err != nil {
		return model.TrainReport{}, err
	}
	// Queued changes lead the train, followed by open non-draft changes by number.
	sort.Slice(changes, func(i, j int) bool {
		qi := changes[i].State == model.ChangeQueued
		qj := changes[j].State == model.ChangeQueued
		if qi != qj {
			return qi
		}
		return changes[i].Number < changes[j].Number
	})

	curTree := baseTree
	pos := 0
	for _, c := range changes {
		if c.Draft {
			report.Entries = append(report.Entries, model.TrainEntry{
				ChangeNumber: c.Number,
				ChangeID:     c.ChangeID,
				Title:        c.Title,
				BaseOID:      baseOID,
				HeadOID:      c.HeadOID,
				Status:       model.TrainSkipped,
				Reason:       "draft",
			})
			continue
		}
		mb, hasMB, err := gitexec.MergeBase(ctx, gitDir, nil, baseOID, c.HeadOID)
		if err != nil || !hasMB {
			report.BlockedCount++
			report.Entries = append(report.Entries, model.TrainEntry{
				ChangeNumber: c.Number,
				ChangeID:     c.ChangeID,
				Title:        c.Title,
				BaseOID:      baseOID,
				HeadOID:      c.HeadOID,
				Status:       model.TrainBlocked,
				Reason:       "no common merge-base with " + cfg.DefaultBranch,
			})
			continue
		}
		mr, err := gitexec.MergeTree(ctx, gitDir, nil, mb, curTree, c.HeadOID)
		if err != nil {
			report.BlockedCount++
			report.Entries = append(report.Entries, model.TrainEntry{
				ChangeNumber: c.Number,
				ChangeID:     c.ChangeID,
				Title:        c.Title,
				BaseOID:      baseOID,
				HeadOID:      c.HeadOID,
				Status:       model.TrainBlocked,
				Reason:       err.Error(),
			})
			continue
		}
		if !mr.Clean {
			report.BlockedCount++
			report.Entries = append(report.Entries, model.TrainEntry{
				ChangeNumber:   c.Number,
				ChangeID:       c.ChangeID,
				Title:          c.Title,
				BaseOID:        baseOID,
				HeadOID:        c.HeadOID,
				Status:         model.TrainBlocked,
				ConflictPaths:  mr.ConflictPaths,
				MechanicalOnly: policy.IsMechanicalOnly(tp, mr.ConflictPaths),
				HotspotHits:    c.HotspotHits,
				Reason:         "conflicts with speculative train tree",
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
			Position:          pos,
			ChangeNumber:      c.Number,
			ChangeID:          c.ChangeID,
			Title:             c.Title,
			BaseOID:           baseOID,
			HeadOID:           c.HeadOID,
			Status:            model.TrainClean,
			CumulativeTreeOID: curTree,
			HotspotHits:       c.HotspotHits,
		})
	}
	report.FinalTreeOID = curTree
	return report, nil
}

// LandChange performs an atomic worktree-free squash merge onto the target branch in Primary mode.
func (e *Engine) LandChange(ctx context.Context, owner, name string, number int, actor string) (model.Change, error) {
	cfg, err := e.Store.GetRepo(owner, name)
	if err != nil {
		return model.Change{}, err
	}
	if cfg.Mode == model.ModeShadowReadOnly {
		return model.Change{}, fmt.Errorf("repository %s is in shadow_read_only mode; upstream owns %s", cfg.FullName(), cfg.DefaultBranch)
	}
	c, err := e.Store.GetChange(owner, name, number)
	if err != nil {
		return model.Change{}, err
	}
	if c.State == model.ChangeMerged {
		return c, nil
	}
	gitDir := e.Store.GitDir(owner, name)
	target := c.TargetBranch
	if target == "" {
		target = cfg.DefaultBranch
	}
	baseOID, baseOK, err := gitexec.ResolveRef(ctx, gitDir, nil, "refs/heads/"+target)
	if err != nil || !baseOK {
		return model.Change{}, fmt.Errorf("target branch %s does not exist", target)
	}
	mr, err := gitexec.MergeTree(ctx, gitDir, nil, "", baseOID, c.HeadOID)
	if err != nil {
		return model.Change{}, err
	}
	if !mr.Clean {
		return model.Change{}, fmt.Errorf("change #%d conflicts on %v", c.Number, mr.ConflictPaths)
	}
	if actor == "" {
		actor = "graft-train"
	}
	subject := fmt.Sprintf("%s (#%d)\n\nChange-Id: %s", c.Title, c.Number, c.ChangeID)
	newCommit, err := gitexec.CommitTree(ctx, gitDir, mr.TreeOID, baseOID, actor, actor+"@nwverse.local", subject)
	if err != nil {
		return model.Change{}, err
	}
	// Atomic CAS update: refuses if another merge raced baseOID.
	if err := gitexec.UpdateRef(ctx, gitDir, "refs/heads/"+target, newCommit, baseOID); err != nil {
		return model.Change{}, fmt.Errorf("target branch moved during land (retry): %w", err)
	}
	c.State = model.ChangeMerged
	c.BaseOID = baseOID
	c.MergedCommitOID = newCommit
	c.UpdatedAt = time.Now().UTC()
	return e.Store.UpsertChange(owner, name, c)
}

func (e *Engine) activeChanges(owner, name string) ([]model.Change, error) {
	all, err := e.Store.ListChanges(owner, name, "")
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
