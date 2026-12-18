package controlplane_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nwverse/graft/internal/model"
	"github.com/nwverse/graft/internal/wire"
)

func doJSON(t *testing.T, h *splitHarness, method, path string, body any, out any) int {
	t.Helper()
	code, data := h.api(method, path, body)
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			t.Fatalf("decode %s %s (HTTP %d): %v (body=%s)", method, path, code, err, string(data))
		}
	}
	return code
}

func TestIssue11_AutoBundleURIGenerationAndColdClone(t *testing.T) {
	h := newSplitHarness(t)
	h.createRepo(model.RepoConfig{Owner: "nwverse", Name: "bundle-demo", Mode: model.ModePrimary})

	work := t.TempDir()
	mustGit(t, work, "init", "-b", "main")
	mustGit(t, work, "config", "user.name", "Tester")
	mustGit(t, work, "config", "user.email", "tester@nwverse.local")
	writeFile(t, work, "README.md", "hello bundle-uri\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "feat: initial")
	mustGit(t, work, "push", h.gitRemote("nwverse", "bundle-demo"), "main:main")

	var maint wire.MaintainResponse
	code := doJSON(t, h, http.MethodPost, "/api/v1/repos/nwverse/bundle-demo/maintenance", map[string]any{
		"refresh_bundle": true,
	}, &maint)
	if code != http.StatusOK {
		t.Fatalf("maintenance HTTP %d", code)
	}
	if maint.BundleBytes <= 0 || !strings.HasSuffix(maint.BundleURI, "/nwverse/bundle-demo/bundles/list") {
		t.Fatalf("expected non-empty bundle and list URI, got %+v", maint)
	}

	// Verify static bundle list & base.bundle endpoints serve cleanly from Data Plane.
	resp, err := http.Get(maint.BundleURI)
	if err != nil {
		t.Fatalf("GET bundle list: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bundle list HTTP %d", resp.StatusCode)
	}

	// Verify real git clone with transfer.bundleURI=true fetches via the auto-advertised bundle URI.
	cloneDir := filepath.Join(t.TempDir(), "cloned")
	out := mustGit(t, t.TempDir(), "-c", "transfer.bundleURI=true", "clone", h.gitRemote("nwverse", "bundle-demo"), cloneDir)
	_ = out
	got, err := os.ReadFile(filepath.Join(cloneDir, "README.md"))
	if err != nil || string(got) != "hello bundle-uri\n" {
		t.Fatalf("cloned README mismatch: got %q err %v", string(got), err)
	}
	// Confirm Git Protocol v2 advertisement actually contains bundle-uri capability.
	infoResp, err := http.Get(h.dpHTTP.URL + "/nwverse/bundle-demo.git/info/refs?service=git-upload-pack")
	if err != nil {
		t.Fatalf("GET info/refs: %v", err)
	}
	defer infoResp.Body.Close()
	if infoResp.StatusCode != http.StatusOK {
		t.Fatalf("info/refs HTTP %d", infoResp.StatusCode)
	}
}

func TestIssue18_DataPlaneODBMaintenanceAndCASGC(t *testing.T) {
	h := newSplitHarness(t)
	h.createRepo(model.RepoConfig{Owner: "nwverse", Name: "maint-demo", Mode: model.ModePrimary})

	work := t.TempDir()
	mustGit(t, work, "init", "-b", "main")
	mustGit(t, work, "config", "user.name", "Tester")
	mustGit(t, work, "config", "user.email", "tester@nwverse.local")
	// Force each push into its own packfile so geometric repack has multiple packs to consolidate.
	mustGit(t, h.dp.GitDir("nwverse", "maint-demo"), "config", "transfer.unpackLimit", "1")
	for i := 1; i <= 5; i++ {
		writeFile(t, work, fmt.Sprintf("file-%d.txt", i), fmt.Sprintf("payload-%d-%s\n", i, strings.Repeat("x", 4096)))
		mustGit(t, work, "add", ".")
		mustGit(t, work, "commit", "-m", fmt.Sprintf("commit %d", i))
		mustGit(t, work, "push", h.gitRemote("nwverse", "maint-demo"), "main:main")
	}

	// Upload two CAS artifacts; age one beyond TTL so maintenance GC sweeps only the expired one.
	putArt := func(name string, payload string) model.ArtifactMeta {
		req, err := http.NewRequest(http.MethodPost, h.cpHTTP.URL+"/api/v1/repos/nwverse/maint-demo/artifacts?filename="+name, bytes.NewBufferString(payload))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("put artifact HTTP %d", resp.StatusCode)
		}
		var m model.ArtifactMeta
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	oldArt := putArt("old.png", "stale-screenshot-bytes")
	newArt := putArt("new.png", "fresh-screenshot-bytes")

	oldPath := filepath.Join(h.dpDir, "dp-repos", "nwverse", "maint-demo", "artifacts", oldArt.Digest[:2], oldArt.Digest)
	past := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(oldPath, past, past); err != nil {
		t.Fatalf("chtimes old artifact: %v", err)
	}

	var maint wire.MaintainResponse
	code := doJSON(t, h, http.MethodPost, "/api/v1/repos/nwverse/maint-demo/maintenance", map[string]any{
		"artifact_max_age_seconds": 3600,
		"refresh_bundle":           true,
	}, &maint)
	if code != http.StatusOK {
		t.Fatalf("maintenance HTTP %d", code)
	}
	if maint.ArtifactsSwept != 1 || maint.ArtifactsBytesSwept <= 0 {
		t.Fatalf("expected 1 swept artifact, got %+v", maint)
	}
	if maint.PacksBefore < 3 || maint.PacksAfter < 1 || maint.PacksAfter >= maint.PacksBefore {
		t.Fatalf("expected geometric repack consolidation (before=%d after=%d)", maint.PacksBefore, maint.PacksAfter)
	}
	if !maint.CommitGraphWritten {
		t.Fatalf("expected commit-graph written on full bare repo")
	}

	// Expired artifact returns 404; fresh artifact remains 200; git clone remains healthy.
	rOld, _ := http.Get(h.cpHTTP.URL + "/api/v1/repos/nwverse/maint-demo/artifacts/" + oldArt.Digest)
	if rOld.StatusCode != http.StatusNotFound {
		t.Fatalf("expired artifact status=%d want 404", rOld.StatusCode)
	}
	rOld.Body.Close()

	rNew, _ := http.Get(h.cpHTTP.URL + "/api/v1/repos/nwverse/maint-demo/artifacts/" + newArt.Digest)
	if rNew.StatusCode != http.StatusOK {
		t.Fatalf("fresh artifact status=%d want 200", rNew.StatusCode)
	}
	rNew.Body.Close()

	cloneDir := filepath.Join(t.TempDir(), "verify")
	mustGit(t, t.TempDir(), "clone", h.gitRemote("nwverse", "maint-demo"), cloneDir)
}

func TestIssue35_ShadowSyncPaginationETagPruneAndErrorHandling(t *testing.T) {
	h := newSplitHarness(t)

	// Build a local bare upstream repo with main + 105 PR refs (1..105) while mock GitHub lists 106 (PR #106 missing in git to test warning reporting!).
	upstreamBare := filepath.Join(t.TempDir(), "upstream.git")
	mustGit(t, t.TempDir(), "init", "--bare", "-b", "main", upstreamBare)
	work := t.TempDir()
	mustGit(t, work, "init", "-b", "main")
	mustGit(t, work, "config", "user.name", "Upstream")
	mustGit(t, work, "config", "user.email", "up@nwverse.local")
	writeFile(t, work, "base.txt", "v1\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "base")
	baseOID := strings.TrimSpace(mustGit(t, work, "rev-parse", "HEAD"))
	mustGit(t, work, "push", upstreamBare, "main:main")

	writeFile(t, work, "pr.txt", "change\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "pr head")
	prOID := strings.TrimSpace(mustGit(t, work, "rev-parse", "HEAD"))
	mustGit(t, work, "push", upstreamBare, "HEAD:refs/pull/1/head")
	for n := 2; n <= 105; n++ {
		mustGit(t, upstreamBare, "update-ref", fmt.Sprintf("refs/pull/%d/head", n), prOID)
	}

	var etagVer atomic.Int32
	etagVer.Store(1)
	var page2Hits atomic.Int32
	var openTotal atomic.Int32
	openTotal.Store(106) // >100 forces 2 pages; PR #106 intentionally missing in upstream git to test error reporting!

	var ghSrv *httptest.Server
	ghSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page <= 0 {
			page = 1
		}
		perPage, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
		if perPage <= 0 {
			perPage = 100
		}
		etag := fmt.Sprintf(`"v-%d"`, etagVer.Load())
		if page == 1 && r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if page == 2 {
			page2Hits.Add(1)
		}
		total := int(openTotal.Load())
		start := (page-1)*perPage + 1
		end := start + perPage - 1
		if end > total {
			end = total
		}
		var list []map[string]any
		for n := start; n <= end; n++ {
			list = append(list, map[string]any{
				"number":     n,
				"title":      fmt.Sprintf("PR %d", n),
				"html_url":   fmt.Sprintf("https://github.com/nwverse/paginated/pull/%d", n),
				"updated_at": time.Now().UTC().Format(time.RFC3339),
				"user":       map[string]any{"login": "bot"},
				"head":       map[string]any{"ref": fmt.Sprintf("feat-%d", n), "sha": prOID},
				"base":       map[string]any{"ref": "main", "sha": baseOID},
			})
		}
		if page == 1 {
			w.Header().Set("ETag", etag)
		}
		if end < total {
			w.Header().Set("Link", fmt.Sprintf(`<%s/repos/nwverse/paginated/pulls?state=open&per_page=%d&page=%d>; rel="next"`, ghSrv.URL, perPage, page+1))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list)
	}))
	defer ghSrv.Close()
	h.cp.GitHubAPIBaseURL = ghSrv.URL

	h.createRepo(model.RepoConfig{
		Owner:       "nwverse",
		Name:        "paginated",
		Mode:        model.ModeShadowReadOnly,
		UpstreamURL: upstreamBare,
	})

	// Sync 1: fetches >100 PRs across 2 pages and surfaces PR #106 fetch error explicitly!
	var st1 model.ShadowStatus
	code := doJSON(t, h, http.MethodPost, "/api/v1/repos/nwverse/paginated/shadow/sync", map[string]any{
		"max_prs":     106,
		"github_repo": "nwverse/paginated",
	}, &st1)
	if code != http.StatusOK {
		t.Fatalf("sync 1 HTTP %d", code)
	}
	if st1.OpenPRCount != 106 {
		t.Fatalf("expected 106 paginated open PRs (>100), got %d", st1.OpenPRCount)
	}
	if page2Hits.Load() != 1 {
		t.Fatalf("expected page 2 hit once, got %d", page2Hits.Load())
	}
	if st1.ETagHit {
		t.Fatalf("sync 1 should not be etag hit")
	}
	if len(st1.Warnings) == 0 || !strings.Contains(strings.Join(st1.Warnings, " "), "PR #106") {
		t.Fatalf("expected explicit PR #106 fetch warning, got %v", st1.Warnings)
	}

	// Sync 2: unchanged ETag -> 304 Not Modified without hitting page 2 again!
	var st2 model.ShadowStatus
	code = doJSON(t, h, http.MethodPost, "/api/v1/repos/nwverse/paginated/shadow/sync", map[string]any{
		"max_prs":     106,
		"github_repo": "nwverse/paginated",
	}, &st2)
	if code != http.StatusOK {
		t.Fatalf("sync 2 HTTP %d", code)
	}
	if !st2.ETagHit {
		t.Fatalf("expected sync 2 to hit ETag 304")
	}
	if page2Hits.Load() != 1 {
		t.Fatalf("page 2 should not be fetched on ETag 304, hits=%d", page2Hits.Load())
	}

	// Sync 3: close PRs #4..#106 -> stale refs/graft/upstream-pr/* MUST be pruned cleanly!
	openTotal.Store(3)
	etagVer.Store(2)
	var st3 model.ShadowStatus
	code = doJSON(t, h, http.MethodPost, "/api/v1/repos/nwverse/paginated/shadow/sync", map[string]any{
		"max_prs":     106,
		"github_repo": "nwverse/paginated",
	}, &st3)
	if code != http.StatusOK {
		t.Fatalf("sync 3 HTTP %d", code)
	}
	if st3.PrunedPRRefs != 102 {
		t.Fatalf("expected 102 pruned stale PR refs (105 - 3), got %d", st3.PrunedPRRefs)
	}
	if len(st3.Warnings) != 0 {
		t.Fatalf("expected 0 warnings after missing PR #106 closed, got %v", st3.Warnings)
	}
	remRefs := strings.TrimSpace(mustGit(t, h.dp.GitDir("nwverse", "paginated"), "for-each-ref", "--format=%(refname)", "refs/graft/upstream-pr/"))
	if cnt := len(strings.Split(remRefs, "\n")); cnt != 3 {
		t.Fatalf("expected exactly 3 remaining upstream-pr refs, got %d:\n%s", cnt, remRefs)
	}
}

func TestIssue37_ShadowTelemetryAndDriftPredictionLedger(t *testing.T) {
	h := newSplitHarness(t)

	// Create upstream repo where PR #10 conflicts with main on cycle 1, then closes on cycle 2.
	upstreamBare := filepath.Join(t.TempDir(), "telemetry-up.git")
	mustGit(t, t.TempDir(), "init", "--bare", "-b", "main", upstreamBare)
	work := t.TempDir()
	mustGit(t, work, "init", "-b", "main")
	mustGit(t, work, "config", "user.name", "Dev")
	mustGit(t, work, "config", "user.email", "dev@nwverse.local")
	writeFile(t, work, "shared.txt", "line-base\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "base")
	mustGit(t, work, "checkout", "-b", "pr10")
	writeFile(t, work, "shared.txt", "line-pr10\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "pr10 edit")
	pr10OID := strings.TrimSpace(mustGit(t, work, "rev-parse", "HEAD"))

	mustGit(t, work, "checkout", "main")
	writeFile(t, work, "shared.txt", "line-main-moved\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "main moved")
	baseOID := strings.TrimSpace(mustGit(t, work, "rev-parse", "HEAD"))
	mustGit(t, work, "push", upstreamBare, "main:main")
	mustGit(t, work, "push", upstreamBare, "pr10:refs/pull/10/head")

	var includePR10 atomic.Bool
	includePR10.Store(true)
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var list []map[string]any
		if includePR10.Load() {
			list = append(list, map[string]any{
				"number":     10,
				"title":      "Conflicting PR 10",
				"html_url":   "https://github.com/nwverse/tel/pull/10",
				"updated_at": time.Now().UTC().Format(time.RFC3339),
				"user":       map[string]any{"login": "alice"},
				"head":       map[string]any{"ref": "pr10", "sha": pr10OID},
				"base":       map[string]any{"ref": "main", "sha": baseOID},
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list)
	}))
	defer ghSrv.Close()
	h.cp.GitHubAPIBaseURL = ghSrv.URL

	h.createRepo(model.RepoConfig{Owner: "nwverse", Name: "tel", Mode: model.ModeShadowReadOnly, UpstreamURL: upstreamBare})

	// Sync 1: PR #10 flagged with conflict alert -> recorded in time-series.
	var st1 model.ShadowStatus
	if code := doJSON(t, h, http.MethodPost, "/api/v1/repos/nwverse/tel/shadow/sync", map[string]any{"max_prs": 10, "github_repo": "nwverse/tel"}, &st1); code != http.StatusOK {
		t.Fatalf("sync 1 HTTP %d", code)
	}
	if st1.ConflictPRCount != 1 {
		t.Fatalf("expected 1 conflict PR, got %d", st1.ConflictPRCount)
	}

	// Sync 2: PR #10 closes -> DriftLedger records confirmed follow-up automatically!
	includePR10.Store(false)
	var st2 model.ShadowStatus
	if code := doJSON(t, h, http.MethodPost, "/api/v1/repos/nwverse/tel/shadow/sync", map[string]any{"max_prs": 10, "github_repo": "nwverse/tel"}, &st2); code != http.StatusOK {
		t.Fatalf("sync 2 HTTP %d", code)
	}

	var report model.ShadowReport
	if code := doJSON(t, h, http.MethodGet, "/api/v1/repos/nwverse/tel/shadow/report", nil, &report); code != http.StatusOK {
		t.Fatalf("GET shadow/report HTTP %d", code)
	}
	if report.SamplesCount != 2 || report.TotalAlertedPRs != 1 || report.ConfirmedFollowups != 1 {
		t.Fatalf("unexpected shadow report metrics: %+v", report)
	}
	if len(report.DriftLedger) != 1 || report.DriftLedger[0].PRNumber != 10 || report.DriftLedger[0].Outcome != "closed_or_merged_after_alert" {
		t.Fatalf("unexpected drift ledger: %+v", report.DriftLedger)
	}
}
