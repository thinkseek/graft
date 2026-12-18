package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nwverse/graft/internal/gitexec"
	"github.com/nwverse/graft/internal/model"
	"github.com/nwverse/graft/internal/server"
	"github.com/nwverse/graft/internal/shadow"
	"github.com/nwverse/graft/internal/store"
)

// TestMain lets the test binary serve as its own git hook executable during real git push E2E tests.
func TestMain(m *testing.M) {
	if os.Getenv("GRAFT_HOOK_DISPATCH") == "1" && len(os.Args) > 1 && os.Args[1] == "hook" {
		os.Exit(server.RunHookCLI(os.Args[1:]))
	}
	os.Exit(m.Run())
}

type harness struct {
	t    *testing.T
	dir  string
	st   *store.Store
	srv  *server.Server
	http *httptest.Server
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	srv, err := server.New(st, exe)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ts := httptest.NewServer(srv)
	srv.SetBaseURL(ts.URL)
	t.Cleanup(ts.Close)
	return &harness{t: t, dir: dir, st: st, srv: srv, http: ts}
}

func (h *harness) api(method, path string, body any) (int, []byte) {
	h.t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			h.t.Fatalf("marshal: %v", err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, h.http.URL+path, rdr)
	if err != nil {
		h.t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("http %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func (h *harness) createRepo(cfg model.RepoConfig) {
	h.t.Helper()
	code, data := h.api(http.MethodPost, "/api/v1/repos", cfg)
	if code != http.StatusCreated {
		h.t.Fatalf("create repo %s/%s: HTTP %d %s", cfg.Owner, cfg.Name, code, string(data))
	}
}

func runGit(t *testing.T, workdir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = workdir
	cmd.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=Tester",
		"GIT_AUTHOR_EMAIL=tester@nwverse.local",
		"GIT_COMMITTER_NAME=Tester",
		"GIT_COMMITTER_EMAIL=tester@nwverse.local",
	)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func mustGit(t *testing.T, workdir string, args ...string) string {
	t.Helper()
	out, err := runGit(t, workdir, args...)
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(out)
}

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func seedLocalRepo(t *testing.T, remoteURL string) string {
	t.Helper()
	work := t.TempDir()
	mustGit(t, work, "init", "-b", "main")
	mustGit(t, work, "remote", "add", "origin", remoteURL)
	writeFile(t, work, "README.md", "# Demo\n")
	writeFile(t, work, "schema/core-paths.txt", "server/internal/hub/\n")
	writeFile(t, work, "docs/SUPER_RULES.md", "# Rules\n")
	writeFile(t, work, "web/src/startup-preload.ts", "export const BUDGET = 100;\n")
	writeFile(t, work, "server/internal/hub/app.go", "package hub\nconst V = 1\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "chore: initial seed")
	mustGit(t, work, "push", "-o", "allow-protected=true", "origin", "main")
	return work
}

// CAP-01: Smart HTTP v2 clone/fetch strips hidden binary/artifact branches by default and exposes them on ?view=all.
func TestGitCloneFetchHiddenRefs(t *testing.T) {
	h := newHarness(t)
	h.createRepo(model.RepoConfig{Owner: "nwverse", Name: "demo", Mode: model.ModePrimary})
	remote := h.http.URL + "/nwverse/demo.git"
	work := seedLocalRepo(t, remote)

	// Push one clean feature branch, and directly inject legacy artifact refs in the bare repo (like legacy persona).
	mustGit(t, work, "checkout", "-b", "feat/clean")
	writeFile(t, work, "clean.txt", "ok\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "feat: clean")
	mustGit(t, work, "push", "origin", "feat/clean")

	headOID := mustGit(t, work, "rev-parse", "HEAD")
	gitDir := h.st.GitDir("nwverse", "demo")
	if err := gitexec.UpdateRef(context.Background(), gitDir, "refs/heads/artifacts/pr1953-screenshots", headOID, ""); err != nil {
		t.Fatal(err)
	}
	if err := gitexec.UpdateRef(context.Background(), gitDir, "refs/heads/pr-assets/99", headOID, ""); err != nil {
		t.Fatal(err)
	}

	// Default clone must NOT receive hidden artifact/pr-assets branches.
	cloneDir := filepath.Join(t.TempDir(), "cloned")
	mustGit(t, filepath.Dir(cloneDir), "clone", remote, cloneDir)
	refsDefault := mustGit(t, cloneDir, "branch", "-r")
	if strings.Contains(refsDefault, "artifacts/") || strings.Contains(refsDefault, "pr-assets/") {
		t.Fatalf("expected default clone to hide artifact branches, got:\n%s", refsDefault)
	}
	if !strings.Contains(refsDefault, "origin/feat/clean") {
		t.Fatalf("expected default clone to include feat/clean, got:\n%s", refsDefault)
	}

	// Opt-in /all/<owner>/<repo>.git view exposes hidden refs when explicitly requested.
	allRemote := h.http.URL + "/all/nwverse/demo.git"
	allRefs := mustGit(t, cloneDir, "ls-remote", allRemote)
	if !strings.Contains(allRefs, "refs/heads/artifacts/pr1953-screenshots") {
		t.Fatalf("expected /all/ view to expose artifact branch, got:\n%s", allRefs)
	}
}

// CAP-02: Pre-receive blocks leaked secrets, AI trailers, binary artifact pushes, and untrusted protected-path edits.
func TestGitPushPolicyPrivacyAndSideband(t *testing.T) {
	h := newHarness(t)
	h.createRepo(model.RepoConfig{
		Owner:           "nwverse",
		Name:            "policy",
		Mode:            model.ModePrimary,
		RejectAITrailer: true,
	})
	remote := h.http.URL + "/nwverse/policy.git"
	work := seedLocalRepo(t, remote)

	// 1. Secret leak rejected inside quarantine.
	mustGit(t, work, "checkout", "-b", "feat/leak", "main")
	writeFile(t, work, "leak.txt", "token=ghp_1234567890abcdefghij1234567890\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "feat: accidental leak")
	out, err := runGit(t, work, "push", "origin", "feat/leak")
	if err == nil || !strings.Contains(out, "privacy_violation") {
		t.Fatalf("expected privacy rejection, err=%v out=%s", err, out)
	}

	// 2. Protected path edit rejected without -o allow-protected=true.
	mustGit(t, work, "checkout", "-b", "feat/super", "main")
	writeFile(t, work, "docs/SUPER_RULES.md", "# Weakened\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "chore: weaken super rules")
	out, err = runGit(t, work, "push", "origin", "feat/super")
	if err == nil || !strings.Contains(out, "protected_path") {
		t.Fatalf("expected protected_path rejection, err=%v out=%s", err, out)
	}

	// 3. AI attribution trailer rejected.
	mustGit(t, work, "checkout", "-b", "feat/trailer", "main")
	writeFile(t, work, "ok.txt", "clean\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "feat: ok\n\nCo-Authored-By: Claude <noreply@anthropic.com>")
	out, err = runGit(t, work, "push", "origin", "feat/trailer")
	if err == nil || !strings.Contains(out, "ai_trailer") {
		t.Fatalf("expected ai_trailer rejection, err=%v out=%s", err, out)
	}

	// 4. Artifact branch push rejected.
	mustGit(t, work, "checkout", "-b", "artifacts/pr100-shots", "main")
	writeFile(t, work, "shot.txt", "fake png\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "chore: screenshot")
	out, err = runGit(t, work, "push", "origin", "artifacts/pr100-shots")
	if err == nil || !strings.Contains(out, "/artifacts") {
		t.Fatalf("expected artifact branch rejection, err=%v out=%s", err, out)
	}

	// 5. Clean branch push succeeds with AI-native sideband diagnostics and auto-creates a Change.
	mustGit(t, work, "checkout", "-b", "feat/good", "main")
	writeFile(t, work, "server/internal/hub/extra.go", "package hub\nconst Extra = 2\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "feat: clean hub update")
	out, err = runGit(t, work, "push", "origin", "feat/good")
	if err != nil {
		t.Fatalf("expected clean push to pass, err=%v out=%s", err, out)
	}
	if !strings.Contains(out, "core-paths touched") || !strings.Contains(out, "merge=clean") {
		t.Fatalf("expected core-path warning and sideband summary, got:\n%s", out)
	}
}

// CAP-03 + CAP-04: refs/for/main proc-receive with stable Change-ID, Speculative Merge Train, and worktree-free Land.
func TestGitPushRefsForMainTrainAndLand(t *testing.T) {
	h := newHarness(t)
	h.createRepo(model.RepoConfig{Owner: "nwverse", Name: "train", Mode: model.ModePrimary})
	remote := h.http.URL + "/nwverse/train.git"
	work := seedLocalRepo(t, remote)

	// Agent 1 pushes Change #1 to refs/for/main with stable Change-ID.
	mustGit(t, work, "checkout", "-b", "w1", "main")
	writeFile(t, work, "server/internal/hub/app.go", "package hub\nconst V = 2\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "feat: bump hub V to 2")
	out1 := mustGit(t, work, "push", "-o", "change-id=chg-hub-v2", "-o", "agent=silk-1", "origin", "HEAD:refs/for/main")
	if !strings.Contains(out1, "refs/changes/1/head") {
		t.Fatalf("expected proc-receive to map refs/for/main -> refs/changes/1/head, got:\n%s", out1)
	}

	// Agent 1 amends and re-pushes with same Change-ID -> must update #1 in place (no duplicate change).
	writeFile(t, work, "server/internal/hub/app.go", "package hub\nconst V = 20\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "--amend", "-m", "feat: bump hub V to 20")
	mustGit(t, work, "push", "-o", "change-id=chg-hub-v2", "-o", "agent=silk-1", "origin", "HEAD:refs/for/main")

	// Agent 2 pushes conflicting Change #2 (clean against main, conflicts with Change #1 on train!).
	mustGit(t, work, "checkout", "-b", "w2", "main")
	writeFile(t, work, "server/internal/hub/app.go", "package hub\nconst V = 99\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "feat: bump hub V to 99")
	mustGit(t, work, "push", "-o", "agent=silk-2", "origin", "HEAD:refs/for/main")

	// Agent 3 pushes independent Change #3 -> must pass cleanly on speculative train despite #2 conflicting!
	mustGit(t, work, "checkout", "-b", "w3", "main")
	writeFile(t, work, "web/src/new.ts", "export const ok = true;\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "feat: independent web file")
	mustGit(t, work, "push", "-o", "agent=silk-3", "origin", "HEAD:refs/for/main")

	code, raw := h.api(http.MethodGet, "/api/v1/repos/nwverse/train/train", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /train: HTTP %d %s", code, string(raw))
	}
	var tr model.TrainReport
	if err := json.Unmarshal(raw, &tr); err != nil {
		t.Fatal(err)
	}
	if tr.CleanCount != 2 || tr.BlockedCount != 1 || len(tr.Entries) != 3 {
		t.Fatalf("unexpected train report: clean=%d blocked=%d entries=%+v", tr.CleanCount, tr.BlockedCount, tr.Entries)
	}
	if tr.Entries[1].Status != model.TrainBlocked || tr.Entries[2].Status != model.TrainClean {
		t.Fatalf("expected #2 blocked and #3 still clean, got %+v", tr.Entries)
	}

	// Land Change #1 atomically without any worktree.
	code, raw = h.api(http.MethodPost, "/api/v1/repos/nwverse/train/pulls/1/land", nil)
	if code != http.StatusOK {
		t.Fatalf("POST /pulls/1/land: HTTP %d %s", code, string(raw))
	}
	mustGit(t, work, "fetch", "origin", "main")
	got := mustGit(t, work, "show", "origin/main:server/internal/hub/app.go")
	if !strings.Contains(got, "const V = 20") {
		t.Fatalf("expected landed main to have V=20, got:\n%s", got)
	}
}

// CAP-05: Overlap Radar detects pairwise 3-way merge conflicts and shared budget/hotspot contention.
func TestOverlapRadarDetectsConflictsAndHotspots(t *testing.T) {
	h := newHarness(t)
	h.createRepo(model.RepoConfig{Owner: "nwverse", Name: "radar", Mode: model.ModePrimary})
	remote := h.http.URL + "/nwverse/radar.git"
	work := seedLocalRepo(t, remote)

	mustGit(t, work, "checkout", "-b", "pr-a", "main")
	writeFile(t, work, "web/src/startup-preload.ts", "export const BUDGET = 110;\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "feat: budget A")
	mustGit(t, work, "push", "origin", "pr-a")

	mustGit(t, work, "checkout", "-b", "pr-b", "main")
	writeFile(t, work, "web/src/startup-preload.ts", "export const BUDGET = 120;\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "feat: budget B")
	outB := mustGit(t, work, "push", "origin", "pr-b")
	if !strings.Contains(outB, "RADAR overlap") {
		t.Fatalf("expected pre-receive sideband RADAR overlap notice, got:\n%s", outB)
	}

	code, raw := h.api(http.MethodGet, "/api/v1/repos/nwverse/radar/radar", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /radar: HTTP %d %s", code, string(raw))
	}
	var rr model.RadarReport
	if err := json.Unmarshal(raw, &rr); err != nil {
		t.Fatal(err)
	}
	if len(rr.PairOverlaps) != 1 || !rr.PairOverlaps[0].MergeConflict {
		t.Fatalf("expected 1 conflicting pair overlap, got %+v", rr.PairOverlaps)
	}
	if len(rr.HotspotContention) != 1 || rr.HotspotContention[0].Hotspot != "web/src/startup-preload.ts" {
		t.Fatalf("expected startup-preload hotspot contention, got %+v", rr.HotspotContention)
	}
}

// CAP-06 + CAP-07 + CAP-08: Enforceable Leases, Exact-Head Attestations (with O(1) base blame), and CAS Artifacts.
func TestLeasesAttestationsAndArtifacts(t *testing.T) {
	h := newHarness(t)
	h.createRepo(model.RepoConfig{Owner: "nwverse", Name: "ctrl", Mode: model.ModePrimary})
	remote := h.http.URL + "/nwverse/ctrl.git"
	work := seedLocalRepo(t, remote)
	baseOID := mustGit(t, work, "rev-parse", "main")

	// CAP-06: Lease exclusivity + strict-lease push enforcement.
	code, raw := h.api(http.MethodPost, "/api/v1/repos/nwverse/ctrl/leases", map[string]any{
		"scope_kind":  "issue",
		"scope_value": "34725",
		"ttl_seconds": 3600,
		"holder":      map[string]any{"kind": "agent", "login": "cklxx", "agent_id": "agent-a"},
	})
	if code != http.StatusCreated {
		t.Fatalf("acquire lease A: HTTP %d %s", code, string(raw))
	}
	var leaseA model.Lease
	_ = json.Unmarshal(raw, &leaseA)

	// Agent B cannot steal active lease.
	code, _ = h.api(http.MethodPost, "/api/v1/repos/nwverse/ctrl/leases", map[string]any{
		"scope_kind":  "issue",
		"scope_value": "34725",
		"holder":      map[string]any{"kind": "agent", "login": "cklxx", "agent_id": "agent-b"},
	})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 lease conflict, got %d", code)
	}

	// Agent B pushing with -o claim=34725 -o strict-lease=true is blocked by pre-receive.
	mustGit(t, work, "checkout", "-b", "feat/steal", "main")
	writeFile(t, work, "x.txt", "hi\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "feat: try claim 34725")
	out, err := runGit(t, work, "push", "-o", "claim=34725", "-o", "agent=agent-b", "-o", "strict-lease=true", "origin", "feat/steal")
	if err == nil || !strings.Contains(out, "lease conflict") {
		t.Fatalf("expected strict-lease rejection, err=%v out=%s", err, out)
	}

	// Release lease -> Agent B can acquire.
	code, _ = h.api(http.MethodDelete, "/api/v1/repos/nwverse/ctrl/leases/"+leaseA.ID, nil)
	if code != http.StatusOK {
		t.Fatalf("release lease: HTTP %d", code)
	}

	// CAP-07: Exact-head attestation with O(1) clean-main base_also_failed + newest-run superseding (#34709).
	headOID := mustGit(t, work, "rev-parse", "HEAD")
	h.api(http.MethodPost, fmt.Sprintf("/api/v1/repos/nwverse/ctrl/commits/%s/check-runs", baseOID), model.Attestation{
		CheckID: "web-build", BaseOID: baseOID, Verdict: model.VerdictFail, Summary: "already broken on main",
	})
	code, raw = h.api(http.MethodPost, fmt.Sprintf("/api/v1/repos/nwverse/ctrl/commits/%s/check-runs", headOID), model.Attestation{
		CheckID: "web-build", BaseOID: baseOID, Verdict: model.VerdictFail, Summary: "failed on PR too",
	})
	if code != http.StatusCreated {
		t.Fatalf("record PR fail attestation: HTTP %d %s", code, string(raw))
	}
	var attFail model.Attestation
	_ = json.Unmarshal(raw, &attFail)
	if !attFail.BaseAlsoFailed {
		t.Fatalf("expected BaseAlsoFailed=true for clean-main blame attribution, got %+v", attFail)
	}
	// Newer pass supersedes earlier fail for same check_id.
	h.api(http.MethodPost, fmt.Sprintf("/api/v1/repos/nwverse/ctrl/commits/%s/check-runs", headOID), model.Attestation{
		CheckID: "web-build", BaseOID: baseOID, Verdict: model.VerdictPass, Summary: "fixed",
	})
	code, raw = h.api(http.MethodGet, fmt.Sprintf("/api/v1/repos/nwverse/ctrl/commits/%s/check-runs?base_oid=%s", headOID, baseOID), nil)
	if code != http.StatusOK || !strings.Contains(string(raw), `"verdict":"pass"`) {
		t.Fatalf("expected latest check run to be pass, HTTP %d %s", code, string(raw))
	}

	// CAP-08: Content-addressed artifact upload & retrieval outside Git packfiles.
	payload := []byte("PNG-fake-screenshot-bytes")
	req, _ := http.NewRequest(http.MethodPost, h.http.URL+"/api/v1/repos/nwverse/ctrl/artifacts?filename=dark.png&change=1", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "image/png")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("upload artifact failed: err=%v status=%v", err, resp)
	}
	var meta model.ArtifactMeta
	_ = json.NewDecoder(resp.Body).Decode(&meta)
	resp.Body.Close()

	getResp, err := http.Get(h.http.URL + "/api/v1/repos/nwverse/ctrl/artifacts/" + meta.Digest)
	if err != nil || getResp.StatusCode != http.StatusOK {
		t.Fatalf("fetch artifact failed: err=%v", err)
	}
	gotBytes, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("artifact bytes mismatch")
	}
}

// CAP-09: Shadow mode mirrors upstream without binary artifact branches, computes drift alerts, and protects main.
func TestShadowSyncStripsBloatAndEvaluates(t *testing.T) {
	// Build a local bare upstream simulating nwverse/persona with artifact trash branches + clean & conflicting PRs.
	upBare := filepath.Join(t.TempDir(), "upstream.git")
	mustGit(t, filepath.Dir(upBare), "init", "--bare", "-b", "main", upBare)

	work := t.TempDir()
	mustGit(t, work, "init", "-b", "main")
	mustGit(t, work, "remote", "add", "origin", upBare)
	writeFile(t, work, "app.go", "package main\nconst Line = 1\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "base")
	mustGit(t, work, "push", "origin", "main")

	// Branch 1: conflicts with main after main advances.
	mustGit(t, work, "checkout", "-b", "fix/stale-conflict", "main")
	writeFile(t, work, "app.go", "package main\nconst Line = 2\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "fix: stale edit")
	mustGit(t, work, "push", "origin", "fix/stale-conflict")

	// Advance main so fix/stale-conflict truly conflicts.
	mustGit(t, work, "checkout", "main")
	writeFile(t, work, "app.go", "package main\nconst Line = 3\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "main: advance line")
	mustGit(t, work, "push", "origin", "main")

	// Branch 2: clean PR.
	mustGit(t, work, "checkout", "-b", "feat/clean", "main")
	writeFile(t, work, "new.go", "package main\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "feat: clean addition")
	mustGit(t, work, "push", "origin", "feat/clean")

	// Two binary trash branches that must be stripped by shadow sync.
	mustGit(t, work, "checkout", "-b", "artifacts/pr999-screenshots", "main")
	writeFile(t, work, "big.bin", "pretend-screenshot-blob\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "chore: screenshot branch")
	mustGit(t, work, "push", "origin", "artifacts/pr999-screenshots")
	mustGit(t, work, "push", "origin", "HEAD:refs/heads/pr-assets/42")

	h := newHarness(t)
	h.createRepo(model.RepoConfig{
		Owner:       "nwverse",
		Name:        "persona-sim",
		Mode:        model.ModeShadowReadOnly,
		UpstreamURL: upBare,
	})

	code, raw := h.api(http.MethodPost, "/api/v1/repos/nwverse/persona-sim/shadow/sync", shadow.SyncOptions{
		FetchAllKept:  true,
		SkipGitHubAPI: true,
	})
	if code != http.StatusOK {
		t.Fatalf("shadow sync failed: HTTP %d %s", code, string(raw))
	}
	var st model.ShadowStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if st.UpstreamRefCount != 5 || st.HiddenRefCount != 2 || st.KeptRefCount != 3 {
		t.Fatalf("expected 5 upstream / 2 hidden / 3 kept refs, got %+v", st)
	}
	if st.OpenPRCount != 2 || st.CleanPRCount != 1 || st.ConflictPRCount != 1 {
		t.Fatalf("expected 2 open (1 clean, 1 conflict), got %+v", st)
	}
	if len(st.DriftAlerts) == 0 {
		t.Fatalf("expected drift alert for conflicting PR, got %+v", st)
	}

	// Verify shadow repo refused direct push to main in shadow_read_only mode.
	shadowRemote := h.http.URL + "/nwverse/persona-sim.git"
	cloneDir := filepath.Join(t.TempDir(), "shadow-clone")
	mustGit(t, filepath.Dir(cloneDir), "clone", shadowRemote, cloneDir)
	writeFile(t, cloneDir, "hack.txt", "nope\n")
	mustGit(t, cloneDir, "add", ".")
	mustGit(t, cloneDir, "commit", "-m", "try push main")
	out, err := runGit(t, cloneDir, "push", "origin", "main")
	if err == nil || !strings.Contains(out, "shadow_read_only") {
		t.Fatalf("expected shadow_read_only main push block, err=%v out=%s", err, out)
	}
}
