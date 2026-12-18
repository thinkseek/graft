package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nwverse/graft/internal/gitexec"
	"github.com/nwverse/graft/internal/model"
	"github.com/nwverse/graft/internal/policy"
)

type HookRefUpdate struct {
	OldOID  string `json:"old_oid"`
	NewOID  string `json:"new_oid"`
	RefName string `json:"ref_name"`
}

type HookRequest struct {
	Kind        string          `json:"kind"`
	Repo        string          `json:"repo"`
	Actor       string          `json:"actor"`
	Updates     []HookRefUpdate `json:"updates"`
	PushOptions []string        `json:"push_options,omitempty"`
	GitEnv      []string        `json:"git_env,omitempty"`
}

type HookRefResult struct {
	RefName   string `json:"ref_name"`
	OK        bool   `json:"ok"`
	ActualRef string `json:"actual_ref,omitempty"`
	NewOID    string `json:"new_oid,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

type HookResponse struct {
	Allowed  bool            `json:"allowed"`
	Messages []string        `json:"messages,omitempty"`
	Results  []HookRefResult `json:"results,omitempty"`
}

// InstallHooks writes thin POSIX wrappers for pre-receive, proc-receive, and post-receive into hooksDir.
func InstallHooks(hooksDir, hookBinary string) error {
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		return err
	}
	for _, kind := range []string{"pre-receive", "proc-receive", "post-receive"} {
		script := fmt.Sprintf("#!/bin/sh\nexec %q hook %s\n", hookBinary, kind)
		p := filepath.Join(hooksDir, kind)
		if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
			return err
		}
	}
	return nil
}

// RunHookCLI executes inside git-receive-pack and bridges stdin/pkt-line + GIT_QUARANTINE env to graftd over loopback HTTP.
func RunHookCLI(args []string) int {
	if len(args) < 2 || args[0] != "hook" {
		fmt.Fprintln(os.Stderr, "usage: graftd hook <pre-receive|proc-receive|post-receive>")
		return 2
	}
	kind := args[1]
	hookURL := os.Getenv("GRAFT_HOOK_URL")
	token := os.Getenv("GRAFT_HOOK_TOKEN")
	repo := os.Getenv("GRAFT_REPO")
	if hookURL == "" || repo == "" {
		// Direct local non-server push: allow transparently.
		return 0
	}

	switch kind {
	case "pre-receive", "post-receive":
		return runLineHook(kind, hookURL, token, repo)
	case "proc-receive":
		return runProcReceiveHook(hookURL, token, repo)
	default:
		fmt.Fprintf(os.Stderr, "[graft] unknown hook kind: %s\n", kind)
		return 2
	}
}

func runLineHook(kind, hookURL, token, repo string) int {
	var updates []HookRefUpdate
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 3 {
			updates = append(updates, HookRefUpdate{OldOID: fields[0], NewOID: fields[1], RefName: fields[2]})
		}
	}
	resp, err := postHook(hookURL, token, HookRequest{
		Kind:        kind,
		Repo:        repo,
		Actor:       os.Getenv("GRAFT_ACTOR"),
		Updates:     updates,
		PushOptions: readEnvPushOptions(),
		GitEnv:      collectGitQuarantineEnv(),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[graft] hook error: %v\n", err)
		return 1
	}
	for _, m := range resp.Messages {
		fmt.Fprintln(os.Stderr, m)
	}
	if !resp.Allowed {
		return 1
	}
	return 0
}

// runProcReceiveHook implements Git 2.29+ pkt-line proc-receive for virtual push refs (refs/for/<target>).
func runProcReceiveHook(hookURL, token, repo string) int {
	br := bufio.NewReader(os.Stdin)
	verLines, err := readPktSection(br)
	if err != nil || len(verLines) == 0 {
		fmt.Fprintf(os.Stderr, "[graft] proc-receive version read failed: %v\n", err)
		return 1
	}
	wantPushOpts := strings.Contains(verLines[0], "push-options")
	if wantPushOpts {
		_ = writePktLine(os.Stdout, "version=1\x00push-options\n")
	} else {
		_ = writePktLine(os.Stdout, "version=1\n")
	}
	_, _ = io.WriteString(os.Stdout, "0000")

	cmdLines, err := readPktSection(br)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[graft] proc-receive command read failed: %v\n", err)
		return 1
	}
	var updates []HookRefUpdate
	for _, line := range cmdLines {
		fields := strings.Fields(line)
		if len(fields) == 3 {
			updates = append(updates, HookRefUpdate{OldOID: fields[0], NewOID: fields[1], RefName: fields[2]})
		}
	}
	var pushOpts []string
	if wantPushOpts {
		rawOpts, err := readPktSection(br)
		if err == nil {
			for _, o := range rawOpts {
				pushOpts = append(pushOpts, strings.TrimRight(o, "\r\n"))
			}
		}
	}

	resp, err := postHook(hookURL, token, HookRequest{
		Kind:        "proc-receive",
		Repo:        repo,
		Actor:       os.Getenv("GRAFT_ACTOR"),
		Updates:     updates,
		PushOptions: pushOpts,
		GitEnv:      collectGitQuarantineEnv(),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[graft] proc-receive server error: %v\n", err)
		for _, u := range updates {
			_ = writePktLine(os.Stdout, fmt.Sprintf("ng %s internal hook error\n", u.RefName))
		}
		_, _ = io.WriteString(os.Stdout, "0000")
		return 0
	}
	for _, m := range resp.Messages {
		fmt.Fprintln(os.Stderr, m)
	}
	for _, r := range resp.Results {
		if r.OK {
			_ = writePktLine(os.Stdout, fmt.Sprintf("ok %s\n", r.RefName))
			if r.ActualRef != "" {
				_ = writePktLine(os.Stdout, fmt.Sprintf("option refname %s\n", r.ActualRef))
			}
			if r.NewOID != "" {
				_ = writePktLine(os.Stdout, fmt.Sprintf("option new-oid %s\n", r.NewOID))
			}
		} else {
			reason := r.Reason
			if reason == "" {
				reason = "rejected by graft policy"
			}
			_ = writePktLine(os.Stdout, fmt.Sprintf("ng %s %s\n", r.RefName, reason))
		}
	}
	_, _ = io.WriteString(os.Stdout, "0000")
	return 0
}

func (s *Server) handleInternalHook(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Graft-Hook-Token") != s.hookToken {
		http.Error(w, "unauthorized hook callback", http.StatusForbidden)
		return
	}
	var req HookRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	owner, name, ok := strings.Cut(req.Repo, "/")
	if !ok {
		http.Error(w, "invalid repo", http.StatusBadRequest)
		return
	}

	var resp HookResponse
	switch req.Kind {
	case "pre-receive":
		resp = s.evalPreReceive(r.Context(), owner, name, req)
	case "proc-receive":
		resp = s.evalProcReceive(r.Context(), owner, name, req)
	case "post-receive":
		resp = s.evalPostReceive(r.Context(), owner, name, req)
	default:
		http.Error(w, "unknown hook kind", http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) evalPreReceive(ctx context.Context, owner, name string, req HookRequest) HookResponse {
	cfg, err := s.Store.GetRepo(owner, name)
	if err != nil {
		return HookResponse{Allowed: false, Messages: []string{"[graft] repository not found"}}
	}
	gitDir := s.Store.GitDir(owner, name)
	opts := parsePushOptions(req.PushOptions)
	principal := principalFromHook(req.Actor, opts)
	allowProtected := opts["allow-protected"] == "true"
	baseOID, _, _ := gitexec.ResolveRef(ctx, gitDir, req.GitEnv, "refs/heads/"+cfg.DefaultBranch)
	tp := policy.LoadFromBase(ctx, gitDir, req.GitEnv, cfg, baseOID)

	var msgs []string
	for _, u := range req.Updates {
		// Reject pushing binary screenshot/artifact branches into the Git DAG (use /artifacts CAS instead).
		for _, pref := range cfg.HideRefPrefixes {
			if pref != "" && strings.HasPrefix(u.RefName, pref) {
				return HookResponse{
					Allowed: false,
					Messages: []string{
						fmt.Sprintf("[graft] REJECT %s: binary/artifact branches are blocked; upload via POST /api/v1/repos/%s/artifacts instead", u.RefName, cfg.FullName()),
					},
				}
			}
		}
		if cfg.Mode == model.ModeShadowReadOnly && u.RefName == "refs/heads/"+cfg.DefaultBranch {
			return HookResponse{
				Allowed: false,
				Messages: []string{
					fmt.Sprintf("[graft] REJECT %s: repo is in shadow_read_only mode; push to a feature branch or refs/for/%s", u.RefName, cfg.DefaultBranch),
				},
			}
		}
		if u.NewOID == gitexec.ZeroOID {
			continue // Branch deletion.
		}
		diffBase := baseOID
		if baseOID != "" {
			if mb, ok, _ := gitexec.MergeBase(ctx, gitDir, req.GitEnv, baseOID, u.NewOID); ok && mb != "" {
				diffBase = mb
			}
		}
		ds, _ := gitexec.DiffPaths(ctx, gitDir, req.GitEnv, diffBase, u.NewOID)
		verdict := policy.CheckPush(ctx, gitDir, req.GitEnv, tp, diffBase, u.NewOID, ds.All, allowProtected)
		if verdict.Kind == model.PolicyReject {
			return HookResponse{
				Allowed: false,
				Messages: []string{
					fmt.Sprintf("[graft] REJECT (%s / %s): %s", verdict.Code, verdict.RuleID, verdict.Summary),
				},
			}
		}
		for _, w := range verdict.Warnings {
			msgs = append(msgs, "[graft] WARN: "+w)
		}
		// Enforceable lease contention check.
		conflicts, _ := s.Store.CheckLeaseContention(owner, name, opts["claim"], ds.All, principal)
		for _, l := range conflicts {
			if opts["strict-lease"] == "true" {
				return HookResponse{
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
		// Real-time overlap preview against active open changes before push completes.
		if active, err := s.Store.ListChanges(owner, name, ""); err == nil {
			pushed := make(map[string]bool, len(ds.All))
			for _, p := range ds.All {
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
	return HookResponse{Allowed: true, Messages: msgs}
}

func (s *Server) evalProcReceive(ctx context.Context, owner, name string, req HookRequest) HookResponse {
	cfg, err := s.Store.GetRepo(owner, name)
	if err != nil {
		return HookResponse{Allowed: false}
	}
	gitDir := s.Store.GitDir(owner, name)
	opts := parsePushOptions(req.PushOptions)
	principal := principalFromHook(req.Actor, opts)

	var msgs []string
	var results []HookRefResult
	for _, u := range req.Updates {
		target, ok := strings.CutPrefix(u.RefName, "refs/for/")
		if !ok || target == "" {
			results = append(results, HookRefResult{RefName: u.RefName, OK: false, Reason: "unsupported virtual ref"})
			continue
		}
		meta, err := gitexec.CommitInfo(ctx, gitDir, nil, u.NewOID)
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
		c, _, err = s.Engine.EvaluateChange(ctx, owner, name, nil, c)
		if err != nil {
			results = append(results, HookRefResult{RefName: u.RefName, OK: false, Reason: err.Error()})
			continue
		}
		saved, err := s.Store.UpsertChange(owner, name, c)
		if err != nil {
			results = append(results, HookRefResult{RefName: u.RefName, OK: false, Reason: err.Error()})
			continue
		}
		actualRef := fmt.Sprintf("refs/changes/%d/head", saved.Number)
		saved.SourceRef = actualRef
		saved, _ = s.Store.UpsertChange(owner, name, saved)
		if err := gitexec.UpdateRef(ctx, gitDir, actualRef, u.NewOID, ""); err != nil {
			results = append(results, HookRefResult{RefName: u.RefName, OK: false, Reason: err.Error()})
			continue
		}
		train, _ := s.Engine.SimulateTrain(ctx, owner, name)
		trainInfo := "unscheduled"
		for _, entry := range train.Entries {
			if entry.ChangeNumber == saved.Number {
				trainInfo = fmt.Sprintf("status=%s pos=%d", entry.Status, entry.Position)
				saved.TrainPosition = entry.Position
				saved.SpeculativeTreeOID = entry.CumulativeTreeOID
				_, _ = s.Store.UpsertChange(owner, name, saved)
				break
			}
		}
		msgs = append(msgs, fmt.Sprintf("[graft] queued #%d (%s) -> %s | merge=%s | train=(%s) | modules=%v",
			saved.Number, saved.ChangeID, actualRef, saved.Mergeability.Kind, trainInfo, saved.BlastModules))
		results = append(results, HookRefResult{
			RefName:   u.RefName,
			OK:        true,
			ActualRef: actualRef,
			NewOID:    u.NewOID,
		})
	}
	_ = cfg
	return HookResponse{Allowed: true, Messages: msgs, Results: results}
}

func (s *Server) evalPostReceive(ctx context.Context, owner, name string, req HookRequest) HookResponse {
	cfg, err := s.Store.GetRepo(owner, name)
	if err != nil {
		return HookResponse{Allowed: true}
	}
	gitDir := s.Store.GitDir(owner, name)
	opts := parsePushOptions(req.PushOptions)
	principal := principalFromHook(req.Actor, opts)

	var msgs []string
	for _, u := range req.Updates {
		if u.NewOID == gitexec.ZeroOID || u.RefName == "refs/heads/"+cfg.DefaultBranch {
			continue
		}
		if !strings.HasPrefix(u.RefName, "refs/heads/") {
			continue
		}
		meta, err := gitexec.CommitInfo(ctx, gitDir, nil, u.NewOID)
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
		c, _, err = s.Engine.EvaluateChange(ctx, owner, name, nil, c)
		if err != nil {
			continue
		}
		saved, err := s.Store.UpsertChange(owner, name, c)
		if err != nil {
			continue
		}
		msgs = append(msgs, fmt.Sprintf("[graft] change #%d (%s) synced | merge=%s | files=%d | modules=%v",
			saved.Number, saved.ChangeID, saved.Mergeability.Kind, len(saved.TouchedPaths), saved.BlastModules))
	}
	return HookResponse{Allowed: true, Messages: msgs}
}

func postHook(hookURL, token string, payload HookRequest) (HookResponse, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return HookResponse{}, err
	}
	req, err := http.NewRequest(http.MethodPost, hookURL, bytes.NewReader(body))
	if err != nil {
		return HookResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Graft-Hook-Token", token)
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return HookResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return HookResponse{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out HookResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return HookResponse{}, err
	}
	return out, nil
}

func readEnvPushOptions() []string {
	n, _ := strconv.Atoi(os.Getenv("GIT_PUSH_OPTION_COUNT"))
	if n <= 0 {
		return nil
	}
	opts := make([]string, 0, n)
	for i := 0; i < n; i++ {
		opts = append(opts, os.Getenv(fmt.Sprintf("GIT_PUSH_OPTION_%d", i)))
	}
	return opts
}

func collectGitQuarantineEnv() []string {
	var env []string
	for _, k := range []string{"GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_QUARANTINE_PATH"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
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
			Kind:      model.PrincipalAgent,
			Login:     actor,
			AgentID:   opts["agent"],
			MachineID: opts["machine"],
			SessionID: opts["session"],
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

func readPktSection(r *bufio.Reader) ([]string, error) {
	var lines []string
	for {
		lenBuf := make([]byte, 4)
		if _, err := io.ReadFull(r, lenBuf); err != nil {
			return nil, err
		}
		n, err := strconv.ParseInt(string(lenBuf), 16, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid pkt-line header %q: %w", string(lenBuf), err)
		}
		if n == 0 {
			return lines, nil
		}
		if n < 4 {
			return nil, fmt.Errorf("invalid pkt-line length %d", n)
		}
		payload := make([]byte, n-4)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
		lines = append(lines, string(payload))
	}
}

func writePktLine(w io.Writer, s string) error {
	_, err := fmt.Fprintf(w, "%04x%s", len(s)+4, s)
	return err
}
