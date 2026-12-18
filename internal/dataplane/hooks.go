package dataplane

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nwverse/graft/internal/wire"
)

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

// RunHookCLI runs inside git-receive-pack and forwards stdin/pkt-line + GIT_QUARANTINE env to Data Plane's hook bridge.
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
	var updates []wire.HookRefUpdate
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 3 {
			updates = append(updates, wire.HookRefUpdate{OldOID: fields[0], NewOID: fields[1], RefName: fields[2]})
		}
	}
	resp, err := postHook(hookURL, token, wire.HookRequest{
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
	var updates []wire.HookRefUpdate
	for _, line := range cmdLines {
		fields := strings.Fields(line)
		if len(fields) == 3 {
			updates = append(updates, wire.HookRefUpdate{OldOID: fields[0], NewOID: fields[1], RefName: fields[2]})
		}
	}
	var pushOpts []string
	if wantPushOpts {
		if rawOpts, err := readPktSection(br); err == nil {
			for _, o := range rawOpts {
				pushOpts = append(pushOpts, strings.TrimRight(o, "\r\n"))
			}
		}
	}

	resp, err := postHook(hookURL, token, wire.HookRequest{
		Kind:        "proc-receive",
		Repo:        repo,
		Actor:       os.Getenv("GRAFT_ACTOR"),
		Updates:     updates,
		PushOptions: pushOpts,
		GitEnv:      collectGitQuarantineEnv(),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[graft] proc-receive error: %v\n", err)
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

func (dp *DataPlane) handleHookBridge(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Graft-Hook-Token") != dp.hookToken {
		http.Error(w, "unauthorized hook bridge", http.StatusForbidden)
		return
	}
	cp := dp.controlPlane()
	if cp == nil {
		http.Error(w, "control plane unavailable", http.StatusBadGateway)
		return
	}
	var req wire.HookRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := cp.HandleHook(r.Context(), req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func postHook(hookURL, token string, payload wire.HookRequest) (wire.HookResponse, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return wire.HookResponse{}, err
	}
	req, err := http.NewRequest(http.MethodPost, hookURL, bytes.NewReader(body))
	if err != nil {
		return wire.HookResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Graft-Hook-Token", token)
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return wire.HookResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return wire.HookResponse{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out wire.HookResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return wire.HookResponse{}, err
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
