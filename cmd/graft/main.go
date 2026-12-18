package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "repo":
		cmdRepo(os.Args[2:])
	case "shadow":
		cmdShadow(os.Args[2:])
	case "radar":
		cmdSimpleGet("/radar", os.Args[2:])
	case "train":
		cmdSimpleGet("/train", os.Args[2:])
	case "pulls":
		cmdSimpleGet("/pulls", os.Args[2:])
	case "lease":
		cmdLease(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `graft — AI-native Git-compatible code platform CLI

Commands:
  graft repo create   --server URL --repo owner/name [--mode primary|shadow_read_only] [--upstream URL] [--reject-ai-trailer]
  graft shadow sync   --server URL --repo owner/name [--upstream URL] [--depth 50] [--max-prs 25] [--fetch-all-kept]
  graft shadow status --server URL --repo owner/name
  graft radar         --server URL --repo owner/name
  graft train         --server URL --repo owner/name
  graft pulls         --server URL --repo owner/name
  graft lease acquire --server URL --repo owner/name --kind issue|path_prefix --value SCOPE --login USER [--agent ID] [--ttl 7200]
  graft lease list    --server URL --repo owner/name`)
}

func cmdRepo(args []string) {
	if len(args) == 0 || args[0] != "create" {
		usage()
		os.Exit(2)
	}
	fs := flag.NewFlagSet("repo create", flag.ExitOnError)
	srv := fs.String("server", "http://127.0.0.1:8420", "graftd base URL")
	repo := fs.String("repo", "", "owner/name")
	mode := fs.String("mode", "", "primary|shadow_read_only|shadow_write_through")
	upstream := fs.String("upstream", "", "upstream git URL")
	branch := fs.String("branch", "main", "default branch")
	rejectAI := fs.Bool("reject-ai-trailer", true, "reject AI attribution trailers")
	_ = fs.Parse(args[1:])

	owner, name := mustSplitRepo(*repo)
	body := map[string]any{
		"owner":             owner,
		"name":              name,
		"default_branch":    *branch,
		"mode":              *mode,
		"upstream_url":      *upstream,
		"reject_ai_trailer": *rejectAI,
	}
	mustPrintJSON(doJSON(http.MethodPost, strings.TrimRight(*srv, "/")+"/api/v1/repos", body))
}

func cmdShadow(args []string) {
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}
	switch args[0] {
	case "sync":
		fs := flag.NewFlagSet("shadow sync", flag.ExitOnError)
		srv := fs.String("server", "http://127.0.0.1:8420", "graftd base URL")
		repo := fs.String("repo", "", "owner/name")
		upstream := fs.String("upstream", "", "optional upstream URL (auto-creates shadow repo if missing)")
		depth := fs.Int("depth", 50, "shallow fetch depth (0 = full history)")
		maxPRs := fs.Int("max-prs", 25, "max open PRs to shadow-evaluate")
		fetchAll := fs.Bool("fetch-all-kept", false, "also fetch all non-hidden branches")
		_ = fs.Parse(args[1:])

		owner, name := mustSplitRepo(*repo)
		base := strings.TrimRight(*srv, "/")
		if *upstream != "" {
			// Best-effort create shadow repo if not registered yet.
			_, _, _ = rawJSON(http.MethodPost, base+"/api/v1/repos", map[string]any{
				"owner":             owner,
				"name":              name,
				"mode":              "shadow_read_only",
				"upstream_url":      *upstream,
				"reject_ai_trailer": true,
			})
		}
		out := doJSON(http.MethodPost, fmt.Sprintf("%s/api/v1/repos/%s/%s/shadow/sync", base, owner, name), map[string]any{
			"shallow_depth":  *depth,
			"max_prs":        *maxPRs,
			"fetch_all_kept": *fetchAll,
		})
		mustPrintJSON(out)
	case "status":
		cmdSimpleGet("/shadow/status", args[1:])
	default:
		usage()
		os.Exit(2)
	}
}

func cmdLease(args []string) {
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}
	switch args[0] {
	case "list":
		cmdSimpleGet("/leases", args[1:])
	case "acquire":
		fs := flag.NewFlagSet("lease acquire", flag.ExitOnError)
		srv := fs.String("server", "http://127.0.0.1:8420", "graftd base URL")
		repo := fs.String("repo", "", "owner/name")
		kind := fs.String("kind", "issue", "issue|path_prefix")
		value := fs.String("value", "", "issue number or path prefix")
		login := fs.String("login", "", "owner login")
		agent := fs.String("agent", "", "agent id")
		machine := fs.String("machine", "", "machine id")
		ttl := fs.Int("ttl", 7200, "TTL seconds")
		_ = fs.Parse(args[1:])

		owner, name := mustSplitRepo(*repo)
		holderKind := "human"
		if *agent != "" {
			holderKind = "agent"
		}
		out := doJSON(http.MethodPost, fmt.Sprintf("%s/api/v1/repos/%s/%s/leases", strings.TrimRight(*srv, "/"), owner, name), map[string]any{
			"scope_kind":  *kind,
			"scope_value": *value,
			"ttl_seconds": *ttl,
			"holder": map[string]any{
				"kind":       holderKind,
				"login":      *login,
				"agent_id":   *agent,
				"machine_id": *machine,
			},
		})
		mustPrintJSON(out)
	default:
		usage()
		os.Exit(2)
	}
}

func cmdSimpleGet(suffix string, args []string) {
	fs := flag.NewFlagSet(suffix, flag.ExitOnError)
	srv := fs.String("server", "http://127.0.0.1:8420", "graftd base URL")
	repo := fs.String("repo", "", "owner/name")
	_ = fs.Parse(args)
	owner, name := mustSplitRepo(*repo)
	url := fmt.Sprintf("%s/api/v1/repos/%s/%s%s", strings.TrimRight(*srv, "/"), owner, name, suffix)
	mustPrintJSON(doJSON(http.MethodGet, url, nil))
}

func mustSplitRepo(r string) (string, string) {
	owner, name, ok := strings.Cut(r, "/")
	if !ok || owner == "" || name == "" {
		fmt.Fprintf(os.Stderr, "invalid --repo %q (expected owner/name)\n", r)
		os.Exit(2)
	}
	return owner, name
}

func rawJSON(method, url string, payload any) (int, []byte, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return 0, nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp.StatusCode, data, err
}

func doJSON(method, url string, payload any) []byte {
	code, data, err := rawJSON(method, url, payload)
	if err != nil {
		fmt.Fprintf(os.Stderr, "request failed: %v\n", err)
		os.Exit(1)
	}
	if code >= 400 {
		fmt.Fprintf(os.Stderr, "HTTP %d: %s\n", code, strings.TrimSpace(string(data)))
		os.Exit(1)
	}
	return data
}

func mustPrintJSON(raw []byte) {
	var buf bytes.Buffer
	if json.Indent(&buf, raw, "", "  ") == nil {
		fmt.Println(buf.String())
		return
	}
	fmt.Println(string(raw))
}
