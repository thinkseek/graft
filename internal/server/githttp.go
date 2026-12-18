package server

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"

	"github.com/nwverse/graft/internal/store"
)

func (s *Server) handleGitInfoRefs(w http.ResponseWriter, r *http.Request) {
	s.serveGitInfoRefs(w, r, r.URL.Query().Get("view") == "all" || r.Header.Get("X-Graft-View") == "all")
}

func (s *Server) handleGitInfoRefsAll(w http.ResponseWriter, r *http.Request) {
	s.serveGitInfoRefs(w, r, true)
}

func (s *Server) serveGitInfoRefs(w http.ResponseWriter, r *http.Request, showAll bool) {
	owner, repo, ok := splitRepoGit(r.PathValue("owner"), r.PathValue("repo"))
	if !ok {
		http.Error(w, "invalid repository path", http.StatusBadRequest)
		return
	}
	cfg, err := s.Store.GetRepo(owner, repo)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "repository not found", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	service := r.URL.Query().Get("service")
	if service != "git-upload-pack" && service != "git-receive-pack" {
		http.Error(w, "unsupported git service", http.StatusBadRequest)
		return
	}
	subcmd := strings.TrimPrefix(service, "git-")
	gitDir := s.Store.GitDir(owner, repo)
	args := s.gitServiceArgs(subcmd, cfg.HideRefPrefixes, showAll)
	args = append(args, "--stateless-rpc", "--advertise-refs", gitDir)

	cmd := exec.CommandContext(r.Context(), "git", args...)
	cmd.Env = s.gitServiceEnv(r, owner, repo)
	out, err := cmd.Output()
	if err != nil {
		http.Error(w, "git "+subcmd+" failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", fmt.Sprintf("application/x-%s-advertisement", service))
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)

	// Git Smart HTTP v1/v2 requires the "# service=<service>\n" pkt-line preamble before refs.
	preamble := fmt.Sprintf("# service=%s\n", service)
	_, _ = fmt.Fprintf(w, "%04x%s0000", len(preamble)+4, preamble)
	_, _ = w.Write(out)
}

func (s *Server) handleGitRPC(service string, forceAll bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		owner, repo, ok := splitRepoGit(r.PathValue("owner"), r.PathValue("repo"))
		if !ok {
			http.Error(w, "invalid repository path", http.StatusBadRequest)
			return
		}
		cfg, err := s.Store.GetRepo(owner, repo)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				http.Error(w, "repository not found", http.StatusNotFound)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		subcmd := strings.TrimPrefix(service, "git-")
		gitDir := s.Store.GitDir(owner, repo)
		showAll := forceAll || r.URL.Query().Get("view") == "all" || r.Header.Get("X-Graft-View") == "all"
		args := s.gitServiceArgs(subcmd, cfg.HideRefPrefixes, showAll)
		args = append(args, "--stateless-rpc", gitDir)

		var body io.Reader = r.Body
		if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
			gz, err := gzip.NewReader(r.Body)
			if err != nil {
				http.Error(w, "invalid gzip body", http.StatusBadRequest)
				return
			}
			defer gz.Close()
			body = gz
		}

		cmd := exec.CommandContext(r.Context(), "git", args...)
		cmd.Env = s.gitServiceEnv(r, owner, repo)
		cmd.Stdin = body
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := cmd.Start(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", fmt.Sprintf("application/x-%s-result", service))
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, stdout)
		_ = cmd.Wait()
	}
}

func (s *Server) gitServiceArgs(subcmd string, hidePrefixes []string, showAll bool) []string {
	var args []string
	if subcmd == "upload-pack" && !showAll {
		// Virtual Ref View: hide binary artifact/screenshot branches and internal shadow refs by default.
		args = append(args, "-c", "uploadpack.hideRefs=refs/graft/")
		for _, p := range hidePrefixes {
			if p != "" {
				args = append(args, "-c", "uploadpack.hideRefs="+p)
			}
		}
	}
	args = append(args, subcmd)
	return args
}

func (s *Server) gitServiceEnv(r *http.Request, owner, repo string) []string {
	env := append([]string(nil), s.baseEnv()...)
	if gp := r.Header.Get("Git-Protocol"); gp != "" {
		env = append(env, "GIT_PROTOCOL="+gp)
	}
	actor := r.Header.Get("X-Graft-Actor")
	if actor == "" {
		if user, _, ok := r.BasicAuth(); ok && user != "" {
			actor = user
		} else {
			actor = "anonymous"
		}
	}
	env = append(env,
		"GRAFT_HOOK_URL="+s.hookURL(),
		"GRAFT_HOOK_TOKEN="+s.hookToken,
		"GRAFT_REPO="+owner+"/"+repo,
		"GRAFT_ACTOR="+actor,
		"GRAFT_HOOK_DISPATCH=1",
	)
	return env
}

func splitRepoGit(owner, rawRepo string) (string, string, bool) {
	repo := strings.TrimSuffix(rawRepo, ".git")
	if owner == "" || repo == "" {
		return "", "", false
	}
	return owner, repo, true
}
