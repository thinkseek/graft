package dataplane

import (
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"

	"github.com/nwverse/graft/internal/wire"
)

func (dp *DataPlane) handleGitInfoRefs(forceAll bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		owner, repo, ok := splitRepoGit(r.PathValue("owner"), r.PathValue("repo"))
		if !ok {
			http.Error(w, "invalid repository path", http.StatusBadRequest)
			return
		}
		service := r.URL.Query().Get("service")
		if service != "git-upload-pack" && service != "git-receive-pack" {
			http.Error(w, "unsupported git service", http.StatusBadRequest)
			return
		}
		view := "default"
		if forceAll || r.URL.Query().Get("view") == "all" || r.Header.Get("X-Graft-View") == "all" {
			view = "all"
		}
		actor := actorFromRequest(r)
		auth, err := dp.authorize(r, owner, repo, service, actor, view)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		if !auth.Allowed {
			http.Error(w, auth.Reason, http.StatusNotFound)
			return
		}

		subcmd := strings.TrimPrefix(service, "git-")
		gitDir := dp.GitDir(owner, repo)
		args := dp.gitServiceArgs(subcmd, auth.HideRefPrefixes, auth.BundleURI, view == "all")
		args = append(args, "--stateless-rpc", "--advertise-refs", gitDir)

		cmd := exec.CommandContext(r.Context(), "git", args...)
		cmd.Env = dp.gitServiceEnv(r, owner, repo, actor)
		out, err := cmd.Output()
		if err != nil {
			http.Error(w, "git "+subcmd+" failed: "+err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", fmt.Sprintf("application/x-%s-advertisement", service))
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)

		preamble := fmt.Sprintf("# service=%s\n", service)
		_, _ = fmt.Fprintf(w, "%04x%s0000", len(preamble)+4, preamble)
		_, _ = w.Write(out)
	}
}

func (dp *DataPlane) handleGitRPC(service string, forceAll bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		owner, repo, ok := splitRepoGit(r.PathValue("owner"), r.PathValue("repo"))
		if !ok {
			http.Error(w, "invalid repository path", http.StatusBadRequest)
			return
		}
		view := "default"
		if forceAll || r.URL.Query().Get("view") == "all" || r.Header.Get("X-Graft-View") == "all" {
			view = "all"
		}
		actor := actorFromRequest(r)
		auth, err := dp.authorize(r, owner, repo, service, actor, view)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		if !auth.Allowed {
			http.Error(w, auth.Reason, http.StatusNotFound)
			return
		}

		subcmd := strings.TrimPrefix(service, "git-")
		gitDir := dp.GitDir(owner, repo)
		args := dp.gitServiceArgs(subcmd, auth.HideRefPrefixes, auth.BundleURI, view == "all")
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
		cmd.Env = dp.gitServiceEnv(r, owner, repo, actor)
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

func (dp *DataPlane) authorize(r *http.Request, owner, repo, service, actor, view string) (wire.AuthorizeGitResponse, error) {
	cp := dp.controlPlane()
	if cp == nil {
		return wire.AuthorizeGitResponse{}, fmt.Errorf("data plane has no control plane configured")
	}
	return cp.AuthorizeGit(r.Context(), wire.AuthorizeGitRequest{
		Owner:   owner,
		Name:    repo,
		Service: service,
		Actor:   actor,
		View:    view,
	})
}

func (dp *DataPlane) gitServiceArgs(subcmd string, hidePrefixes []string, bundleURI string, showAll bool) []string {
	var args []string
	if subcmd == "upload-pack" {
		if !showAll {
			args = append(args, "-c", "uploadpack.hideRefs=refs/graft/")
			for _, p := range hidePrefixes {
				if p != "" {
					args = append(args, "-c", "uploadpack.hideRefs="+p)
				}
			}
		}
		if bundleURI != "" {
			args = append(args,
				"-c", "uploadpack.advertiseBundleURIs=true",
				"-c", "bundle.version=1",
				"-c", "bundle.mode=any",
				"-c", "bundle.default.uri="+bundleURI,
			)
		}
	}
	args = append(args, subcmd)
	return args
}

func (dp *DataPlane) gitServiceEnv(r *http.Request, owner, repo, actor string) []string {
	env := append([]string(nil), os.Environ()...)
	if gp := r.Header.Get("Git-Protocol"); gp != "" {
		env = append(env, "GIT_PROTOCOL="+gp)
	}
	env = append(env,
		"GRAFT_HOOK_URL="+dp.hookBridgeURL(),
		"GRAFT_HOOK_TOKEN="+dp.hookToken,
		"GRAFT_REPO="+owner+"/"+repo,
		"GRAFT_ACTOR="+actor,
		"GRAFT_HOOK_DISPATCH=1",
	)
	return env
}

func actorFromRequest(r *http.Request) string {
	if a := r.Header.Get("X-Graft-Actor"); a != "" {
		return a
	}
	if u, _, ok := r.BasicAuth(); ok && u != "" {
		return u
	}
	return "anonymous"
}

func splitRepoGit(owner, rawRepo string) (string, string, bool) {
	repo := strings.TrimSuffix(rawRepo, ".git")
	if owner == "" || repo == "" {
		return "", "", false
	}
	return owner, repo, true
}
