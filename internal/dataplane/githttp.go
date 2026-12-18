package dataplane

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/nwverse/graft/internal/wire"
)

// SmartGitOptions controls how ServeSmartGit executes Git Smart/Dumb HTTP against a bare repository.
type SmartGitOptions struct {
	HideRefPrefixes     []string
	BundleURI           string
	ShowAll             bool
	ExtraEnv            []string
	EnforceExportOK     bool // Require git-daemon-export-ok inside gitDir.
	EnforceRecPack      bool // Honor repo's http.receivepack config (default false if unset, matching git-http-backend).
	ForceV0             bool // Strip Git-Protocol header to speak v0.
	AllowDumb           bool // Allow dumb HTTP static/dynamic info/refs when no ?service= param is given.
	SetDefaultCommitter bool // Populate http-backend default GIT_COMMITTER_NAME/EMAIL for reflogs.
	OrderedHeaders      bool // Emit Expires/Pragma/Cache-Control/Content-Type in exact http-backend.c wire order.
	Namespace           string
}

// writeOrderedSmartResponse emits exact git-http-backend.c header order (Pragma before Cache-Control before Content-Type)
// over HTTP/1.1 when requested by conformance tests (t5551.5), falling back cleanly when Hijack is unavailable.
func writeOrderedSmartResponse(w http.ResponseWriter, contentType string, writeBody func(io.Writer)) {
	var body bytes.Buffer
	writeBody(&body)
	if hj, ok := w.(http.Hijacker); ok {
		if conn, bufrw, err := hj.Hijack(); err == nil {
			fmt.Fprintf(bufrw, "HTTP/1.1 200 OK\r\n")
			fmt.Fprintf(bufrw, "Expires: Fri, 01 Jan 1980 00:00:00 GMT\r\n")
			fmt.Fprintf(bufrw, "Pragma: no-cache\r\n")
			fmt.Fprintf(bufrw, "Cache-Control: no-cache, max-age=0, must-revalidate\r\n")
			for _, cookie := range w.Header().Values("Set-Cookie") {
				fmt.Fprintf(bufrw, "Set-Cookie: %s\r\n", cookie)
			}
			fmt.Fprintf(bufrw, "Content-Type: %s\r\n", contentType)
			fmt.Fprintf(bufrw, "Content-Length: %d\r\n", body.Len())
			fmt.Fprintf(bufrw, "Connection: close\r\n\r\n")
			_, _ = bufrw.Write(body.Bytes())
			_ = bufrw.Flush()
			_ = conn.Close()
			if sr, ok := w.(*statusRecorder); ok {
				sr.bytes += body.Len()
			}
			return
		}
	}
	writeNoCacheHeaders(w)
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
}

func writeNoCacheHeaders(w http.ResponseWriter) {
	w.Header().Set("Expires", "Fri, 01 Jan 1980 00:00:00 GMT")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Cache-Control", "no-cache, max-age=0, must-revalidate")
}

func repoAccessible(gitDir string, enforceExportOK bool) bool {
	if _, err := os.Stat(filepath.Join(gitDir, "HEAD")); err != nil {
		return false
	}
	if enforceExportOK {
		if _, err := os.Stat(filepath.Join(gitDir, "git-daemon-export-ok")); err != nil {
			return false
		}
	}
	return true
}

// ServeSmartGitInfoRefs handles GET /.../info/refs for Smart HTTP (v0/v1/v2) and optional Dumb HTTP.
func ServeSmartGitInfoRefs(w http.ResponseWriter, r *http.Request, gitDir string, opts SmartGitOptions) {
	if !repoAccessible(gitDir, opts.EnforceExportOK) {
		writeNoCacheHeaders(w)
		w.WriteHeader(http.StatusNotFound)
		return
	}

	service := r.URL.Query().Get("service")
	if service == "" {
		if opts.AllowDumb {
			serveDumbInfoRefs(w, r, gitDir, opts)
			return
		}
		writeNoCacheHeaders(w)
		http.Error(w, "missing service parameter", http.StatusForbidden)
		return
	}
	if service != "git-upload-pack" && service != "git-receive-pack" && service != "git-upload-archive" {
		writeNoCacheHeaders(w)
		http.Error(w, "unsupported git service", http.StatusForbidden)
		return
	}
	if !serviceEnabled(gitDir, service, opts.EnforceRecPack) {
		writeNoCacheHeaders(w)
		w.WriteHeader(http.StatusForbidden)
		return
	}

	subcmd := strings.TrimPrefix(service, "git-")
	args := buildGitServiceArgs(subcmd, opts.HideRefPrefixes, opts.BundleURI, opts.ShowAll)
	if subcmd == "upload-archive" {
		args = append(args, gitDir)
	} else {
		args = append(args, "--http-backend-info-refs", gitDir)
	}

	cmd := exec.CommandContext(r.Context(), "git", args...)
	cmd.Env = buildGitHTTPEnv(r, opts)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		fallbackArgs := buildGitServiceArgs(subcmd, opts.HideRefPrefixes, opts.BundleURI, opts.ShowAll)
		fallbackArgs = append(fallbackArgs, "--stateless-rpc", "--advertise-refs", gitDir)
		cmd2 := exec.CommandContext(r.Context(), "git", fallbackArgs...)
		cmd2.Env = buildGitHTTPEnv(r, opts)
		out2, err2 := cmd2.Output()
		if err2 != nil {
			writeNoCacheHeaders(w)
			http.Error(w, "git "+subcmd+" failed: "+strings.TrimSpace(errBuf.String()), http.StatusInternalServerError)
			return
		}
		outBuf.Reset()
		outBuf.Write(out2)
	}

	if opts.OrderedHeaders {
		writeOrderedSmartResponse(w, fmt.Sprintf("application/x-%s-advertisement", service), func(dst io.Writer) {
			preamble := fmt.Sprintf("# service=%s\n", service)
			_, _ = fmt.Fprintf(dst, "%04x%s0000", len(preamble)+4, preamble)
			_, _ = dst.Write(outBuf.Bytes())
		})
		return
	}

	writeNoCacheHeaders(w)
	w.Header().Set("Content-Type", fmt.Sprintf("application/x-%s-advertisement", service))
	w.WriteHeader(http.StatusOK)

	preamble := fmt.Sprintf("# service=%s\n", service)
	_, _ = fmt.Fprintf(w, "%04x%s0000", len(preamble)+4, preamble)
	_, _ = w.Write(outBuf.Bytes())
}

// ServeSmartGitRPC handles POST /.../git-upload-pack, git-receive-pack, and git-upload-archive.
func ServeSmartGitRPC(w http.ResponseWriter, r *http.Request, gitDir, service string, opts SmartGitOptions) {
	if r.Method != http.MethodPost {
		writeNoCacheHeaders(w)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !repoAccessible(gitDir, opts.EnforceExportOK) {
		writeNoCacheHeaders(w)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !serviceEnabled(gitDir, service, opts.EnforceRecPack) {
		writeNoCacheHeaders(w)
		w.WriteHeader(http.StatusForbidden)
		return
	}

	var body io.Reader = r.Body
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			writeNoCacheHeaders(w)
			http.Error(w, "invalid gzip body", http.StatusBadRequest)
			return
		}
		defer gz.Close()
		body = gz
	}

	subcmd := strings.TrimPrefix(service, "git-")
	args := buildGitServiceArgs(subcmd, opts.HideRefPrefixes, opts.BundleURI, opts.ShowAll)
	if service != "git-upload-archive" {
		args = append(args, "--stateless-rpc")
	}
	args = append(args, gitDir)

	cmd := exec.CommandContext(r.Context(), "git", args...)
	cmd.Env = buildGitHTTPEnv(r, opts)
	cmd.Stdin = body
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		writeNoCacheHeaders(w)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := cmd.Start(); err != nil {
		writeNoCacheHeaders(w)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	if opts.OrderedHeaders {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, stdout)
		_ = cmd.Wait()
		writeOrderedSmartResponse(w, fmt.Sprintf("application/x-%s-result", service), func(dst io.Writer) {
			_, _ = dst.Write(buf.Bytes())
		})
		return
	}

	writeNoCacheHeaders(w)
	w.Header().Set("Content-Type", fmt.Sprintf("application/x-%s-result", service))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, stdout)
	_ = cmd.Wait()
}

// serveDumbInfoRefs serves dynamic text/plain info/refs matching git-http-backend (including GIT_NAMESPACE).
func serveDumbInfoRefs(w http.ResponseWriter, r *http.Request, gitDir string, opts SmartGitOptions) {
	if !getAnyFileEnabled(gitDir) {
		writeNoCacheHeaders(w)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	prefix := "refs/"
	strip := ""
	if opts.Namespace != "" {
		ns := expandNamespacePrefix(opts.Namespace)
		prefix = ns + "refs/"
		strip = ns
	}
	cmd := exec.CommandContext(r.Context(), "git", "--git-dir", gitDir,
		"for-each-ref", "--format=%(objectname)\t%(refname)\n%(*objectname)\t%(refname)^{}", prefix)
	out, err := cmd.Output()
	if err != nil {
		writeNoCacheHeaders(w)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	var buf bytes.Buffer
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" || strings.HasPrefix(line, "\t") {
			continue
		}
		if strip != "" {
			oid, ref, ok := strings.Cut(line, "\t")
			if ok {
				line = oid + "\t" + strings.TrimPrefix(ref, strip)
			}
		}
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	writeNoCacheHeaders(w)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func serveDumbHead(w http.ResponseWriter, r *http.Request, gitDir string, opts SmartGitOptions) {
	if !repoAccessible(gitDir, opts.EnforceExportOK) {
		writeNoCacheHeaders(w)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !getAnyFileEnabled(gitDir) {
		writeNoCacheHeaders(w)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if opts.Namespace != "" {
		ns := expandNamespacePrefix(opts.Namespace)
		headRef := ns + "HEAD"
		if sym, err := exec.CommandContext(r.Context(), "git", "--git-dir", gitDir, "symbolic-ref", headRef).Output(); err == nil {
			target := strings.TrimPrefix(strings.TrimSpace(string(sym)), ns)
			writeNoCacheHeaders(w)
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintf(w, "ref: %s\n", target)
			return
		}
		if oid, err := exec.CommandContext(r.Context(), "git", "--git-dir", gitDir, "rev-parse", "--verify", headRef).Output(); err == nil {
			writeNoCacheHeaders(w)
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(oid)
			return
		}
	}
	serveDumbFile(w, r, filepath.Join(gitDir, "HEAD"), "text/plain", false)
}

func expandNamespacePrefix(ns string) string {
	var b strings.Builder
	for _, part := range strings.Split(strings.Trim(ns, "/"), "/") {
		if part != "" {
			b.WriteString("refs/namespaces/")
			b.WriteString(part)
			b.WriteByte('/')
		}
	}
	return b.String()
}

func getAnyFileEnabled(gitDir string) bool {
	out, err := exec.Command("git", "--git-dir", gitDir, "config", "--bool", "http.getanyfile").Output()
	if err == nil && strings.TrimSpace(string(out)) == "false" {
		return false
	}
	return true
}

func serveDumbFile(w http.ResponseWriter, r *http.Request, filePath, contentType string, cacheForever bool) {
	f, err := os.Open(filePath)
	if err != nil {
		writeNoCacheHeaders(w)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		writeNoCacheHeaders(w)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if cacheForever {
		w.Header().Set("Cache-Control", "public, max-age=31536000")
	} else {
		writeNoCacheHeaders(w)
	}
	w.Header().Set("Content-Type", contentType)
	http.ServeContent(w, r, info.Name(), info.ModTime(), f)
}

func serviceEnabled(gitDir, service string, enforceRecPack bool) bool {
	switch service {
	case "git-upload-pack":
		out, err := exec.Command("git", "--git-dir", gitDir, "config", "--bool", "http.uploadpack").Output()
		if err == nil && strings.TrimSpace(string(out)) == "false" {
			return false
		}
		return true
	case "git-receive-pack":
		out, err := exec.Command("git", "--git-dir", gitDir, "config", "--bool", "http.receivepack").Output()
		if err == nil {
			return strings.TrimSpace(string(out)) == "true"
		}
		return !enforceRecPack
	case "git-upload-archive":
		out, err := exec.Command("git", "--git-dir", gitDir, "config", "--bool", "http.uploadarchive").Output()
		if err == nil {
			return strings.TrimSpace(string(out)) == "true"
		}
		return !enforceRecPack
	default:
		return false
	}
}

func buildGitServiceArgs(subcmd string, hidePrefixes []string, bundleURI string, showAll bool) []string {
	var args []string
	if subcmd == "upload-pack" {
		if !showAll && len(hidePrefixes) > 0 {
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

func buildGitHTTPEnv(r *http.Request, opts SmartGitOptions) []string {
	env := make([]string, 0, len(os.Environ())+len(opts.ExtraEnv)+8)
	for _, kv := range os.Environ() {
		if opts.ForceV0 && strings.HasPrefix(kv, "GIT_PROTOCOL=") {
			continue
		}
		if opts.SetDefaultCommitter && (strings.HasPrefix(kv, "GIT_COMMITTER_NAME=") || strings.HasPrefix(kv, "GIT_COMMITTER_EMAIL=")) {
			continue
		}
		env = append(env, kv)
	}
	if !opts.ForceV0 {
		if gp := r.Header.Get("Git-Protocol"); gp != "" {
			env = append(env, "GIT_PROTOCOL="+gp)
		}
	}
	if al := r.Header.Get("Accept-Language"); al != "" {
		env = append(env, "HTTP_ACCEPT_LANGUAGE="+al)
	}
	if opts.Namespace != "" {
		env = append(env, "GIT_NAMESPACE="+opts.Namespace)
	}
	user := ""
	if u, _, ok := r.BasicAuth(); ok && u != "" {
		user = u
		env = append(env, "REMOTE_USER="+user)
	}
	if opts.SetDefaultCommitter {
		name := user
		if name == "" {
			name = "anonymous"
		}
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || host == "" {
			host = "127.0.0.1"
		}
		env = append(env,
			"GIT_COMMITTER_NAME="+name,
			"GIT_COMMITTER_EMAIL="+name+"@http."+host,
		)
	}
	env = append(env, opts.ExtraEnv...)
	return env
}

// Production Data Plane handlers (authorized by Control Plane + virtual ref view + hook callbacks).

func (dp *DataPlane) handleGitInfoRefs(forceAll bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		owner, repo, ok := splitRepoGit(r.PathValue("owner"), r.PathValue("repo"))
		if !ok {
			http.Error(w, "invalid repository path", http.StatusBadRequest)
			return
		}
		service := r.URL.Query().Get("service")
		if service != "git-upload-pack" && service != "git-receive-pack" && service != "git-upload-archive" {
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
		hide := append([]string{"refs/graft/"}, auth.HideRefPrefixes...)
		bundleURI := auth.BundleURI
		if bundleURI == "" {
			bundleURI = dp.defaultBundleURI(owner, repo)
		}
		ServeSmartGitInfoRefs(w, r, dp.GitDir(owner, repo), SmartGitOptions{
			HideRefPrefixes: hide,
			BundleURI:       bundleURI,
			ShowAll:         view == "all",
			ExtraEnv:        dp.dpHookEnv(owner, repo, actor),
		})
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
		hide := append([]string{"refs/graft/"}, auth.HideRefPrefixes...)
		bundleURI := auth.BundleURI
		if bundleURI == "" {
			bundleURI = dp.defaultBundleURI(owner, repo)
		}
		ServeSmartGitRPC(w, r, dp.GitDir(owner, repo), service, SmartGitOptions{
			HideRefPrefixes: hide,
			BundleURI:       bundleURI,
			ShowAll:         view == "all",
			ExtraEnv:        dp.dpHookEnv(owner, repo, actor),
		})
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

func (dp *DataPlane) dpHookEnv(owner, repo, actor string) []string {
	return []string{
		"GRAFT_HOOK_URL=" + dp.hookBridgeURL(),
		"GRAFT_HOOK_TOKEN=" + dp.hookToken,
		"GRAFT_REPO=" + owner + "/" + repo,
		"GRAFT_ACTOR=" + actor,
		"GRAFT_HOOK_DISPATCH=1",
	}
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
