package dataplane

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// RunHTTPDCompat implements Apache-compatible CLI flags (`-v`, `-d`, `-c "Listen ..."`, `-k start|stop`)
// so upstream git/git's official t/lib-httpd.sh test suites execute directly against Graft's ServeSmartGit engine.
func RunHTTPDCompat(args []string) int {
	var rootDir, listenAddr, action string
	var isDaemon, useSSL, useProxy, useDAV bool

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-v", "-V":
			fmt.Println("Server version: Apache/2.4.99 (Graft)")
			return 0
		case "-d":
			if i+1 < len(args) {
				i++
				rootDir = args[i]
			}
		case "-f":
			if i+1 < len(args) {
				i++
			}
		case "-c":
			if i+1 < len(args) {
				i++
				if rest, ok := strings.CutPrefix(strings.TrimSpace(args[i]), "Listen "); ok {
					listenAddr = strings.TrimSpace(rest)
				}
			}
		case "-k":
			if i+1 < len(args) {
				i++
				action = args[i]
			}
		case "-DSSL":
			useSSL = true
		case "-DPROXY":
			useProxy = true
		case "-DDAV":
			useDAV = true
		case "--daemon":
			isDaemon = true
		}
	}

	if rootDir == "" {
		fmt.Fprintln(os.Stderr, "graftd httpd-compat: missing -d <root>")
		return 2
	}
	pidFile := filepath.Join(rootDir, "httpd.pid")

	switch action {
	case "stop":
		raw, err := os.ReadFile(pidFile)
		if err != nil {
			return 0
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil || pid <= 0 {
			return 0
		}
		if proc, err := os.FindProcess(pid); err == nil {
			_ = proc.Signal(syscall.SIGTERM)
			for i := 0; i < 30; i++ {
				if err := proc.Signal(syscall.Signal(0)); err != nil {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
		_ = os.Remove(pidFile)
		return 0

	case "start":
		if !isDaemon {
			return spawnCompatDaemon(rootDir, listenAddr, useSSL, useProxy, useDAV, pidFile)
		}
		return serveCompatDaemon(rootDir, listenAddr, useSSL, useProxy, useDAV, pidFile)

	default:
		fmt.Fprintf(os.Stderr, "graftd httpd-compat: unsupported action %q\n", action)
		return 2
	}
}

func spawnCompatDaemon(rootDir, listenAddr string, useSSL, useProxy, useDAV bool, pidFile string) int {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	daemonArgs := []string{"httpd-compat", "--daemon", "-d", rootDir, "-c", "Listen " + listenAddr, "-k", "start"}
	if useSSL {
		daemonArgs = append(daemonArgs, "-DSSL")
	}
	if useProxy {
		daemonArgs = append(daemonArgs, "-DPROXY")
	}
	if useDAV {
		daemonArgs = append(daemonArgs, "-DDAV")
	}
	errLog, _ := os.OpenFile(filepath.Join(rootDir, "error.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	cmd := exec.Command(exe, daemonArgs...)
	cmd.Stdin = nil
	cmd.Stdout = errLog
	cmd.Stderr = errLog
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "failed to start graftd httpd-compat:", err)
		return 1
	}
	if errLog != nil {
		_ = errLog.Close()
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", listenAddr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return 0
		}
		time.Sleep(30 * time.Millisecond)
	}
	fmt.Fprintln(os.Stderr, "graftd httpd-compat timed out waiting for", listenAddr)
	return 1
}

func serveCompatDaemon(rootDir, listenAddr string, useSSL, useProxy, useDAV bool, pidFile string) int {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen failed:", err)
		return 1
	}
	_ = os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644)

	h := newCompatHandler(rootDir, useProxy, useDAV)
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 30 * time.Second}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		_ = srv.Close()
	}()

	if useSSL {
		cert := filepath.Join(rootDir, "httpd.pem")
		err = srv.ServeTLS(ln, cert, cert)
	} else {
		err = srv.Serve(ln)
	}
	if err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, "serve error:", err)
		return 1
	}
	return 0
}

type compatHandler struct {
	rootDir  string
	wwwDir   string
	useProxy bool
	useDAV   bool
	lockSeq  atomic.Uint64
	logMu    sync.Mutex
}

func newCompatHandler(rootDir string, useProxy, useDAV bool) *compatHandler {
	return &compatHandler{
		rootDir:  rootDir,
		wwwDir:   filepath.Join(rootDir, "www"),
		useProxy: useProxy,
		useDAV:   useDAV,
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	if sr.status == 0 {
		sr.status = http.StatusOK
	}
	n, err := sr.ResponseWriter.Write(p)
	sr.bytes += n
	return n, err
}

func (sr *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := sr.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("hijack unsupported")
	}
	return hj.Hijack()
}

func (h *compatHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sr := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	h.dispatch(sr, r)
	h.appendAccessLog(r, sr.status, sr.bytes)
}

func (h *compatHandler) appendAccessLog(r *http.Request, status, nbytes int) {
	h.logMu.Lock()
	defer h.logMu.Unlock()
	f, err := os.OpenFile(filepath.Join(h.rootDir, "access.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	user := "-"
	if u, _, ok := r.BasicAuth(); ok && u != "" {
		user = u
	}
	uri := r.URL.RequestURI()
	sizeField := "-"
	if nbytes > 0 {
		sizeField = strconv.Itoa(nbytes)
	}
	fmt.Fprintf(f, "127.0.0.1 - %s [%s] \"%s %s %s\" %d %s\n",
		user, time.Now().UTC().Format("02/Jan/2006:15:04:05 +0000"), r.Method, uri, r.Proto, status, sizeField)
}

func (h *compatHandler) dispatch(w http.ResponseWriter, r *http.Request) {
	// Forward HTTP proxy mode (-DPROXY, t5564-http-proxy.sh).
	if h.useProxy && (r.URL.IsAbs() || strings.HasPrefix(r.RequestURI, "http://") || strings.HasPrefix(r.RequestURI, "https://") || r.Method == http.MethodConnect) {
		if !checkProxyAuth(w, r) {
			return
		}
		if r.Method == http.MethodConnect {
			h.handleProxyConnect(w, r)
			return
		}
		// Requests proxied back to our own compat server can be dispatched directly after stripping scheme/host.
		r.URL.Scheme = ""
		r.URL.Host = ""
	}

	p := r.URL.Path

	// Redirect rules from t/lib-httpd/apache.conf.
	switch {
	case strings.HasPrefix(p, "/dumb-redir/"):
		redirectWithQuery(w, r, "/dumb/"+strings.TrimPrefix(p, "/dumb-redir/"), http.StatusMovedPermanently)
		return
	case strings.HasPrefix(p, "/smart-redir-perm/"):
		redirectWithQuery(w, r, "/smart/"+strings.TrimPrefix(p, "/smart-redir-perm/"), http.StatusMovedPermanently)
		return
	case strings.HasPrefix(p, "/smart-redir-temp/"):
		redirectWithQuery(w, r, "/smart/"+strings.TrimPrefix(p, "/smart-redir-temp/"), http.StatusFound)
		return
	case strings.HasPrefix(p, "/smart-redir-auth/"):
		redirectWithQuery(w, r, "/auth/smart/"+strings.TrimPrefix(p, "/smart-redir-auth/"), http.StatusMovedPermanently)
		return
	case strings.HasPrefix(p, "/smart-redir-limited/") && strings.HasSuffix(p, "/info/refs"):
		redirectWithQuery(w, r, "/smart/"+strings.TrimPrefix(p, "/smart-redir-limited/"), http.StatusMovedPermanently)
		return
	case strings.HasPrefix(p, "/ftp-redir/"):
		http.Redirect(w, r, "ftp://localhost:1000/"+strings.TrimPrefix(p, "/ftp-redir/"), http.StatusFound)
		return
	case strings.HasPrefix(p, "/insane-redir/"):
		rest := strings.TrimPrefix(p, "/insane-redir/")
		redirectWithQuery(w, r, "/intern-redir/"+rest+"/foo", http.StatusMovedPermanently)
		return
	case strings.HasPrefix(p, "/intern-redir/") && strings.HasSuffix(p, "/foo"):
		p = "/smart/" + strings.TrimSuffix(strings.TrimPrefix(p, "/intern-redir/"), "/foo")
	case strings.HasPrefix(p, "/redir-to/"):
		rest := strings.TrimPrefix(p, "/redir-to/")
		if strings.HasPrefix(rest, "502/") {
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}
		redirectWithQuery(w, r, "/"+rest, http.StatusFound)
		return
	case strings.HasPrefix(p, "/redir-objects/"):
		rest := strings.TrimPrefix(p, "/redir-objects/")
		if strings.Contains(rest, "/objects/") {
			redirectWithQuery(w, r, "/dumb/"+rest, http.StatusMovedPermanently)
			return
		}
		p = "/dumb/" + rest
	}

	// Auth rules matching t/lib-httpd/apache.conf.
	authed := false
	if strings.HasPrefix(p, "/auth/") {
		user, ok := checkCompatBasicAuth(w, r)
		if !ok {
			return
		}
		if user == "forbidden-user@host" {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		authed = true
		// apache.conf: Alias /auth/dumb/ www/auth/dumb/ (preserve /auth/dumb/ path!)
		if strings.HasPrefix(p, "/auth/dumb/") {
			rel := strings.TrimPrefix(p, "/")
			h.serveDumbOrDAV(w, r, filepath.Join(h.wwwDir, filepath.FromSlash(rel)))
			return
		}
		p = "/" + strings.TrimPrefix(p, "/auth/")
	} else if strings.HasPrefix(p, "/auth-push/") {
		if strings.HasSuffix(p, "/git-receive-pack") {
			if _, ok := checkCompatBasicAuth(w, r); !ok {
				return
			}
			authed = true
		}
		p = "/" + strings.TrimPrefix(p, "/auth-push/")
	} else if strings.HasPrefix(p, "/auth-fetch/") {
		if strings.HasSuffix(p, "/git-upload-pack") {
			if _, ok := checkCompatBasicAuth(w, r); !ok {
				return
			}
			authed = true
		}
		p = "/" + strings.TrimPrefix(p, "/auth-fetch/")
	} else if strings.HasPrefix(p, "/half-auth-complete/") {
		if r.URL.Query().Get("service") == "git-receive-pack" || strings.HasSuffix(p, "/git-receive-pack") {
			if _, ok := checkCompatBasicAuth(w, r); !ok {
				return
			}
			authed = true
		}
		p = "/" + strings.TrimPrefix(p, "/half-auth-complete/")
	}

	// Test fixture CGI scripts installed by t/lib-httpd.sh (fault injection & custom auth).
	switch {
	case p == "/smart/incomplete_length/git-upload-pack":
		h.runRawCGI(w, r, "incomplete-length-upload-pack-v2-http.sh", "", false)
		return
	case p == "/smart/incomplete_body/git-upload-pack":
		h.runRawCGI(w, r, "incomplete-body-upload-pack-v2-http.sh", "", false)
		return
	case p == "/smart/no_report/git-receive-pack":
		h.runRawCGI(w, r, "error-no-report.sh", "", false)
		return
	case strings.HasPrefix(p, "/error_git_upload_pack/") && strings.HasSuffix(p, "/git-upload-pack"):
		h.runRawCGI(w, r, "error.sh", "", false)
		return
	case strings.HasPrefix(p, "/error_git_upload_pack/"):
		p = "/" + strings.TrimPrefix(p, "/error_git_upload_pack/")
	case strings.HasPrefix(p, "/broken_smart/"):
		h.runRawCGI(w, r, "broken-smart-http.sh", strings.TrimPrefix(p, "/broken_smart"), false)
		return
	case strings.HasPrefix(p, "/error_smart/"):
		h.runRawCGI(w, r, "error-smart-http.sh", strings.TrimPrefix(p, "/error_smart"), false)
		return
	case strings.HasPrefix(p, "/error/"):
		h.runRawCGI(w, r, "error.sh", strings.TrimPrefix(p, "/error"), false)
		return
	case strings.HasPrefix(p, "/one_time_script/"):
		h.runRawCGI(w, r, "apply-one-time-script.sh", strings.TrimPrefix(p, "/one_time_script"), false)
		return
	case strings.HasPrefix(p, "/http_429/"):
		h.runRawCGI(w, r, "http-429.sh", strings.TrimPrefix(p, "/http_429"), false)
		return
	case strings.HasPrefix(p, "/custom_auth/"):
		h.runRawCGI(w, r, "nph-custom-auth.sh", strings.TrimPrefix(p, "/custom_auth"), true)
		return
	}

	if strings.HasPrefix(p, "/dumb/") {
		rel := strings.TrimPrefix(p, "/dumb/")
		h.serveDumbOrDAV(w, r, filepath.Join(h.wwwDir, filepath.FromSlash(rel)))
		return
	}

	// Smart HTTP routed through Graft Data Plane's real ServeSmartGit engine!
	if strings.HasPrefix(p, "/smart") {
		slash := strings.Index(p[1:], "/")
		if slash < 0 {
			http.NotFound(w, r)
			return
		}
		prefix := p[:slash+1]
		rest := p[slash+2:]

		opts := SmartGitOptions{
			ShowAll:             true,
			AllowDumb:           true,
			EnforceRecPack:      !authed,
			SetDefaultCommitter: true,
			OrderedHeaders:      true,
		}
		switch prefix {
		case "/smart_noexport":
			opts.EnforceExportOK = true
		case "/smart_namespace":
			opts.Namespace = "ns"
		case "/smart_custom_env":
			opts.ExtraEnv = append(opts.ExtraEnv, "GIT_COMMITTER_NAME=Custom User", "GIT_COMMITTER_EMAIL=custom@example.com")
		case "/smart_cookies":
			w.Header().Set("Set-Cookie", "name=value")
		case "/smart_headers":
			if r.Header.Get("x-magic-one") != "abra" || r.Header.Get("x-magic-two") != "cadabra" {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		case "/smart_v0":
			opts.ForceV0 = true
		}

		h.serveSmartPath(w, r, rest, opts)
		return
	}

	h.serveStatic(w, r, filepath.Join(h.wwwDir, filepath.FromSlash(strings.TrimPrefix(p, "/"))))
}

func (h *compatHandler) serveSmartPath(w http.ResponseWriter, r *http.Request, rel string, opts SmartGitOptions) {
	switch {
	case strings.HasSuffix(rel, "/info/refs"):
		gitDir := h.resolveGitDir(strings.TrimSuffix(rel, "/info/refs"))
		ServeSmartGitInfoRefs(w, r, gitDir, opts)
	case strings.HasSuffix(rel, "/git-upload-pack"):
		gitDir := h.resolveGitDir(strings.TrimSuffix(rel, "/git-upload-pack"))
		ServeSmartGitRPC(w, r, gitDir, "git-upload-pack", opts)
	case strings.HasSuffix(rel, "/git-receive-pack"):
		gitDir := h.resolveGitDir(strings.TrimSuffix(rel, "/git-receive-pack"))
		ServeSmartGitRPC(w, r, gitDir, "git-receive-pack", opts)
	case strings.HasSuffix(rel, "/git-upload-archive"):
		gitDir := h.resolveGitDir(strings.TrimSuffix(rel, "/git-upload-archive"))
		ServeSmartGitRPC(w, r, gitDir, "git-upload-archive", opts)
	case strings.HasSuffix(rel, "/HEAD"):
		gitDir := h.resolveGitDir(strings.TrimSuffix(rel, "/HEAD"))
		serveDumbHead(w, r, gitDir, opts)
	case strings.Contains(rel, "/objects/"):
		idx := strings.Index(rel, "/objects/")
		gitDir := h.resolveGitDir(rel[:idx])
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
		sub := rel[idx+1:]
		ct := "application/x-git-loose-object"
		cache := true
		switch {
		case strings.HasSuffix(sub, ".pack"):
			ct = "application/x-git-packed-objects"
		case strings.HasSuffix(sub, ".idx"):
			ct = "application/x-git-packed-objects-toc"
		case strings.HasSuffix(sub, "/packs"), strings.HasSuffix(sub, "alternates"):
			ct = "text/plain"
			cache = false
		}
		serveDumbFile(w, r, filepath.Join(gitDir, filepath.FromSlash(sub)), ct, cache)
	default:
		writeNoCacheHeaders(w)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (h *compatHandler) resolveGitDir(repoRel string) string {
	cand := filepath.Join(h.wwwDir, filepath.FromSlash(strings.Trim(repoRel, "/")))
	if _, err := os.Stat(filepath.Join(cand, "HEAD")); err == nil {
		return cand
	}
	if _, err := os.Stat(filepath.Join(cand+".git", "HEAD")); err == nil {
		return cand + ".git"
	}
	if _, err := os.Stat(filepath.Join(cand, ".git", "HEAD")); err == nil {
		return filepath.Join(cand, ".git")
	}
	return cand
}

func (h *compatHandler) serveStatic(w http.ResponseWriter, r *http.Request, filePath string) {
	if _, err := os.Stat(filePath); err != nil {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, filePath)
}

func (h *compatHandler) serveDumbOrDAV(w http.ResponseWriter, r *http.Request, filePath string) {
	if !h.useDAV || r.Method == http.MethodGet || r.Method == http.MethodHead {
		h.serveStatic(w, r, filePath)
		return
	}
	switch r.Method {
	case "OPTIONS":
		w.Header().Set("DAV", "1,2")
		w.Header().Set("Allow", "OPTIONS,GET,HEAD,PUT,DELETE,MKCOL,MOVE,PROPFIND,LOCK,UNLOCK")
		w.WriteHeader(http.StatusOK)
	case "PROPFIND":
		h.davPropfind(w, r, filePath)
	case "MKCOL":
		if _, err := os.Stat(filePath); err == nil {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if err := os.Mkdir(filePath, 0o755); err != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusCreated)
	case "PUT":
		if _, err := os.Stat(filepath.Dir(filePath)); err != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		_, existed := os.Stat(filePath)
		data, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if err := os.WriteFile(filePath, data, 0o644); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if existed == nil {
			w.WriteHeader(http.StatusNoContent)
		} else {
			w.WriteHeader(http.StatusCreated)
		}
	case "MOVE":
		destRaw := r.Header.Get("Destination")
		u, err := url.Parse(destRaw)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		dstPath := h.mapDumbPath(u.Path)
		if dstPath == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, existed := os.Stat(dstPath)
		if err := os.Rename(filePath, dstPath); err != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if existed == nil {
			w.WriteHeader(http.StatusNoContent)
		} else {
			w.WriteHeader(http.StatusCreated)
		}
	case "DELETE":
		if err := os.Remove(filePath); err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "LOCK":
		tok := fmt.Sprintf("opaquelocktoken:%d", h.lockSeq.Add(1))
		w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
		w.Header().Set("Lock-Token", "<"+tok+">")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?>`+
			`<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>`+
			`<D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope>`+
			`<D:depth>0</D:depth><D:owner><D:href>mailto:graft@localhost</D:href></D:owner>`+
			`<D:timeout>Second-600</D:timeout><D:locktoken><D:href>%s</D:href></D:locktoken>`+
			`</D:activelock></D:lockdiscovery></D:prop>`, tok)
	case "UNLOCK":
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *compatHandler) mapDumbPath(urlPath string) string {
	switch {
	case strings.HasPrefix(urlPath, "/auth/dumb/"):
		return filepath.Join(h.wwwDir, filepath.FromSlash(strings.TrimPrefix(urlPath, "/")))
	case strings.HasPrefix(urlPath, "/dumb/"):
		return filepath.Join(h.wwwDir, filepath.FromSlash(strings.TrimPrefix(urlPath, "/dumb/")))
	default:
		return ""
	}
}

func (h *compatHandler) davPropfind(w http.ResponseWriter, r *http.Request, filePath string) {
	info, err := os.Stat(filePath)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">`)
	writeEntry := func(href string, isDir bool) {
		var esc bytes.Buffer
		_ = xml.EscapeText(&esc, []byte(href))
		resType := "<D:resourcetype/>"
		if isDir {
			resType = "<D:resourcetype><D:collection/></D:resourcetype>"
		}
		fmt.Fprintf(&buf, `<D:response><D:href>%s</D:href><D:propstat><D:prop>%s`+
			`<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope>`+
			`<D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>`+
			`</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`, esc.String(), resType)
	}
	baseHref := r.URL.Path
	if info.IsDir() && !strings.HasSuffix(baseHref, "/") {
		baseHref += "/"
	}
	writeEntry(baseHref, info.IsDir())
	if info.IsDir() && r.Header.Get("Depth") != "0" {
		if entries, err := os.ReadDir(filePath); err == nil {
			for _, e := range entries {
				child := baseHref + e.Name()
				if e.IsDir() {
					child += "/"
				}
				writeEntry(child, e.IsDir())
			}
		}
	}
	buf.WriteString(`</D:multistatus>`)
	w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
	w.WriteHeader(http.StatusMultiStatus)
	_, _ = w.Write(buf.Bytes())
}

// runRawCGI executes Git test fixture CGI scripts, preserving custom HTTP reason phrases and NPH raw HTTP output.
func (h *compatHandler) runRawCGI(w http.ResponseWriter, r *http.Request, scriptName, pathInfo string, isNPH bool) {
	scriptPath := filepath.Join(h.rootDir, scriptName)
	if _, err := os.Stat(scriptPath); err != nil {
		http.NotFound(w, r)
		return
	}
	bodyBytes, _ := io.ReadAll(r.Body)
	env := append(os.Environ(),
		"REQUEST_METHOD="+r.Method,
		"QUERY_STRING="+r.URL.RawQuery,
		"PATH_INFO="+pathInfo,
		"REQUEST_URI="+r.URL.RequestURI(),
		"SCRIPT_NAME=/"+scriptName,
		"SERVER_PROTOCOL="+r.Proto,
		"DOCUMENT_ROOT="+h.wwwDir,
		"GIT_PROJECT_ROOT="+h.wwwDir,
		"GIT_HTTP_EXPORT_ALL=1",
		"CONTENT_LENGTH="+strconv.Itoa(len(bodyBytes)),
		"REMOTE_ADDR=127.0.0.1",
	)
	if ct := r.Header.Get("Content-Type"); ct != "" {
		env = append(env, "CONTENT_TYPE="+ct)
	}
	for k, vals := range r.Header {
		envKey := "HTTP_" + strings.ReplaceAll(strings.ToUpper(k), "-", "_")
		env = append(env, envKey+"="+strings.Join(vals, ", "))
	}

	cmd := exec.CommandContext(r.Context(), scriptPath)
	cmd.Dir = h.rootDir
	cmd.Env = env
	cmd.Stdin = bytes.NewReader(bodyBytes)
	out, _ := cmd.Output()

	if isNPH {
		// NPH scripts emit complete raw HTTP/1.1 response lines.
		if conn, bufrw, err := w.(http.Hijacker).Hijack(); err == nil {
			_, _ = bufrw.Write(out)
			_ = bufrw.Flush()
			_ = conn.Close()
			return
		}
	}

	// Parse CGI headers + body; preserve custom Status reason phrase via Hijack when present.
	sep := []byte("\r\n\r\n")
	idx := bytes.Index(out, sep)
	if idx < 0 {
		sep = []byte("\n\n")
		idx = bytes.Index(out, sep)
	}
	if idx < 0 {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write(out)
		return
	}
	hdrRaw := string(out[:idx])
	body := out[idx+len(sep):]

	statusLine := "200 OK"
	var headers [][2]string
	for _, line := range strings.Split(strings.ReplaceAll(hdrRaw, "\r\n", "\n"), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if strings.EqualFold(k, "Status") {
			statusLine = v
			continue
		}
		headers = append(headers, [2]string{k, v})
	}

	if conn, bufrw, err := w.(http.Hijacker).Hijack(); err == nil {
		fmt.Fprintf(bufrw, "HTTP/1.1 %s\r\n", statusLine)
		hasLen := false
		for _, kv := range headers {
			if strings.EqualFold(kv[0], "Content-Length") {
				hasLen = true
			}
			fmt.Fprintf(bufrw, "%s: %s\r\n", kv[0], kv[1])
		}
		if !hasLen {
			fmt.Fprintf(bufrw, "Content-Length: %d\r\n", len(body))
		}
		fmt.Fprintf(bufrw, "Connection: close\r\n\r\n")
		_, _ = bufrw.Write(body)
		_ = bufrw.Flush()
		_ = conn.Close()
		return
	}

	code := http.StatusOK
	if parts := strings.Fields(statusLine); len(parts) > 0 {
		if n, err := strconv.Atoi(parts[0]); err == nil {
			code = n
		}
	}
	for _, kv := range headers {
		w.Header().Add(kv[0], kv[1])
	}
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

func checkCompatBasicAuth(w http.ResponseWriter, r *http.Request) (string, bool) {
	user, pass, ok := r.BasicAuth()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="git-auth"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return "", false
	}
	valid := (user == "user@host" && pass == "pass@host") ||
		(user == "forbidden-user@host" && pass == "pass@host") ||
		(user == "user" && pass == "pass")
	if !valid {
		w.Header().Set("WWW-Authenticate", `Basic realm="git-auth"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return "", false
	}
	return user, true
}

func checkProxyAuth(w http.ResponseWriter, r *http.Request) bool {
	hdr := r.Header.Get("Proxy-Authorization")
	if rest, ok := strings.CutPrefix(hdr, "Basic "); ok {
		if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest)); err == nil {
			u, p, ok := strings.Cut(string(dec), ":")
			if ok && u == "proxuser" && p == "proxpass" {
				return true
			}
		}
	}
	w.Header().Set("Proxy-Authenticate", `Basic realm="proxy-auth"`)
	http.Error(w, "Proxy Authentication Required", http.StatusProxyAuthRequired)
	return false
}

func (h *compatHandler) handleProxyConnect(w http.ResponseWriter, r *http.Request) {
	dest, err := net.DialTimeout("tcp", r.Host, 5*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	conn, bufrw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		_ = dest.Close()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_, _ = bufrw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	_ = bufrw.Flush()
	go func() {
		_, _ = io.Copy(dest, bufrw)
		_ = dest.Close()
	}()
	_, _ = io.Copy(conn, dest)
	_ = conn.Close()
}

func redirectWithQuery(w http.ResponseWriter, r *http.Request, target string, code int) {
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, code)
}
