package gitexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/nwverse/graft/internal/wire"
)

const ZeroOID = "0000000000000000000000000000000000000000"

type DiffSummary struct {
	Added    []string
	Modified []string
	Deleted  []string
	All      []string
}

// Run executes git with a fixed --git-dir and clean non-interactive environment.
func Run(ctx context.Context, gitDir string, extraEnv []string, args ...string) (string, string, int, error) {
	fullArgs := make([]string, 0, len(args)+2)
	if gitDir != "" {
		fullArgs = append(fullArgs, "--git-dir", gitDir)
	}
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	cmd.Env = append(cmd.Env, extraEnv...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			return outBuf.String(), errBuf.String(), -1, err
		}
	}
	return outBuf.String(), errBuf.String(), code, err
}

func MustRun(ctx context.Context, gitDir string, extraEnv []string, args ...string) (string, error) {
	out, stderr, code, err := Run(ctx, gitDir, extraEnv, args...)
	if err != nil || code != 0 {
		return out, fmt.Errorf("git %s failed (exit %d): %s", strings.Join(args, " "), code, strings.TrimSpace(stderr))
	}
	return out, nil
}

// InitBare creates a bare repository using Git's modern reftable backend (fallback to files on older git)
// and configures Protocol v2 capabilities derived directly from upstream git/git serve.c & receive-pack.c.
func InitBare(ctx context.Context, gitDir, defaultBranch, hooksDir, bundleURI string) error {
	if err := os.MkdirAll(filepath.Dir(gitDir), 0o755); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(gitDir, "HEAD")); err != nil {
		if _, err := MustRun(ctx, "", nil, "init", "--bare", "--initial-branch", defaultBranch, "--ref-format=reftable", gitDir); err != nil {
			// Fallback for pre-2.45 git binaries lacking reftable.
			if _, err2 := MustRun(ctx, "", nil, "init", "--bare", "--initial-branch", defaultBranch, gitDir); err2 != nil {
				return err2
			}
		}
	}
	configs := [][2]string{
		{"http.receivepack", "true"},
		{"http.uploadpack", "true"},
		{"uploadpack.allowFilter", "true"},
		{"uploadpack.allowAnySHA1InWant", "true"},
		{"uploadpack.allowTipSHA1InWant", "true"},
		// Keep allowRefInWant off for Git 2.52 compatibility: 2.52 emits wanted-refs before shallow-info on --depth fetches.
		{"uploadpack.allowRefInWant", "false"},
		{"transfer.advertiseSID", "true"},
		{"receive.advertisePushOptions", "true"},
		{"receive.procReceiveRefs", "refs/for/"},
		{"gc.auto", "0"},
	}
	if bundleURI != "" {
		configs = append(configs,
			[2]string{"uploadpack.advertiseBundleURIs", "true"},
			[2]string{"bundle.version", "1"},
			[2]string{"bundle.mode", "any"},
			[2]string{"bundle.default.uri", bundleURI},
		)
	}
	if hooksDir != "" {
		configs = append(configs, [2]string{"core.hooksPath", hooksDir})
	}
	for _, kv := range configs {
		if _, err := MustRun(ctx, gitDir, nil, "config", kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}

func ResolveRef(ctx context.Context, gitDir string, extraEnv []string, rev string) (string, bool, error) {
	out, _, code, err := Run(ctx, gitDir, extraEnv, "rev-parse", "--verify", "--quiet", rev)
	if err != nil {
		if code == 1 {
			return "", false, nil
		}
		return "", false, err
	}
	return strings.TrimSpace(out), true, nil
}

func UpdateRef(ctx context.Context, gitDir, ref, newOID, oldOID string) error {
	args := []string{"update-ref", ref, newOID}
	if oldOID != "" {
		args = append(args, oldOID)
	}
	_, err := MustRun(ctx, gitDir, nil, args...)
	return err
}

func DeleteRef(ctx context.Context, gitDir, ref string) error {
	_, err := MustRun(ctx, gitDir, nil, "update-ref", "-d", ref)
	return err
}

func ListRefs(ctx context.Context, gitDir string) ([]wire.Ref, error) {
	out, err := MustRun(ctx, gitDir, nil, "for-each-ref", "--format=%(objectname) %(refname)")
	if err != nil {
		return nil, err
	}
	var refs []wire.Ref
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		oid, name, ok := strings.Cut(line, " ")
		if ok {
			refs = append(refs, wire.Ref{Name: name, OID: oid})
		}
	}
	return refs, nil
}

func LsRemoteHeads(ctx context.Context, upstreamURL string) ([]wire.Ref, error) {
	out, err := MustRun(ctx, "", nil, "ls-remote", "--heads", upstreamURL)
	if err != nil {
		return nil, err
	}
	var refs []wire.Ref
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		oid, name, ok := strings.Cut(line, "\t")
		if ok {
			refs = append(refs, wire.Ref{Name: name, OID: oid})
		}
	}
	return refs, nil
}

func CommitInfo(ctx context.Context, gitDir string, extraEnv []string, rev string) (wire.CommitMeta, error) {
	out, err := MustRun(ctx, gitDir, extraEnv, "show", "-s",
		"--format=%H%x1f%T%x1f%P%x1f%an%x1f%ae%x1f%aI%x1f%s%x1f%b", rev)
	if err != nil {
		return wire.CommitMeta{}, err
	}
	parts := strings.Split(out, "\x1f")
	if len(parts) < 8 {
		return wire.CommitMeta{}, fmt.Errorf("unexpected commit format for %s", rev)
	}
	var parents []string
	if p := strings.TrimSpace(parts[2]); p != "" {
		parents = strings.Fields(p)
	}
	return wire.CommitMeta{
		OID:         strings.TrimSpace(parts[0]),
		TreeOID:     strings.TrimSpace(parts[1]),
		Parents:     parents,
		AuthorName:  parts[3],
		AuthorEmail: parts[4],
		AuthorDate:  parts[5],
		Subject:     parts[6],
		Body:        strings.TrimSpace(parts[7]),
	}, nil
}

func MergeBase(ctx context.Context, gitDir string, extraEnv []string, a, b string) (string, bool, error) {
	out, _, code, err := Run(ctx, gitDir, extraEnv, "merge-base", a, b)
	if err != nil {
		if code == 1 {
			return "", false, nil
		}
		return "", false, err
	}
	return strings.TrimSpace(out), true, nil
}

func DiffPaths(ctx context.Context, gitDir string, extraEnv []string, base, head string) (DiffSummary, error) {
	var args []string
	if base == "" || base == ZeroOID {
		args = []string{"diff-tree", "--no-commit-id", "--name-status", "-r", "--root", head}
	} else {
		args = []string{"diff-tree", "--no-commit-id", "--name-status", "-r", base, head}
	}
	out, err := MustRun(ctx, gitDir, extraEnv, args...)
	if err != nil {
		return DiffSummary{}, err
	}
	var ds DiffSummary
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 2 {
			continue
		}
		status := fields[0]
		path := fields[len(fields)-1]
		if !seen[path] {
			seen[path] = true
			ds.All = append(ds.All, path)
		}
		switch {
		case strings.HasPrefix(status, "A"):
			ds.Added = append(ds.Added, path)
		case strings.HasPrefix(status, "D"):
			ds.Deleted = append(ds.Deleted, path)
		default:
			ds.Modified = append(ds.Modified, path)
		}
	}
	return ds, nil
}

// BatchMergeTree runs 1..N zero-worktree ORT merges in a single `git merge-tree --stdin` invocation
// (exact wire format from upstream git/git builtin/merge-tree.c:503-658).
func BatchMergeTree(ctx context.Context, gitDir string, extraEnv []string, jobs []wire.MergeTreeJob) ([]wire.MergeTreeResult, error) {
	if len(jobs) == 0 {
		return nil, nil
	}
	var stdin bytes.Buffer
	for _, j := range jobs {
		if j.MergeBase != "" {
			fmt.Fprintf(&stdin, "%s -- %s %s\n", j.MergeBase, j.TreeA, j.TreeB)
		} else {
			fmt.Fprintf(&stdin, "%s %s\n", j.TreeA, j.TreeB)
		}
	}
	cmd := exec.CommandContext(ctx, "git", "--git-dir", gitDir,
		"merge-tree", "--write-tree", "--name-only", "--no-messages", "--stdin")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	cmd.Env = append(cmd.Env, extraEnv...)
	cmd.Stdin = &stdin
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		// Fallback to isolated per-job merge-tree if one malformed/unrelated pair aborted the batch.
		if len(jobs) > 1 {
			out := make([]wire.MergeTreeResult, len(jobs))
			for i, j := range jobs {
				single, sErr := MergeTreeSingle(ctx, gitDir, extraEnv, j)
				if sErr != nil {
					out[i] = wire.MergeTreeResult{Error: sErr.Error()}
				} else {
					out[i] = single
				}
			}
			return out, nil
		}
		return nil, fmt.Errorf("git merge-tree --stdin failed: %s", strings.TrimSpace(errBuf.String()))
	}
	return parseMergeTreeBatchOutput(outBuf.Bytes(), len(jobs))
}

func MergeTreeSingle(ctx context.Context, gitDir string, extraEnv []string, j wire.MergeTreeJob) (wire.MergeTreeResult, error) {
	args := []string{"merge-tree", "--write-tree", "--name-only", "--no-messages"}
	if j.MergeBase != "" {
		args = append(args, "--merge-base="+j.MergeBase)
	}
	args = append(args, j.TreeA, j.TreeB)
	out, stderr, code, err := Run(ctx, gitDir, extraEnv, args...)
	if code != 0 && code != 1 {
		return wire.MergeTreeResult{}, fmt.Errorf("git merge-tree failed (exit %d): %s", code, strings.TrimSpace(stderr))
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) == 0 || lines[0] == "" {
		return wire.MergeTreeResult{}, fmt.Errorf("git merge-tree empty output: %v", err)
	}
	res := wire.MergeTreeResult{Clean: code == 0, TreeOID: strings.TrimSpace(lines[0])}
	if code == 1 {
		for _, l := range lines[1:] {
			if l = strings.TrimSpace(l); l != "" {
				res.ConflictPaths = append(res.ConflictPaths, l)
			}
		}
	}
	return res, nil
}

// parseMergeTreeBatchOutput parses NUL-delimited records terminated by "\x00\x00":
// "<0|1>\x00<tree-oid>\x00[conflict-path\x00...]\x00".
func parseMergeTreeBatchOutput(raw []byte, expected int) ([]wire.MergeTreeResult, error) {
	records := bytes.Split(raw, []byte{0, 0})
	out := make([]wire.MergeTreeResult, 0, expected)
	for _, rec := range records {
		if len(rec) == 0 {
			continue
		}
		fields := bytes.Split(rec, []byte{0})
		if len(fields) < 2 {
			continue
		}
		res := wire.MergeTreeResult{
			Clean:   string(fields[0]) == "1",
			TreeOID: string(fields[1]),
		}
		for _, f := range fields[2:] {
			if len(f) > 0 {
				res.ConflictPaths = append(res.ConflictPaths, string(f))
			}
		}
		out = append(out, res)
	}
	if len(out) != expected {
		return nil, fmt.Errorf("merge-tree batch count mismatch: got %d want %d", len(out), expected)
	}
	return out, nil
}

func CommitTree(ctx context.Context, gitDir, treeOID, parentOID, authorName, authorEmail, message string) (string, error) {
	args := []string{"commit-tree", treeOID}
	if parentOID != "" && parentOID != ZeroOID {
		args = append(args, "-p", parentOID)
	}
	args = append(args, "-m", message)
	env := []string{
		"GIT_AUTHOR_NAME=" + authorName,
		"GIT_AUTHOR_EMAIL=" + authorEmail,
		"GIT_COMMITTER_NAME=" + authorName,
		"GIT_COMMITTER_EMAIL=" + authorEmail,
	}
	out, err := MustRun(ctx, gitDir, env, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

func ReadBlob(ctx context.Context, gitDir string, extraEnv []string, rev, path string) (string, bool, error) {
	out, _, code, err := Run(ctx, gitDir, extraEnv, "cat-file", "-p", rev+":"+path)
	if err != nil {
		if code != 0 {
			return "", false, nil
		}
		return "", false, err
	}
	return out, true, nil
}

func AddedLines(ctx context.Context, gitDir string, extraEnv []string, base, head string) (string, error) {
	if base == "" || base == ZeroOID {
		return MustRun(ctx, gitDir, extraEnv, "diff-tree", "-p", "-U0", "--no-color", "--root", head)
	}
	return MustRun(ctx, gitDir, extraEnv, "diff", "-U0", "--no-color", base, head)
}

func CommitMessagesInRange(ctx context.Context, gitDir string, extraEnv []string, base, head string) (string, error) {
	spec := head
	if base != "" && base != ZeroOID {
		spec = base + ".." + head
	}
	return MustRun(ctx, gitDir, extraEnv, "log", "--format=%B%x1e", "-n", "100", spec)
}

// WriteCommitGraph accelerates merge-base and diff-tree queries on large monorepos (git/git odb.h).
func WriteCommitGraph(ctx context.Context, gitDir string) bool {
	_, _, code, err := Run(ctx, gitDir, nil, "commit-graph", "write", "--reachable", "--changed-paths")
	return err == nil && code == 0
}

func CountPackFiles(gitDir string) int {
	entries, err := os.ReadDir(filepath.Join(gitDir, "objects", "pack"))
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".pack") {
			n++
		}
	}
	return n
}

// MaintainODB compacts loose packs via geometric repack + MIDX, compacts refs/reftable, and refreshes commit-graph.
func MaintainODB(ctx context.Context, gitDir string) (packsBefore, packsAfter int, commitGraphOK bool, err error) {
	packsBefore = CountPackFiles(gitDir)
	_, shallowErr := os.Stat(filepath.Join(gitDir, "shallow"))
	isShallow := shallowErr == nil

	repackArgs := []string{"repack", "--geometric=2", "-d", "--write-midx"}
	if !isShallow {
		repackArgs = append(repackArgs, "--write-bitmap-index")
	}
	if _, rErr := MustRun(ctx, gitDir, nil, repackArgs...); rErr != nil {
		// Fallback to non-MIDX repack if an older git or single-pack shallow repo rejects --write-midx.
		if _, fbErr := MustRun(ctx, gitDir, nil, "repack", "-a", "-d"); fbErr != nil {
			return packsBefore, CountPackFiles(gitDir), false, rErr
		}
	}
	_, _, _, _ = Run(ctx, gitDir, nil, "pack-refs", "--auto")
	commitGraphOK = WriteCommitGraph(ctx, gitDir)
	packsAfter = CountPackFiles(gitDir)
	return packsBefore, packsAfter, commitGraphOK, nil
}

// CreateBundle writes a self-contained static Git bundle for defaultBranch atomically to outPath (#11).
func CreateBundle(ctx context.Context, gitDir, branch, outPath string) (int64, error) {
	if branch == "" {
		branch = "main"
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return 0, err
	}
	tmpPath := outPath + ".tmp"
	_ = os.Remove(tmpPath)
	if _, err := MustRun(ctx, gitDir, nil, "bundle", "create", tmpPath, "refs/heads/"+branch); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}
	fi, err := os.Stat(outPath)
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

func DirDiskBytes(root string) int64 {
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

// WriteBlobRef writes raw bytes as a Git blob and points ref to it (used for Git-native signed COBs under refs/graft/cob/*).
func WriteBlobRef(ctx context.Context, gitDir, ref string, data []byte) (string, error) {
	cmd := exec.CommandContext(ctx, "git", "--git-dir", gitDir, "hash-object", "-w", "--stdin")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	cmd.Stdin = bytes.NewReader(data)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git hash-object failed: %s", strings.TrimSpace(errBuf.String()))
	}
	blobOID := strings.TrimSpace(outBuf.String())
	if err := UpdateRef(ctx, gitDir, ref, blobOID, ""); err != nil {
		return "", err
	}
	return blobOID, nil
}

// ReadBlobByOID reads raw blob content by object OID.
func ReadBlobByOID(ctx context.Context, gitDir, oid string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", "--git-dir", gitDir, "cat-file", "blob", oid)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git cat-file blob %s failed: %s", oid, strings.TrimSpace(errBuf.String()))
	}
	return outBuf.Bytes(), nil
}

// ListRefsByPrefix returns all refs matching prefix (e.g. "refs/graft/cob/").
func ListRefsByPrefix(ctx context.Context, gitDir, prefix string) ([]wire.Ref, error) {
	out, err := MustRun(ctx, gitDir, nil, "for-each-ref", "--format=%(objectname) %(refname)", prefix)
	if err != nil {
		return nil, err
	}
	var refs []wire.Ref
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		oid, name, ok := strings.Cut(line, " ")
		if ok {
			refs = append(refs, wire.Ref{Name: name, OID: oid})
		}
	}
	return refs, nil
}

// FetchPeerCOBs fetches standard heads and Git-native signed COBs (`refs/graft/cob/*`) from a peer Graft node.
func FetchPeerCOBs(ctx context.Context, gitDir, peerURL string) error {
	_, err := MustRun(ctx, gitDir, nil, "fetch", "--no-tags", peerURL,
		"+refs/heads/*:refs/graft/peer-heads/*",
		"+refs/changes/*:refs/changes/*",
		"+refs/graft/cob/*:refs/graft/cob/*",
	)
	return err
}

// UnbundleToRef ingests a standard Git bundle (such as a thinkseek/spawn AgentReturn bundle) into bare ODB and points targetRef to its head.
func UnbundleToRef(ctx context.Context, gitDir string, bundleData []byte, targetRef string) (string, error) {
	tmp, err := os.CreateTemp(gitDir, "spawn-bundle-*.bundle")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(bundleData); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	out, err := MustRun(ctx, gitDir, nil, "bundle", "unbundle", tmpPath)
	if err != nil {
		return "", err
	}
	var headOID string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			headOID = fields[0]
			break
		}
	}
	if headOID == "" {
		return "", fmt.Errorf("bundle contained no refs")
	}
	if targetRef != "" {
		if err := UpdateRef(ctx, gitDir, targetRef, headOID, ""); err != nil {
			return "", err
		}
	}
	return headOID, nil
}
