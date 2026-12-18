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
)

const ZeroOID = "0000000000000000000000000000000000000000"

type Ref struct {
	Name string `json:"name"`
	OID  string `json:"oid"`
}

type CommitMeta struct {
	OID         string   `json:"oid"`
	TreeOID     string   `json:"tree_oid"`
	Parents     []string `json:"parents"`
	AuthorName  string   `json:"author_name"`
	AuthorEmail string   `json:"author_email"`
	AuthorDate  string   `json:"author_date"`
	Subject     string   `json:"subject"`
	Body        string   `json:"body"`
}

type DiffSummary struct {
	Added    []string
	Modified []string
	Deleted  []string
	All      []string
}

type MergeResult struct {
	Clean         bool
	TreeOID       string
	ConflictPaths []string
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

// InitBare creates a bare repository configured for Smart HTTP v2, partial clone, push options, and proc-receive.
func InitBare(ctx context.Context, gitDir, defaultBranch, hooksDir string) error {
	if err := os.MkdirAll(filepath.Dir(gitDir), 0o755); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(gitDir, "HEAD")); err != nil {
		if _, err := MustRun(ctx, "", nil, "init", "--bare", "--initial-branch", defaultBranch, gitDir); err != nil {
			return err
		}
	}
	configs := [][2]string{
		{"http.receivepack", "true"},
		{"http.uploadpack", "true"},
		{"uploadpack.allowFilter", "true"},
		{"uploadpack.allowAnySHA1InWant", "true"},
		{"uploadpack.allowTipSHA1InWant", "true"},
		{"receive.advertisePushOptions", "true"},
		{"receive.procReceiveRefs", "refs/for/"},
		{"gc.auto", "0"},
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

func ListRefs(ctx context.Context, gitDir string) ([]Ref, error) {
	out, err := MustRun(ctx, gitDir, nil, "for-each-ref", "--format=%(objectname) %(refname)")
	if err != nil {
		return nil, err
	}
	var refs []Ref
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		oid, name, ok := strings.Cut(line, " ")
		if ok {
			refs = append(refs, Ref{Name: name, OID: oid})
		}
	}
	return refs, nil
}

func LsRemoteHeads(ctx context.Context, upstreamURL string) ([]Ref, error) {
	out, err := MustRun(ctx, "", nil, "ls-remote", "--heads", upstreamURL)
	if err != nil {
		return nil, err
	}
	var refs []Ref
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		oid, name, ok := strings.Cut(line, "\t")
		if ok {
			refs = append(refs, Ref{Name: name, OID: oid})
		}
	}
	return refs, nil
}

func CommitInfo(ctx context.Context, gitDir string, extraEnv []string, rev string) (CommitMeta, error) {
	out, err := MustRun(ctx, gitDir, extraEnv, "show", "-s",
		"--format=%H%x1f%T%x1f%P%x1f%an%x1f%ae%x1f%aI%x1f%s%x1f%b", rev)
	if err != nil {
		return CommitMeta{}, err
	}
	parts := strings.Split(out, "\x1f")
	if len(parts) < 8 {
		return CommitMeta{}, fmt.Errorf("unexpected commit format for %s", rev)
	}
	var parents []string
	if p := strings.TrimSpace(parts[2]); p != "" {
		parents = strings.Fields(p)
	}
	return CommitMeta{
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

// DiffPaths returns added, modified, and deleted paths between base and head.
// When base is empty or ZeroOID, diffs against the empty tree.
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

// MergeTree performs an in-memory ORT 3-way merge with zero worktrees.
// If mergeBase is set, treeA and treeB may be raw tree OIDs or commits.
func MergeTree(ctx context.Context, gitDir string, extraEnv []string, mergeBase, treeA, treeB string) (MergeResult, error) {
	args := []string{"merge-tree", "--write-tree", "--name-only", "--no-messages"}
	if mergeBase != "" {
		args = append(args, "--merge-base="+mergeBase)
	}
	args = append(args, treeA, treeB)
	out, stderr, code, err := Run(ctx, gitDir, extraEnv, args...)
	if code != 0 && code != 1 {
		return MergeResult{}, fmt.Errorf("git merge-tree failed (exit %d): %s", code, strings.TrimSpace(stderr))
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) == 0 || lines[0] == "" {
		return MergeResult{}, fmt.Errorf("git merge-tree returned empty output: %v", err)
	}
	res := MergeResult{Clean: code == 0, TreeOID: strings.TrimSpace(lines[0])}
	if code == 1 {
		for _, l := range lines[1:] {
			l = strings.TrimSpace(l)
			if l != "" {
				res.ConflictPaths = append(res.ConflictPaths, l)
			}
		}
	}
	return res, nil
}

// CommitTree creates a commit directly in the object store without a worktree.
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

// ReadBlob reads a file from a specific revision (e.g. trusted base commit) without checking out.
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

// AddedLines returns unified-0 diff output (added lines + file headers) for privacy/secret scanning.
func AddedLines(ctx context.Context, gitDir string, extraEnv []string, base, head string) (string, error) {
	if base == "" || base == ZeroOID {
		return MustRun(ctx, gitDir, extraEnv, "diff-tree", "-p", "-U0", "--no-color", "--root", head)
	}
	return MustRun(ctx, gitDir, extraEnv, "diff", "-U0", "--no-color", base, head)
}

// CommitMessagesInRange lists commit messages introduced in base..head (or just head when base is empty).
func CommitMessagesInRange(ctx context.Context, gitDir string, extraEnv []string, base, head string) (string, error) {
	spec := head
	if base != "" && base != ZeroOID {
		spec = base + ".." + head
	}
	return MustRun(ctx, gitDir, extraEnv, "log", "--format=%B%x1e", "-n", "100", spec)
}

// DirDiskBytes measures total regular file bytes inside a directory.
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
