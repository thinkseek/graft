package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// graft-git is a drop-in Git CLI wrapper compatible with GIT_TEST_INSTALLED.
// Standard Git invocations exec the underlying git binary with zero behavioral drift;
// `git graft ...` dispatches to the Graft AI-native CLI, and pushes with GRAFT_LEASE_ID
// automatically attach `-o graft.lease=<id>` for Control Plane fencing.
func main() {
	if len(os.Args) >= 2 && os.Args[1] == "graft" {
		graftBin, err := resolveGraftCLI()
		if err != nil {
			fmt.Fprintln(os.Stderr, "graft-git:", err)
			os.Exit(1)
		}
		argv := append([]string{"graft"}, os.Args[2:]...)
		if err := syscall.Exec(graftBin, argv, os.Environ()); err != nil {
			fmt.Fprintln(os.Stderr, "graft-git: exec graft:", err)
			os.Exit(1)
		}
		return
	}

	realGit, err := resolveRealGit()
	if err != nil {
		fmt.Fprintln(os.Stderr, "graft-git:", err)
		os.Exit(127)
	}

	argv := append([]string(nil), os.Args...)
	if os.Getenv("GRAFT_SERVER") != "" && os.Getenv("GRAFT_LEASE_ID") != "" {
		argv = maybeInjectLeasePushOption(argv, os.Getenv("GRAFT_LEASE_ID"))
	}

	if err := syscall.Exec(realGit, argv, os.Environ()); err != nil {
		fmt.Fprintln(os.Stderr, "graft-git: exec git:", err)
		os.Exit(127)
	}
}

func resolveGraftCLI() (string, error) {
	if p := os.Getenv("GRAFT_BIN"); p != "" {
		return p, nil
	}
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), "graft")
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			return cand, nil
		}
	}
	return exec.LookPath("graft")
}

func resolveRealGit() (string, error) {
	if p := os.Getenv("GRAFT_REAL_GIT"); p != "" {
		return p, nil
	}
	selfExe, _ := os.Executable()
	selfInfo, _ := os.Stat(selfExe)
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, "git")
		fi, err := os.Stat(cand)
		if err != nil || fi.IsDir() || fi.Mode()&0o111 == 0 {
			continue
		}
		if selfInfo != nil && os.SameFile(selfInfo, fi) {
			continue
		}
		return cand, nil
	}
	return "", fmt.Errorf("real git binary not found (set GRAFT_REAL_GIT or PATH)")
}

// maybeInjectLeasePushOption injects `-o graft.lease=<id>` right after the `push` subcommand
// unless the caller already passed a graft.lease push option or `--`.
func maybeInjectLeasePushOption(argv []string, leaseID string) []string {
	idx := findGitSubcommandIndex(argv)
	if idx < 0 || argv[idx] != "push" {
		return argv
	}
	for i := idx + 1; i < len(argv); i++ {
		if argv[i] == "--" {
			break
		}
		if strings.HasPrefix(argv[i], "--push-option=graft.lease=") || strings.HasPrefix(argv[i], "-ograft.lease=") {
			return argv
		}
		if (argv[i] == "-o" || argv[i] == "--push-option") && i+1 < len(argv) && strings.HasPrefix(argv[i+1], "graft.lease=") {
			return argv
		}
	}
	out := make([]string, 0, len(argv)+2)
	out = append(out, argv[:idx+1]...)
	out = append(out, "-o", "graft.lease="+leaseID)
	out = append(out, argv[idx+1:]...)
	return out
}

func findGitSubcommandIndex(argv []string) int {
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		if a == "--" {
			return -1
		}
		if !strings.HasPrefix(a, "-") {
			return i
		}
		switch a {
		case "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env":
			i++
		}
	}
	return -1
}
