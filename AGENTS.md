# AGENTS.md — `nwverse/graft`

Read [docs/SPINE.tree.md](docs/SPINE.tree.md), [docs/CONTROL-DATA-PLANE.tree.md](docs/CONTROL-DATA-PLANE.tree.md), [docs/ITERATION.tree.md](docs/ITERATION.tree.md), [docs/GIT-CONFORMANCE.tree.md](docs/GIT-CONFORMANCE.tree.md), [docs/VERIFICATION.tree.md](docs/VERIFICATION.tree.md), and [docs/BACKLOG.tree.md](docs/BACKLOG.tree.md) before making changes.

## Hard Rules

1. **Strict Control Plane / Data Plane boundary**: `internal/controlplane` MUST NEVER import `internal/gitexec` or touch `.git` files / binary artifacts on disk. All Git ODB, Smart HTTP v2, quarantine scanning, batch `merge-tree --stdin`, and CAS artifact operations live in `internal/dataplane`, bridged exclusively via `internal/wire`.
2. **Git API fidelity, AI-native internals**: Every feature must be reachable through standard Git wire protocol (Smart HTTP v2, push options, `proc-receive`, `bundle-uri`) and/or GitHub-aligned + Persona-aligned REST/SSE APIs.
3. **Absolute simplicity (`Less code == better`)**: Keep Go stdlib-first (zero external deps in `go.mod`). Prefer upstream Git primitives (`reftable`, `merge-tree --stdin`, `commit-graph`, `upload-pack`, `receive-pack`) over reinventing packfile plumbing. Delete replaced code immediately.
4. **Storage & host hygiene**: Never store shadow clones, bare ODBs, or build caches inside the source tree or small `/` partitions; pass `--data-dir` on a data disk (e.g. `/data01/graft-data`).
5. **Zero noise & zero secrets**: Never commit secrets, tokens, private hostnames, or `Co-Authored-By` / AI attribution trailers.

## Build & Verify

```bash
./scripts/check.sh
./scripts/run-git-suite.sh --mode httpd
```

On hosts where Go lives outside default `PATH` (e.g. N252):

```bash
PATH="/data00/spawn-toolchain/bin:$PATH" ./scripts/check.sh
```
