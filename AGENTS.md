# AGENTS.md — `nwverse/graft`

Read [docs/SPINE.tree.md](docs/SPINE.tree.md) and [docs/ITERATION.tree.md](docs/ITERATION.tree.md) before making changes.

## Hard Rules

1. **Git API fidelity, AI-native internals**: Every feature must be reachable through standard Git wire protocol (`git clone/fetch/push`, push options, virtual refs) and/or the GitHub-aligned REST/SSE API. Never require custom client forks to use basic Git workflows.
2. **Absolute simplicity (`Less code == better`)**: Keep Go stdlib-first (zero external deps unless strictly justified). Prefer OS/Git primitives (`git upload-pack`, `git receive-pack`, `git merge-tree --write-tree`, `git diff-tree`) over reimplementing Git packfile plumbing. Delete unused code immediately.
3. **Closed ADTs & real wiring**: Separate sum types from product types; no loose boolean Cartesian products; wire every new capability end-to-end with real `git` CLI tests in the same commit.
4. **Storage & host hygiene**: Never store shadow clones, packfiles, or build caches inside the repo directory or `/tmp` on small root partitions; pass `--data-dir` (e.g. `/data01/graft-data`) and keep `GOCACHE` on a data disk.
5. **Zero noise & zero secrets**: Never commit secrets, tokens, private hostnames, or `Co-Authored-By` / AI attribution trailers.

## Build & Verify

```bash
./scripts/check.sh
```

On hosts where Go lives outside default `PATH` (e.g. N252):

```bash
PATH="/data00/spawn-toolchain/bin:$PATH" ./scripts/check.sh
```
