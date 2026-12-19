# AGENTS.md — `thinkseek/graft`

Read [docs/SPINE.tree.md](docs/SPINE.tree.md), [docs/CONTROL-DATA-PLANE.tree.md](docs/CONTROL-DATA-PLANE.tree.md), [docs/VERIFICATION.tree.md](docs/VERIFICATION.tree.md), [docs/RUST-AB-BENCHMARK.tree.md](docs/RUST-AB-BENCHMARK.tree.md), [docs/RELEASE.md](docs/RELEASE.md), and [docs/BACKLOG.tree.md](docs/BACKLOG.tree.md) before making changes.

## Hard Rules

1. **Compile-time Control Plane / Data Plane boundary**: `crates/graft-cp` MUST NEVER depend on `crates/graft-dp` or spawn `git` subprocesses. All Git ODB, Smart HTTP v2, quarantine scanning, batch `merge-tree --stdin`, and CAS artifact operations live in `crates/graft-dp`, bridged exclusively via `graft-core::traits::{DataPlaneClient, ControlPlaneClient}` and `graft-core::wire`.
2. **Closed ADT & zero-unsafe constitution**: Every crate declares `#![forbid(unsafe_code)]`. `python3 -I scripts/check-adt.py` enforces `tagged_unit_variant=0`, `bool_cartesian_struct=0`, `dead_or_unused=0`, `too_many_lines=0`, `too_many_arguments=0`, and `unsafe=0`.
3. **Git API fidelity, AI-native internals**: Every feature must be reachable through standard Git wire protocol (Smart HTTP v2, push options, `proc-receive`, `bundle-uri`) and/or GitHub-aligned + Persona-aligned + Spawn REST/SSE APIs.
4. **Decoupled release cross-compilation**: Daily dev/test (`./scripts/check.sh`) builds native host targets ONLY. Cross-platform release packaging is strictly isolated in `./scripts/release.sh` ([docs/RELEASE.md](docs/RELEASE.md)).
5. **Storage & commit hygiene**: Never store shadow clones, bare ODBs, or Cargo target dirs inside the source tree; isolate `CARGO_TARGET_DIR` on a data disk (e.g. `/data01`). Never commit secrets, tokens, or `Co-Authored-By` / AI attribution trailers.

## Build & Verify

```bash
./scripts/check.sh                      # V0: fmt + clippy -D warnings + ADT gate + CP zero-DP + workspace tests + native release build
./scripts/run-git-suite.sh --mode httpd # V1: upstream git/git@v2.52.0 30 HTTPD suites (1,718 subtests)
./scripts/release.sh --target native    # Release-only packager (decoupled from dev/test)
```
