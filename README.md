<div align="center">

# Graft

**Self-hosted AI-native Git relay & decentralized code asset node**

[English](README.md) | [简体中文](README.zh-CN.md)

[![Rust](https://img.shields.io/badge/Rust-zero--unsafe-orange.svg)](#benchmarks--conformance)
[![Git Conformance](https://img.shields.io/badge/git%2Fgit%20v2.52.0-30%2F30%20suites%20%C2%B7%201%2C718%20tests-brightgreen.svg)](docs/GIT-CONFORMANCE.tree.md)
[![Single Binary](https://img.shields.io/badge/deploy-single%20binary%20%C2%B7%20~50%20MiB%20RSS-blue.svg)](#quick-start)
[![License](https://img.shields.io/badge/license-Apache--2.0-lightgrey.svg)](Cargo.toml)

</div>

---

**Graft turns any personal machine or server into a standard Git repository relay and self-sovereign code asset node**: 100% compatible with standard `git` clients over Smart HTTP v2, SSH, `bundle-uri`, and Git LFS v1, while running an **Ed25519-signed overlay-delta chain** and **lossless 4-state peer convergence** inside a single zero-unsafe Rust binary.

## Why Run Your Own Git Relay

Centralized code hosts excel at public distribution, yet personal code sovereignty, low-latency local access, and high-concurrency multi-agent development expose five recurring bottlenecks:

| Bottleneck | What Breaks in Practice | How Graft Solves It |
| :--- | :--- | :--- |
| **Platform lock-in & rate limits** | API throttling, offline halts, and policies trapped inside one hosted forge | Every node owns a full bare Git ODB and signed collaboration objects (COBs); work and verify offline, then converge losslessly with GitHub or peers |
| **Concurrent collisions & trunk drift** | Parallel human/agent PRs pass individually yet break `main` on merge (**31.7%** observed drift rate on high-churn repos) | Built-in conflict radar (`radar`), worktree-free speculative merge train (`train`), and path/issue leases (`lease`) isolate conflicts before landing |
| **Repo bloat & slow cold clones** | Evidence/artifact branches pollute remote refs and force full-history fetches | Virtual ref views hide noisy branches by default; background geometric GC generates static Protocol v2 `bundle-uri` packs |
| **Missing pre-push safety & proof** | Secrets, oversized files, or forbidden trailers slip into remote history; out-of-order CI checks land stale heads | `pre-receive` quarantine scans every push; gate attestations bind exact `head_oid + policy_hash` with Ed25519 signatures |
| **Heavy self-hosting footprint** | Traditional Git forges require external databases, queues, and gigabytes of RAM | Single zero-unsafe Rust binary, zero external DB, one-command init, ~**50 MiB** steady-state RSS |

## Core Model: Sovereign Code Assets & Overlay-Delta Chain

Graft expresses code evolution and multi-node synchronization as two offline-verifiable contracts, letting every developer and agent hold verifiable, portable code assets locally.

### 1. Overlay-Delta Chain

Each participant holds an **Ed25519 keypair** $(pk, sk)$ (fingerprint `ed25519:<sha256(pk)[..8]>`). A repository state $S_k$ is uniquely identified by its content-addressed Git tree OID, monotonic anti-split-brain `FencingEpoch` $e_k$, and signed collaboration object set stored directly in Git (`refs/graft/cob/*`). Every change $\Delta_{k+1} = (\text{base}_{k+1},\; \text{patch}_{k+1},\; \text{policy}_{k+1},\; \sigma_{k+1})$ applies as a verified overlay delta on an exact base:

$$S_{k+1} = \text{Apply}\!\left(S_k,\; \Delta_{k+1}\right) \iff \text{Base}(\Delta_{k+1}) = S_k \;\land\; \text{Verify}_{pk}(\sigma_{k+1}) \;\land\; \text{Gate}(\Delta_{k+1}) = \text{Pass}$$

- **Self-sovereign & offline-verifiable**: signatures and tree hashes live inside standard Git objects, so any node holding the bare repository can independently verify the full history and gate proofs.
- **Anchored overlay transitions**: every transition pins exact base $S_k$ and policy hash; stale epochs are rejected fail-closed by persisted `FencingEpoch` watermarks.

### 2. Lossless 4-State Peer Convergence (`PeerReconcile`)

Personal nodes, team nodes, and GitHub act as equal peers. Node $i$ reconciles continuously with any peer $j$ through a closed 4-state `PeerRelation` without `--force` pushes or silent overwrites:

$$\text{Reconcile}\!\left(S^{(i)},\; S^{(j)}\right) = \begin{cases} S^{(i)} & S^{(i)} = S^{(j)} \quad (\text{Equal}) \\ \text{Push / Stage}\!\left(S^{(i)} \to j\right) & S^{(j)} \prec S^{(i)} \quad (\text{LocalAhead}) \\ \text{FastForward}\!\left(S^{(i)} \leftarrow S^{(j)}\right) & S^{(i)} \prec S^{(j)} \quad (\text{PeerAhead}) \\ \text{ArchiveMerge}\!\left(S^{(i)},\; S^{(j)}\right) & S^{(i)} \parallel S^{(j)} \quad (\text{Diverged}) \end{cases}$$

When a remote default branch enforces required status checks, `LocalAhead` automatically stages commits to `refs/heads/graft-sync/<branch>`, waits for external checks to pass, fast-forwards the protected branch, and cleans up the staging ref. True concurrent divergence is archived losslessly as a two-parent merge change preserving both histories.

## Architecture & Relay Topology

Graft separates a **thin Control Plane** (`graft-cp`, compile-time zero `git` dependency) from a **high-throughput Data Plane** (`graft-dp`, exclusive owner of bare Git ODBs, streaming LFS blobs, and CAS artifacts). Run both in a single process or split across hosts.

```mermaid
flowchart LR
  subgraph CLIENTS["Developers & Concurrent Agents (Standard Git / CLI / Web)"]
    DEV["Developer · git clone / push / lfs"]
    AGT["Agents · Push Options / Lease / Attestation"]
  end

  subgraph RELAY["Self-Hosted Graft Relay (Single Binary graftd)"]
    CP["Control Plane · graft-cp\nLeases · Conflict Radar · Merge Train\nEd25519 COBs · PeerReconcile · Web UI"]
    DP["Data Plane · graft-dp\nBare ODB · Virtual Refs · bundle-uri\nGit LFS v1 · Quarantine · FencingEpoch"]
    CP <-->|"Authenticated RPC + FencingEpoch"| DP
  end

  subgraph PEERS["Peer Network"]
    GH["GitHub / GitLab / Forgejo\nEqual · FastForward · graft-sync staging"]
    NODE["Other Personal / Team Graft Nodes\nrefs/heads/* + refs/graft/cob/*"]
  end

  DEV <-->|"Smart HTTP v2 / SSH / LFS"| DP
  AGT <-->|"REST API / SSE / Git"| CP
  AGT <-->|"Smart HTTP v2 / SSH / LFS"| DP
  DP <-->|"4-State Lossless Reconcile"| GH
  DP <-->|"Decentralized Git Sync"| NODE
```

## Relay Operating Modes

Configure each repository independently and transition incrementally:

| Mode | Best For | Behavior |
| :--- | :--- | :--- |
| **`shadow_read_only`** | Zero-risk observation of an existing remote | Incrementally mirrors upstream (`ETag 304` quota-free when unchanged) and serves fast clones, conflict radar, and speculative merge train locally |
| **`shadow_write_through`** | Shared upstream with local pre-push guardrails | Developers push feature branches to Graft; Graft runs quarantine scans and conflict radar locally, then forwards compliant branches upstream and opens PRs |
| **`primary`** (with `upstream_url`) | Sovereign personal/team Git hub | Lands changes locally in milliseconds and converges bidirectionally with GitHub or peer Graft nodes via `PeerReconcile` |

## Benchmarks & Conformance

All numbers are reproducible via `./scripts/bench-vs-github.sh` and `./scripts/run-git-suite.sh --mode httpd` (same-host paired measurements & live production steady state):

| Metric | Hosted GitHub Workflow | Graft Node | Measured Gain |
| :--- | ---: | ---: | :--- |
| **`git ls-remote --heads` latency** | `1,106 ms` | **`29 ms`** | **`38.1×` faster** |
| **Cold clone time** | `36.61 s` (`--depth=1`) | **`11.24 s`** (`bundle-uri`, 200 commits) | **`3.26×` faster with 200× history** |
| **Batch PR exact `Mergeability`** | `9,655 ms` (10 PRs / 11 calls) | **`16 ms`** (40 PRs / 1 call) | **`603×` faster** |
| **Exposed noisy evidence branches** | `311 / 987` refs | **`0` refs** | **100% filtered by virtual view** |
| **Pre-merge radar & merge train** | Discovered only after trunk breaks | **`~5 ms` cached / real-time isolation** | **Catches cross-PR drift pre-merge** |
| **Git protocol conformance** | — | **`git/git@v2.52.0` HTTPD `30/30` suites · `1,718/1,718` pass** | **Standard client compatibility + Git LFS v1** |
| **Footprint & safety** | — | **Zero-unsafe Rust · `~50 MiB` RSS · `/metrics < 1 ms`** | **Lightweight 24/7 personal daemon** |

## Quick Start

### 1. Build from Source

Requires Rust (`1.85+`, Edition 2024) and system `git` (`2.45+` recommended):

```bash
git clone https://github.com/thinkseek/graft.git
cd graft
cargo build --release --bins
# Binaries: target/release/{graftd,graft,graft-git}
```

### 2. Initialize & Start Your Personal Git Relay

One-command initialization creates `data/`, `logs/`, `config/graftd.json`, and `0600` SHA-256 token files:

```bash
./target/release/graftd init --home ~/.graft --listen 127.0.0.1:8420
GRAFT_HOME=~/.graft ./target/release/graftd
```

Open the built-in Web console at `http://127.0.0.1:8420/` and load your admin token for the CLI:

```bash
export GRAFT_SERVER=http://127.0.0.1:8420
export GRAFT_TOKEN="$(cat ~/.graft/config/admin.token)"
```

### 3. Connect an Existing Repository

```bash
# Option A: Primary local relay with lossless bidirectional GitHub sync
./target/release/graft repo create \
  --repo you/project \
  --mode primary \
  --upstream https://github.com/you/project.git

./target/release/graft peer sync you/project
./target/release/graft peer status you/project

# Option B: Read-only shadow mirror of any upstream repository
./target/release/graft shadow sync \
  --repo owner/repo \
  --upstream https://github.com/owner/repo.git

# Inspect conflict radar, speculative merge train, and node metrics
./target/release/graft radar --repo owner/repo
./target/release/graft train --repo owner/repo
./target/release/graft metrics
```

Use any standard `git` or `git-lfs` client directly against your relay with zero client plugins:

```bash
git clone http://127.0.0.1:8420/you/project.git
```

### 4. Split Control-Plane / Data-Plane Deployment (Optional)

```bash
# Control Plane (zero local git dependency)
graftd --role control-plane --listen 127.0.0.1:8420 --data-dir ./graft-cp \
  --dp-url http://127.0.0.1:8421 --internal-token "$INTERNAL_TOKEN"

# Data Plane (bare ODB, Smart HTTP v2, Git LFS v1, static bundles)
graftd --role data-plane --listen 127.0.0.1:8421 --data-dir ./graft-dp \
  --cp-url http://127.0.0.1:8420 --internal-token "$INTERNAL_TOKEN"
```

### 5. Run Verification & Git Conformance Suites

```bash
# Format, Clippy, ADT/zero-unsafe guards, full unit + E2E tests (including Git LFS)
./scripts/check.sh

# Upstream git/git@v2.52.0 HTTPD conformance suite (30 suites / 1,718 tests)
./scripts/run-git-suite.sh --mode httpd
```

## Documentation

| Category | Document | Scope |
| :--- | :--- | :--- |
| **Architecture** | [docs/SPINE.tree.md](docs/SPINE.tree.md) | Domain spine, closed ADTs, pain-point mapping, and capability proof tree |
| | [docs/CONTROL-DATA-PLANE.tree.md](docs/CONTROL-DATA-PLANE.tree.md) | Control/Data plane contract, `FencingEpoch` write fence, and batch `merge-tree` |
| | [docs/CHAIN-SPEC.tree.md](docs/CHAIN-SPEC.tree.md) | Chained verification and evolution specification |
| **Decentralization RFCs** | [docs/rfcs/RFC-001-decentralized-graft.md](docs/rfcs/RFC-001-decentralized-graft.md) | Decentralization boundaries, CAP/CRDT split, and federation roadmap |
| | [docs/rfcs/RFC-002-decentralized-spawn-core.md](docs/rfcs/RFC-002-decentralized-spawn-core.md) | Ed25519 COBs, `QuorumCert` failover, and worktree-free bundle ingest |
| **Benchmarks & Proof** | [docs/BENCHMARK.tree.md](docs/BENCHMARK.tree.md) | Three-tier Graft vs GitHub proof formula and paired measurements |
| | [docs/GIT-CONFORMANCE.tree.md](docs/GIT-CONFORMANCE.tree.md) | Pinned `git/git@v2.52.0` conformance harness and full scoreboard |
| | [docs/RUST-AB-BENCHMARK.tree.md](docs/RUST-AB-BENCHMARK.tree.md) | Go → Rust paired A/B benchmarks and zero-violation ADT proof |
| | [docs/VERIFICATION.tree.md](docs/VERIFICATION.tree.md) | `Done(I) ⇔ V0 ∧ V1 ∧ V2(I) ∧ V3(I)` convergence contract |
| **Operations** | [docs/ITERATION.tree.md](docs/ITERATION.tree.md) | Three-phase shadow rollout and operational loop |
| | [docs/RELEASE.md](docs/RELEASE.md) | Cross-platform release packaging and atomic systemd upgrades |
| | [AGENTS.md](AGENTS.md) | Minimal execution and verification guide for coding agents |
