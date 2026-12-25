<div align="center">

# Graft

**自托管 AI-Native Git 中转站与去中心化代码资产节点**

[English](README.md) | [简体中文](README.zh-CN.md)

[![Rust](https://img.shields.io/badge/Rust-zero--unsafe-orange.svg)](#实测基准与一致性)
[![Git Conformance](https://img.shields.io/badge/git%2Fgit%20v2.52.0-30%2F30%20suites%20%C2%B7%201%2C718%20tests-brightgreen.svg)](docs/GIT-CONFORMANCE.tree.md)
[![Single Binary](https://img.shields.io/badge/deploy-single%20binary%20%C2%B7%20~50%20MiB%20RSS-blue.svg)](#5-分钟快速开始)
[![License](https://img.shields.io/badge/license-Apache--2.0-lightgrey.svg)](Cargo.toml)

</div>

---

**Graft 把任意个人主机或服务器变成标准 Git 仓库中转站与自主代码资产节点**：对外完全兼容标准 `git` 与 `git-lfs` 客户端（Smart HTTP v2、SSH、`bundle-uri`、Git LFS v1），对内以 **Ed25519 私钥签章的覆盖增量链** 与 **四态无损对等收敛** 承接本地高频读写、合前安全扫描、并发防撞、投机合并列车与跨平台同步。

## 为什么需要自己的 Git 中转站

中心化代码托管平台适合公开分发与社区协作，但在个人代码主权、本地低延迟访问与高并发多 Agent 协作下会持续暴露五类结构性瓶颈：

| 痛点维度 | 典型现象 | Graft 中转站提供的解法 |
| :--- | :--- | :--- |
| **平台耦合与限流** | API 限流、断网即停工、审批与策略数据锁死在单一平台 | 每个节点持有完整裸 ODB 与签名协作记录，离线照常读写验签，恢复后与 GitHub 或其他节点对等收敛 |
| **高并发踩踏与主干漂移** | 多人/多 Agent 并发提 PR 时各自测绿、合入主干后互相打红（高频实测回归率 **31.7%**） | 内置冲突雷达 `radar`、零 worktree 投机合并列车 `train` 与路径/任务租约 `lease`，在合入前隔离冲突 |
| **仓库膨胀与慢克隆** | 证据分支与大二进制对象污染远端引用，每次 `git clone` 被迫拉取全量冗余历史 | 虚拟 Ref 视图自动隐藏冗余证据分支，后台周期几何压缩并自动签发 Protocol v2 `bundle-uri`，大文件直走标准 Git LFS v1 |
| **合前安全与可信证明缺失** | 明文密钥、大文件或非法署名易滑入远端历史；CI 状态乱序导致旧提交误合 | `pre-receive` 阶段执行全量扫描与路径策略拦截，门禁结果以 Ed25519 绑定精确 `head_oid + policy_hash` |
| **自托管运维门槛高** | 传统自建 Git 服务依赖数据库集群、消息队列与高内存常驻 | 纯 Rust 单二进制、零外部数据库、零 `unsafe`，单机一行初始化起服，生产稳态内存约 **50 MiB** |

## 核心模型：代码资产与覆盖增量链

Graft 将代码演进与跨节点同步收束为两条可离线复验的数学契约，使每个开发者与每个 Agent 都能在本地持有可验证、可流转的代码资产。

### 1. 覆盖增量链（Overlay-Delta Chain）

每个参与者持有独立的 **Ed25519 密钥对** $(pk, sk)$（指纹格式 `ed25519:<sha256(pk)[..8]>`）。仓库的任一状态 $S_k$ 由内容寻址树哈希、单调防脑裂纪元 $e_k$（`FencingEpoch`）与签名协作对象集合（COB，存入 Git `refs/graft/cob/*`）唯一确定。每次变更 $\Delta_{k+1} = (\text{base}_{k+1},\; \text{patch}_{k+1},\; \text{policy}_{k+1},\; \sigma_{k+1})$ 是叠加在确定基线之上的覆盖增量：

$$S_{k+1} = \text{Apply}\!\left(S_k,\; \Delta_{k+1}\right) \iff \text{Base}(\Delta_{k+1}) = S_k \;\land\; \text{Verify}_{pk}(\sigma_{k+1}) \;\land\; \text{Gate}(\Delta_{k+1}) = \text{Pass}$$

- **可持有与可离线复验**：私钥签名与树哈希固化在标准 Git 对象库内，任何节点拿到裸仓即可离线复验整条历史与门禁签章。
- **确定基线上的增量覆盖**：每次提交锚定精确基线 $S_k$ 并通过策略与门禁校验，旧纪元写请求由落盘 `FencingEpoch` 栅栏硬拒。

### 2. 四态无损对等收敛（PeerReconcile）

个人节点、团队节点与 GitHub 处于平等位置。节点 $i$ 与任意对等节点 $j$ 之间通过封闭四态 `PeerRelation` 持续自动收敛，全程禁止 `--force` 强推与强制覆盖主干：

$$\text{Reconcile}\!\left(S^{(i)},\; S^{(j)}\right) = \begin{cases} S^{(i)} & S^{(i)} = S^{(j)} \quad (\text{Equal}) \\ \text{Push / Stage}\!\left(S^{(i)} \to j\right) & S^{(j)} \prec S^{(i)} \quad (\text{LocalAhead}) \\ \text{FastForward}\!\left(S^{(i)} \leftarrow S^{(j)}\right) & S^{(i)} \prec S^{(j)} \quad (\text{PeerAhead}) \\ \text{ArchiveMerge}\!\left(S^{(i)},\; S^{(j)}\right) & S^{(i)} \parallel S^{(j)} \quad (\text{Diverged}) \end{cases}$$

当远端主干开启受保护分支检查时，`LocalAhead` 会自动暂存至 `refs/heads/graft-sync/<branch>` 触发外部必选检查，验证通过后自动快进上游主干并清理暂存引用；出现双方并发推进分歧时自动无损归档为双亲合并变更，保留双方全部提交。

## 系统架构与中转拓扑

Graft 在编译期严格分离**薄控制面**（`graft-cp`，零 `git` 子进程调用）与**高吞吐数据面**（`graft-dp`，独占裸 Git ODB、流式 Git LFS 存储与 CAS 制品存储），支持单进程一体运行，也支持跨主机拆分部署。

```mermaid
flowchart LR
  subgraph CLIENTS["开发者与多 Agent（标准 Git / CLI / Web）"]
    DEV["开发者 · git clone / push / lfs"]
    AGT["并发 Agent · Push Options / Lease / Attestation"]
  end

  subgraph RELAY["自托管 Graft 中转站（单二进制 graftd）"]
    CP["控制面 graft-cp\n租约 · 冲突雷达 · 投机合并列车\nEd25519 COB · PeerReconcile · Web UI"]
    DP["数据面 graft-dp\n裸 ODB · 虚拟 Ref 视图 · bundle-uri\nGit LFS v1 · 安全扫描 · FencingEpoch"]
    CP <-->|"Authenticated RPC + FencingEpoch"| DP
  end

  subgraph PEERS["对等节点网络"]
    GH["GitHub / GitLab / Forgejo\nEqual · FastForward · graft-sync 暂存"]
    NODE["其他个人 / 团队 Graft 节点\nrefs/heads/* + refs/graft/cob/*"]
  end

  DEV <-->|"Smart HTTP v2 / SSH / LFS"| DP
  AGT <-->|"REST API / SSE / Git"| CP
  AGT <-->|"Smart HTTP v2 / SSH / LFS"| DP
  DP <-->|"四态无损对等收敛"| GH
  DP <-->|"去中心化 Git 互推"| NODE
```

## 三种中转运行模式

可按仓库维度独立配置运行模式，随时渐进切换：

| 模式 | 适用场景 | 数据流与行为 |
| :--- | :--- | :--- |
| **`shadow_read_only`** | 零侵入观测现有远端仓库 | 定时增量拉取上游（支持 `ETag 304` 零配额消耗），在本地提供极速克隆、冲突雷达与投机合并列车演算 |
| **`shadow_write_through`** | 团队共享远端、本地前置护栏 | 开发者向本地 Graft 推送特性分支；本地拦截密钥泄露、评估冲突雷达后自动透传分支并创建上游 PR |
| **`primary`**（配 `upstream_url`） | 自有 Git 主中转站与多机协作 | 变更在本地内环毫秒级落盘并由 `PeerReconcile` 自动与 GitHub 或对等节点双向无损同步 |

## 实测基准与一致性

所有数据均可通过仓库内脚本复现（`./scripts/bench-vs-github.sh`、`./scripts/run-git-suite.sh --mode httpd`），以下为同机配对实测与生产稳态观测结果：

| 指标 | 传统托管工作流（GitHub） | Graft 节点 | 实测收益 |
| :--- | ---: | ---: | :--- |
| **`git ls-remote --heads` 延迟** | `1,106 ms` | **`29 ms`** | **`38.1×` 更快** |
| **冷克隆耗时** | `36.61 s`（`--depth=1`） | **`11.24 s`**（`bundle-uri` 含 200 提交） | **`3.26×` 更快且含 200 倍历史** |
| **批量 PR 精确 `Mergeability`** | `9,655 ms`（10 PR / 11 次请求） | **`16 ms`**（40 PR / 1 次请求） | **`603×` 更快** |
| **客户端可见垃圾分支数** | `311 / 987` 条 | **`0` 条** | **虚拟视图彻底过滤** |
| **合前冲突雷达与投机合并列车** | 合入后打红才暴露 | **`~5 ms` 命中缓存 / 实时隔离冲突** | **合前阻断主干漂移** |
| **上游 Git 协议一致性** | — | **`git/git@v2.52.0` HTTPD `30/30` 套件 · `1,718/1,718` 通过** | **标准客户端兼容 + Git LFS v1** |
| **常驻资源与安全基线** | — | **零 `unsafe` Rust · 稳态 `VmRSS ~50 MiB` · `/metrics < 1 ms`** | **轻量单机可长期常驻** |

## 5 分钟快速开始

### 1. 编译安装

需要 Rust 工具链（`1.85+`，Edition 2024）与系统 `git`（建议 `2.45+`）：

```bash
git clone https://github.com/thinkseek/graft.git
cd graft
cargo build --release --bins
# 产物位于 target/release/{graftd,graft,graft-git}
```

### 2. 初始化并启动你的个人 Git 中转站

单目录一键初始化会生成 `data/`、`logs/`、`config/graftd.json` 与 `0600` 权限的 SHA-256 令牌账本：

```bash
./target/release/graftd init --home ~/.graft --listen 127.0.0.1:8420
GRAFT_HOME=~/.graft ./target/release/graftd
```

启动后可直接访问内建 Web 控制台 `http://127.0.0.1:8420/`，并读取 `~/.graft/config/admin.token` 作为 CLI 鉴权令牌：

```bash
export GRAFT_SERVER=http://127.0.0.1:8420
export GRAFT_TOKEN="$(cat ~/.graft/config/admin.token)"
```

### 3. 接入现有仓库并作为中转站使用

```bash
# 方式 A：接入为本地主写 + GitHub 对等无损同步中转站
./target/release/graft repo create \
  --repo you/project \
  --mode primary \
  --upstream https://github.com/you/project.git

# 触发一次即时对等同步并查看收敛状态
./target/release/graft peer sync you/project
./target/release/graft peer status you/project

# 方式 B：以只读影子模式观测任意上游仓库
./target/release/graft shadow sync \
  --repo owner/repo \
  --upstream https://github.com/owner/repo.git

# 查看跨变更冲突雷达、投机合并列车与节点健康指标
./target/release/graft radar --repo owner/repo
./target/release/graft train --repo owner/repo
./target/release/graft metrics
```

任意标准 `git` 或 `git-lfs` 客户端直接指向本地中转地址即可拉取与推送，无需安装插件：

```bash
git clone http://127.0.0.1:8420/you/project.git
```

### 4. 控制面 / 数据面分离部署（可选）

```bash
# 控制面节点（无本地 git 依赖）
graftd --role control-plane --listen 127.0.0.1:8420 --data-dir ./graft-cp \
  --dp-url http://127.0.0.1:8421 --internal-token "$INTERNAL_TOKEN"

# 数据面节点（托管裸 ODB、Smart HTTP v2 与 Git LFS v1）
graftd --role data-plane --listen 127.0.0.1:8421 --data-dir ./graft-dp \
  --cp-url http://127.0.0.1:8420 --internal-token "$INTERNAL_TOKEN"
```

### 5. 运行本地全量门禁与 Git 一致性测试

```bash
# 格式、Clippy、ADT/零 unsafe 边界守护、全量单元与 E2E 测试（含 Git LFS）
./scripts/check.sh

# 上游 git/git@v2.52.0 HTTPD 协议一致性套件（30 套件 / 1,718 用例）
./scripts/run-git-suite.sh --mode httpd
```

## 文档索引

| 类别 | 文档 | 说明 |
| :--- | :--- | :--- |
| **核心架构** | [docs/SPINE.tree.md](docs/SPINE.tree.md) | 领域主心骨、封闭 ADT、痛点映射与能力证明树 |
| | [docs/CONTROL-DATA-PLANE.tree.md](docs/CONTROL-DATA-PLANE.tree.md) | 控制面 / 数据面拆分契约、`FencingEpoch` 写栅栏与批量 `merge-tree` |
| | [docs/CHAIN-SPEC.tree.md](docs/CHAIN-SPEC.tree.md) | 链式验证与演进规约 |
| **去中心化 RFC** | [docs/rfcs/RFC-001-decentralized-graft.md](docs/rfcs/RFC-001-decentralized-graft.md) | 去中心化边界、CAP/CRDT 拆分与联邦架构讨论 |
| | [docs/rfcs/RFC-002-decentralized-spawn-core.md](docs/rfcs/RFC-002-decentralized-spawn-core.md) | Ed25519 COB、`QuorumCert` 切主与 Bundle 零 worktree 接入 |
| **基准与验证** | [docs/BENCHMARK.tree.md](docs/BENCHMARK.tree.md) | Graft vs GitHub 三层量化证明体系与实测成绩单 |
| | [docs/GIT-CONFORMANCE.tree.md](docs/GIT-CONFORMANCE.tree.md) | 上游 `git/git@v2.52.0` 一致性测试基线与实跑结果 |
| | [docs/RUST-AB-BENCHMARK.tree.md](docs/RUST-AB-BENCHMARK.tree.md) | Go → Rust 配对 A/B 实验与 `0/0/0/0/0/0` ADT 零违例实证 |
| | [docs/VERIFICATION.tree.md](docs/VERIFICATION.tree.md) | `Done(I) ⇔ V0 ∧ V1 ∧ V2(I) ∧ V3(I)` 唯一验证公式 |
| **迭代与运维** | [docs/ITERATION.tree.md](docs/ITERATION.tree.md) | Shadow 三阶段演进与日常闭环流程 |
| | [docs/RELEASE.md](docs/RELEASE.md) | 跨平台发布打包与零中断 systemd 升级指南 |
| | [AGENTS.md](AGENTS.md) | 面向协作 Agent 的最小执行与验证守则 |
