# Graft (`thinkseek/graft`)

> 奶娃宇宙（`nwverse`）的 AI-Native 代码管理平台：**对外 100% 对齐 Git 协议与 Git/Forge API，对内采用「薄控制面 × 高吞吐数据面」分离架构，专为高并发多 Agent 协作重写存储视图、准入、合并与验证引擎。**
> 首个目标仓：[`nwverse/persona`](https://github.com/nwverse/persona)（Shadow 影子实证优先，渐进切流）。

## 为什么做 Graft（来自 `nwverse/persona` 的实证痛点）

`nwverse/persona` 实测快照（`2026-12-18`）：

- **2.44 GB 仓库 / 982 条远端分支**：其中 `artifacts/*`（268）+ `pr-assets/*`（33）+ `screenshots/*`（5）+ `evidence/*`（3）+ `assets/*`（2）共 **311 条二进制证据分支**占 ~940 MiB（接近 `main` 全部历史 490 MiB 的 2 倍），每次标准 `git clone` 被迫拉全量垃圾。
- **~10 PR/小时（~240 PR/天，累计 34,728+ PR/Issue）**：**63 条最新 Open Issue 中 20 条（31.7%）** 属于“PR 各自测绿、合上 `main` 后打红”的主干漂移回归（`Since #...`、Web `FIRST_SCREEN_BUDGET`、`archguard`、`doc_paths`、`wire_types`、`sleep_ratchet`）。
- **并发 Agent 踩踏与外挂膨胀**：共享克隆引发 `FETCH_HEAD` / `origin/main` 竞态（`#2705`/`#16759`/`#10584`），外部叠写 14 个 `pr_watch*.py`、`main_watch.py`、`merge_verify.py` 与 19 KB 人工评论抢占规范（`Claim:` / 24h TTL）。
- **GitHub API 限流与状态失真**：分钟级轮询撞限流、`mergeable: UNKNOWN` 抖动、check run 乱序（`#34709`）、无法持有私密扫描规则。

Graft 的核心策略：**所有现有 Agent 与工具继续讲标准 Git（Protocol v2 / Push Options / `proc-receive` / `bundle-uri`）与 REST/Persona API，零客户端改造；全部 AI-Native 能力在薄控制面与高吞吐数据面内部闭环。**

## 文档索引（SSOT，零重复）

- [docs/SPINE.tree.md](docs/SPINE.tree.md) — **主心骨**：封闭 ADT、10 大 `persona` 痛点映射、包拓扑与 1:1 能力证明树。
- [docs/CONTROL-DATA-PLANE.tree.md](docs/CONTROL-DATA-PLANE.tree.md) — **控制面 / 数据面架构**：基于上游 `git/git` 源码与 `persona`/`spawn` 平台的平面拆分、RPC 契约、`FencingEpoch` 写栅栏与 Reftable/批量 `merge-tree --stdin`/`bundle-uri` 设计。
- [docs/ITERATION.tree.md](docs/ITERATION.tree.md) — **迭代流程**：Shadow 三阶段演进、自动化门禁与日常闭环规约。
- [docs/GIT-CONFORMANCE.tree.md](docs/GIT-CONFORMANCE.tree.md) — **Git 全量测试套件一致性参考 (`ref`)**：锁定上游 `git/git@v2.52.0` 测试基线、`graftd httpd-compat` + `cmd/graft-git` 接入与实跑成绩单。
- [docs/VERIFICATION.tree.md](docs/VERIFICATION.tree.md) — **唯一验证公式共识**：`Done(I) ⇔ V0 ∧ V1 ∧ V2(I) ∧ V3(I)` 收敛公理与认领/结案规约。
- [docs/BENCHMARK.tree.md](docs/BENCHMARK.tree.md) — **Graft vs GitHub 量化证明体系**：三层递进证明公式与 N252 同机配对实测成绩单（复跑 `./scripts/bench-vs-github.sh`）。
- [docs/RUST-AB-BENCHMARK.tree.md](docs/RUST-AB-BENCHMARK.tree.md) — **Go → Rust 交错配对 A/B 实验与 ADT 切仓实证**：3 轮交错配对数据（`V1` 快 1.38×、启动快 3.46×、内存 -58%、`/train` 快 1.78×）与 `0/0/0/0/0/0` ADT 零违例证明。
- [docs/RELEASE.md](docs/RELEASE.md) — **解耦式跨平台发布指南**：发版专用 `scripts/release.sh`（日常开发与 CI 仅编原生目标，零耦合）。
- [docs/BACKLOG.tree.md](docs/BACKLOG.tree.md) — **全量 Open Issue 关系图与证据链索引**：8 大 Epic × 37 个 Sub-Issue 的父子关系、前置依赖与并行认领入口。
- [docs/rfcs/RFC-001-decentralized-graft.md](docs/rfcs/RFC-001-decentralized-graft.md) — **RFC-001 讨论稿**：Graft 去中心化可行性、CAP/CRDT 边界拆分与联邦演进路线。
- [docs/rfcs/RFC-002-decentralized-spawn-core.md](docs/rfcs/RFC-002-decentralized-spawn-core.md) — **RFC-002 演进方案**：将去中心化 Graft 作为 `thinkseek/spawn` 核心代码与合并组件（Ed25519 COB / Quorum 切主 / `AgentReturn` Bundle 接入）。
- [AGENTS.md](AGENTS.md) — 面向代理的最小执行与验证守则。

## 快速开始

```bash
# 运行全部门禁（含平面导入边界守护 + 真实 CP/DP 双进程分离模式下的全量 Git E2E）
./scripts/check.sh

# 运行上游 git/git@v2.52.0 一致性测试套件（HTTPD 30 套件 / 全量 1,025 套件 / Reftable 全量）
./scripts/run-git-suite.sh --mode httpd
./scripts/run-git-suite.sh --mode all --jobs 64

# 方式 A：单机一体模式（CP + DP 同进程，代码与接口仍严格按双面契约解耦；systemd 常驻模板见 deploy/systemd/graftd.service）
graftd --role all-in-one --listen 127.0.0.1:8420 --data-dir /data01/graft/data --shadow-interval 2m --shadow-depth 200 --shadow-max-prs 40

# 方式 B：控制面 / 数据面分离部署（如 gcp-edge 跑控制面，N252 跑数据面）
graftd --role control-plane --listen 127.0.0.1:8420 --data-dir /data01/graft-cp --dp-url http://127.0.0.1:8421 --internal-token "$TOKEN"
graftd --role data-plane    --listen 127.0.0.1:8421 --data-dir /data01/graft-dp --cp-url http://127.0.0.1:8420 --internal-token "$TOKEN"

# 影子同步 nwverse/persona 并实时查看冲突雷达与投机合并列车
graft shadow sync --server http://127.0.0.1:8420 --repo nwverse/persona --upstream https://github.com/nwverse/persona.git
graft radar --server http://127.0.0.1:8420 --repo nwverse/persona
graft train --server http://127.0.0.1:8420 --repo nwverse/persona

# 任意标准 git 客户端直接克隆/拉取/推送（指向数据面地址，默认走虚拟 Ref 视图零垃圾分支）
git clone http://127.0.0.1:8421/nwverse/persona.git
```
