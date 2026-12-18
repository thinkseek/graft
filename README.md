# Graft (`nwverse/graft`)

> 奶娃宇宙（`nwverse`）的 AI-Native 代码管理平台：**对外 100% 对齐 Git 协议与 Git/Forge API，对内专为高并发多 Agent 协作重写存储视图、准入、合并与验证引擎。**
> 首个目标仓：[`nwverse/persona`](https://github.com/nwverse/persona)（先以 Shadow 模式无侵入接入实证收益，再渐进承接读写与合并）。

## 为什么做 Graft（来自 `nwverse/persona` 的实证痛点）

`nwverse/persona` 当前运行在 Git + GitHub 之上，已达到传统人肉协作工作流的极限（实测快照 `2026-12-18`）：

- **2.44 GB 仓库 / 982 条远端分支**：其中 `artifacts/*`（268）+ `pr-assets/*`（33）+ `screenshots/*`（5）+ `evidence/*`（3）+ `assets/*`（2）共 **311 条二进制证据分支**占 ~940 MiB（接近 `main` 全部历史 490 MiB 的 2 倍），每次标准 `git clone` 被迫拉全量垃圾。
- **~10 PR/小时（~240 PR/天，累计 34,728+ PR/Issue）**：`main` 每几分钟前进一次，**63 条最新 Open Issue 中 20 条（31.7%）** 属于“PR 各自测绿、合上 `main` 后打红”的漂移回归（`Since #...`、Web `FIRST_SCREEN_BUDGET` 争抢、`archguard`、`doc_paths`、`wire_types`、`sleep_ratchet`）。
- **并发 Agent 踩踏与外挂补丁膨胀**：多 Agent 共享工作区/克隆触发 `FETCH_HEAD` 与 `origin/main` 竞争（`#2705`/`#16759`/`#10584`），被迫在 Git 外部叠写 `merge-pr.sh` 文件锁、14 个 `pr_watch*.py`、`main_watch.py`、`merge_verify.py` 及 19 KB 人工评论抢占规范（`Claim:` / 24h 过期）。
- **GitHub API 限流与状态失真**：分钟级轮询撞 rate limit、`mergeable: UNKNOWN` 抖动、check run 重试乱序、无法持有组织私密扫描规则。

Graft 的核心设计：**所有现有 Agent（Claude Code / Codex / AGY / herdr / Orca / `git` / `gh` / Persona `code_host`）继续讲标准 Git，不用改客户端；行为差异全部由服务端 AI-Native 内核承接。**

## 文档索引（SSOT，零重复）

- [docs/SPINE.tree.md](docs/SPINE.tree.md) — **主心骨**：封闭 ADT 领域模型、10 大 `persona` 痛点映射矩阵、Git 对齐 API 契约 vs AI-Native 内部引擎、能力证明树。
- [docs/ITERATION.tree.md](docs/ITERATION.tree.md) — **迭代流程**：Shadow 影子三阶段演进（Phase 0/1/2）、客观验收门禁、防写肥红线与日常迭代闭环。
- [AGENTS.md](AGENTS.md) — 面向人机协作代理的最小执行规约与本地验证入口。

## 快速开始

```bash
# 运行全部单元测试与真实 git Smart HTTP 端到端验证
./scripts/check.sh

# 启动服务（所有运行时与影子镜像数据落独立数据盘，绝不污染代码目录）
go run ./cmd/graftd --listen 127.0.0.1:8420 --data-dir /data01/graft-data

# 影子接入 nwverse/persona（自动过滤 311 条 artifacts/pr-assets 垃圾分支 + 同步 PR 元数据 + 输出冲突雷达与合并列车模拟）
go run ./cmd/graft shadow sync --server http://127.0.0.1:8420 --repo nwverse/persona --upstream https://github.com/nwverse/persona.git
go run ./cmd/graft radar --server http://127.0.0.1:8420 --repo nwverse/persona
go run ./cmd/graft train --server http://127.0.0.1:8420 --repo nwverse/persona

# 任意标准 git 客户端直接克隆/拉取/推送（默认走 AI-Native Virtual Ref View，零垃圾分支）
git clone http://127.0.0.1:8420/nwverse/persona.git
```
