# Graft Frontier Brief (`Wave 9` 规划与实证基线 · SSOT)

**核心判断**：Graft 已在 `N252`（10 仓）与公网 `https://graft.chenllm.com`（`desktop`，13 仓）稳定承载 `nwverse/persona` 影子镜像与 `thinkseek/*` 双向对齐（18h `NRestarts=0`、`http_5xx=0`、`peer_diverged=0`、`RSS 87.3 MiB`），Wave 7 交付的零检出 ODB 扫描（74,472 unique blobs `2.29s -> 9.1ms`）、投机批规划（`6.3ms`）与二分拆批（`147ms`）实测达标；但**线上真实研发流仍存在四处产品闭环断点**：Web 控制台无法执行已规划批次与运维动作、`graftd backup` 缺少真实生产恢复命令 `graftd restore`、多仓合并列车与分叉自愈缺乏原生编排、CAP-19 批执行与分叉自愈内核尚未纳入 Cairn 形式化证明。

> 核验基线：`origin/main@1843911`（线上 `N252` 与 `desktop` 运行 `d92ee19a921d`，与 `1843911` 运行时代码完全等价；`862a42f..1843911` 仅更新离线隔离门禁、Wave 8 清单及构建期 `option_env!` 注入）。

---

## 1. 线上实测健康与 Wave 7–8 严苛产品验收

### 1.1 双节点与公网健康基线（2027-01-02 UTC）

| 观测面 | 部署版本 | 状态与可用性 | 性能与资源实测 | 关键发现 |
| :--- | :--- | :--- | :--- | :--- |
| **N252 本地 `127.0.0.1:8420`** | `d92ee19a921d` | `healthz/readyz` `200`，10 仓，运行 18h，`NRestarts=0` | `/healthz` `2.0ms`、`/readyz` `1.1ms`、`/metrics` `1.7ms`；`RSS 87.3 MiB`；`dp-repos 3.2 GiB`、`cp-state 11.3 MiB` | 9 个 `thinkseek/*` Primary 仓 `peer_reconcile_ok=78,148`（`peer_diverged=0`），`nwverse/persona` 影子同步 `8,764` 次（`99.78%`） |
| **公网 `https://graft.chenllm.com`（`desktop`）** | `d92ee19a921d` | `healthz/readyz` `200`，13 仓，运行 18h；浏览器访问正常走 `spawn.chenllm.com/api/auth/sso-bounce` 统一认证 | `/readyz` `461ms`、`/`（213 KiB）TTFB `988ms` / Total `1.16s`；Chromium 控制台错误 `0` | Web UI 已含 CAP-16（Batch Planner / Bisect / ODB Scan / Readiness），**缺少 CAP-19 `train/plan/execute` 入口** |
| **Web UI L1 自动化（`scripts/ui-l1-check.mjs`）** | `/data01/graft/bin/graftd` | 30 个桌面/移动暗亮视图与交互测试 `0` 失败 | `overflow=0px`、`consoleErrors=0`、`contrastVeto=0`、`contrastAaFail=0`、`touchVeto=0` | 存在 `1` 条移动端告警：`dark 390x844 ops` 中 `button.btn("Sync Peer Now")` 高度逼近 `44px` 触发 `touchWarn=1` |
| **Wave 7 核心能力线上实跑** | `N252` 真实仓 | `CAP-13`/`CAP-14`/`CAP-15`/`CAP-17`/`CAP-18`/`CAP-19` 全部在线可用 | `thinkseek/graft` 扫描 `72.9ms -> 1.4ms`（52×）；`nwverse/persona`（76,374 条目 / 74,472 blobs）`2.29s -> 9.1ms`（251×）；`train/plan` `6.3ms`；`train/bisect` `147ms` | `nwverse/persona` 影子预测命中率 `76.0%`（380/500），垃圾分支隐藏 `311/311`（`-100%`） |

### 1.2 严苛产品验收：对 Spawn 与研发流的真实痛点

按“是否真正替代人工/旧脚本并产生线上闭环效果”标准核查，当前暴露 **6 项真实短板**：

1. **生产写路径与合并列车利用率极低（`train_executes=0`）**：`spawn-graft.json` 仅对 4 仓启用 `mirror` 模式（`default_mode=off`），仅 `thinkseek/pa` 跑通 Primary 写入（`30` 次 push、`13` 次 land），全集群 `train_executes=0`、`dp_artifacts_mib=0.0`，所有仓均未启用 `bundle_access=public_read`。
2. **Web 控制台停在“半闭环”**：PR #171（CAP-19 `POST /train/plan/execute`）晚于 PR #169（Web UI）合入，运维人员可在页面里 `Plan Batch` 与 `Bisect Split`，但**无法在页面里物化并原子执行已规划批次**，也无法在 Ops 页触发 `POST /maintain`、`POST /shadow/sync`、切换 `bundle_access` 或申请租约 `POST /leases`。
3. **灾备只能演练、不能真正恢复**：CAP-15 已实现 `graftd backup` 与丢弃式沙箱 `graftd restore-drill`，但**缺少 `graftd restore --bundle <dir> --home <target>`** 将已验真备份物化为可直接启动的 `GRAFT_HOME`，且无滚动保留清理（`--keep <N>`）。
4. **多仓队列缺全局视图、Peer 分叉自愈停在人工合并**：Spawn 同时推进 5–13 个仓库，但 Graft 仅有单仓 `/train` 接口，控制面或运维需 N+1 轮询；`PeerReconcile` 遇 `Diverged` 时即使双方修改路径完全不相交或仅机械冲突，也会无限期停在 `Diverged` 等人工点合并，且失败退避未做每仓指数退避。
5. **Cairn 形式化内核尚未覆盖最新高危路径**：`spec/cairn/reconcile_and_gates.ca`（65/65 穷举证明）尚未覆盖 CAP-19 原子批执行门禁、Saga 补偿回滚不变量、`RepoMode` 切换与 Peer 自愈退避决策。
6. **大仓影子存储与 ODB 扫描噪点（列入 Wave 10 与线上配置治理）**：`nwverse/persona` 因 `shadow_depth=0` 全史镜像 + 无条件生成全量 `base.bundle` 占盘 `3.1 GiB`（`repo.git 1.6 GiB` + `bundles 1.5 GiB`），单次维护 `31.3s`；默认 `closed_change_retention_seconds=0` 导致 `4,402` 条已合单堆积使 `cp-state` 达 `11.3 MiB` 且持续增长；默认全树 ODB 扫描在 `thinkseek/graft`（6 处）与 `nwverse/persona`（90 处）均命中测试夹具误报，需提供开箱可用的扫描排除基线与大仓 bundle 预算策略。

---

## 2. Wave 8 与 Wave 9 文件互斥执行矩阵

> **反灌水硬红线**：Wave 8（`001..004`）用于打通 Spawn M#20 bwrap 离线门禁与边界单测补齐；自 **Wave 9（`005..008`）** 起严禁纯单测灌水——每个目标必须交付真实产品能力接线（UI / API / CLI / 形式化内核）与真实 `graftd` / `git` / `cairnc` 端到端验真，且单 PR 严格遵守 `check-pr-bloat.py`（净增生产 Rust LOC `<= +600`、`<= 8` 生产文件、零 `#[allow]`、零 `unsafe`、零 `CP -> DP` 依赖）。

```text
Spawn Mission #20 并发无冲突分区（8 个目标 · 18 个文件 · 0 文件交集 · 0 registry.json 冲突）
├── Wave 8（门禁解锁与缓存/渲染边界加固 · 已入列）
│   ├── 001 [cap-graft-core-protocol]   ──> crates/graft-core/src/text.rs
│   ├── 002 [cap-graft-dataplane]       ──> crates/graft-dp/src/read_cache.rs
│   ├── 003 [cap-graft-controlplane]    ──> crates/graft-cp/src/http_cache.rs
│   └── 004 [cap-graft-daemon-and-cli]  ──> crates/graft/src/render.rs
└── Wave 9（真实产品能力边界推进 · 本次入列 · 全部 after: [] 可 4 路满并发）
    ├── 005 [cap-graft-controlplane]    ──> Web 控制台真实运维闭环（CAP-19 批次原子执行 + Maintain/Shadow/BundleAccess/Lease 操作 + 移动端 44px 修复）
    │                                       独占文件: crates/graft-cp/src/web_ui.html
    │                                                 crates/graftd/tests/web_ui_and_browse_e2e.rs
    │                                                 scripts/ui-l1-check.mjs
    ├── 006 [cap-graft-core-protocol]   ──> Cairn 形式化内核扩展（CAP-19 批执行门禁 + Saga 回滚 + RepoMode 转换 + Peer 自愈退避）
    │                                       独占文件: spec/cairn/reconcile_and_gates.ca
    │                                                 spec/cairn/reconcile_and_gates.proof.json
    │                                                 crates/graft-core/src/reconcile_gates_verified.rs
    │                                                 crates/graft-core/src/model.rs
    │                                                 crates/graft-core/tests/reconcile_gates.rs
    ├── 007 [cap-graft-controlplane]    ──> 多仓合并列车全局聚合 API（/fleet/train & /orgs/{org}/train）+ Peer 无冲突分叉自愈（POST /peer/heal + 指数退避）
    │                                       独占文件: crates/graft-cp/src/controlplane.rs
    │                                                 crates/graft-cp/src/http.rs
    │                                                 crates/graftd/tests/peer_reconcile_e2e.rs
    └── 008 [cap-graft-daemon-and-cli]  ──> 灾备真实生产恢复闭环（graftd restore 物化可启动 GRAFT_HOME + --keep 滚动清理 + 真实起服 E2E）
                                            独占文件: crates/graftd/src/backup.rs
                                                      crates/graftd/src/main.rs
                                                      crates/graftd/tests/backup_restore_drill_e2e.rs
```

### Wave 9 验收硬指标（合入前必过）

- **离线门禁**：全部 4 个目标必过 `rsi/scenarios/check-graft.sh`（`cargo fmt --check`、`cargo clippy --offline --workspace --all-targets -- -D warnings`、`scripts/check-adt.py`、`CP -> DP` 零依赖与零 `Command::new("git")` 守卫、`cargo test --offline --workspace`）。
- **Cairn 实证（006）**：`cairnc build spec/cairn/reconcile_and_gates.ca --emit-rust` 与 `cairnc proof verify --require-real-externs` 零错通过，`validate_repo_mode_transition` 真实接线至验证核。
- **Web UI 实证（005）**：内嵌 JS 通过 `node --check`，`web_ui_and_browse_e2e` 全绿，`scripts/ui-l1-check.mjs` 达成 `touchWarn=0` 与 `0` 失败。
- **真实 Git 与起服 E2E（007、008）**：007 必须用真实本地 bare upstream 制造分叉并经 `POST /peer/heal` 无损合入收敛至 `Synced`（同时负例验证语义冲突 fail-closed `409`）；008 必须对 `graftd restore` 生成的目录启动真实第二座 `graftd` 并完成 `git clone`/`push`/API 读写验真。
- **特征地图卫生**：全部目标仅修改已登记文件，天然保持 `spawn features check` `wild=0, stale=0`。

---

## 3. Wave 10 候选前沿（待 Wave 9 落地并滚升 N252/desktop 后推进）

1. **大仓 Bundle-URI 预算治理与影子同步降耗（`graft-dp` + `graft-cp`）**：按仓库配置 `bundle_max_bytes` / 仅在启用 `bundle_uri` 或受控阈值内生成 `base.bundle`，消除 `nwverse/persona` 双倍占盘（`3.1 GiB -> ~1.6 GiB`）与 `31s` 维护抖动；优化影子同步条件拉取以将 `etag_hit_rate` 从 `1.2%` 提升至常态命中。
2. **零检出 ODB 扫描噪音治理与基线工作流（`graft-core::policy` + `graft` CLI）**：为 `.graft/policy.json` 提供 `scan_exclude_globs` 默认测试夹具模板与 `graft scan --baseline` 增量差异门禁，让 `thinkseek/graft` 与 `nwverse/persona` 的 CI 扫描实现零误报可阻断上线。
3. **CLI 补齐多仓列车与分叉自愈入口（`graft` CLI）**：在 Wave 8 `004` 与 Wave 9 `007` 合入后，新增 `graft fleet train [--org <org>]` 与 `graft peer heal <owner/repo>`，并把 `006` 新增的 Cairn 批执行与分叉自愈核接入 `controlplane.rs` 热路径。
4. **Spawn 真实写路径放量切换**：待 Wave 9 滚升 `N252` 与 `desktop` 并完成一次 `graftd backup -> restore` 线上实操后，将 `spawn-graft.json` 从 4 仓 `mirror` 渐进扩展至 Primary + Batch Train 真实合入，打通 `train_executes > 0` 的端到端线上吞吐验真。
