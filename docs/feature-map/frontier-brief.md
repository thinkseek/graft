# Graft Frontier Brief (`Wave 13` 规划与 Wave 12 双节点线上实证基线 · SSOT)

**核心判断**：Wave 12（`017`–`020`）与 UI Guardian PR `#183`（Ops 布局收紧与 390px 移动端 `ref-select` 高度护栏）已全部合入 `origin/main`，一次性通过 N252 全量离线 V0/V1/V2 校验并发布不可变标签与 GitHub Release **`verified/20270102-b7f2ae728e62`**（Rust 全仓 `646/646`、Cairn `2 核 / 563 用例`、`check-adt 0/0/0/0/0/0`、Watchdog `7/7`、Web UI Chromium L1 `Pass`、上游 Git 套件 `30/30 · 1718/1718`，且实证 `020` 修复后 V1 不再覆写 `GRAFT_BUILD_SHA`）。**`N252`（19 仓）与 `desktop` / `https://graft.chenllm.com`（20 仓）均已完成 `verified/20270102-b7f2ae728e62` 原子滚升与全量线上验活**（双节点 `alerts=[]`、`http_5xx=0`、`obs_drift_count=0`、`unhealthy_peers=[]`、`graft doctor` 全绿、`graft repo get` 与 `graft maintain --json` `bundle_outcome` 实跑产绿）。下一波 **Wave 13（`021`–`024`）** 直击当前源码端到端闭环检出的 4 项真缺口：Web 控制台接入 `/api/v1/fleet/train` + `hotspot_paths` + `Maintain + Bundle` 与 `BundleRefreshOutcome` 呈现、CLI `graft maintain` 呈现 `bundle_outcome` 并补齐 `graft webhook list|create|delete`、控制面与 Prometheus `/metrics` 导出 Webhook 投递计数与大仓 Bundle 预算回收遥测、`graftd` 启动对账将 `graftd.json`/`repos.json` 显式声明的策略字段幂等同步至既有仓库。

> 核验与上线基线：`origin/main@b7f2ae728e62`（已发布校验标签与 GitHub Release `verified/20270102-b7f2ae728e62`，`N252` 与 `desktop` / `https://graft.chenllm.com` 双节点已齐版上线验绿）。

---

## 1. Wave 12 线上真实产品验收（2027-01-02 UTC）

| 观测面 | 部署版本 | 实测可用性与核心能力 | 关键实证数据 |
| :--- | :--- | :--- | :--- |
| **`N252` 全量 V0/V1/V2 校验与发版** | `b7f2ae728e62` | `scripts/verify-and-tag.sh --push` + `scripts/release.sh` + GitHub Release 一次全绿 | Rust `646/646`（`0 failed, 0 ignored`）、Cairn `2 核 / 563 用例`、`check-adt 0/0/0/0/0/0`、Watchdog `7/7`、Web UI L1 `Pass`、Git 上游 `30/30 · 1718/1718`；V1 后三二进制均保持 `0.1.0 (b7f2ae728e62)` |
| **`N252` 本地 `127.0.0.1:8420`** | `b7f2ae728e62` | `upgrade-systemd.sh` 原子滚升，19 仓全绿，`alerts=[]` | `RSS 39.77 MiB`、`/healthz 3.01ms`、`/metrics 1.32ms`、`http_5xx=0`、`obs_drift_count=0`、`unhealthy_peers=[]`、`backup_ok=true`、`graft doctor healthy=true` |
| **`desktop` 与公网 `https://graft.chenllm.com`** | `b7f2ae728e62` | 经 GitHub Release 验签 `4/4` SHA-256 后原子滚升，20 仓全绿，`alerts=[]` | 公网 `/healthz` `/readyz` `/` 均 `HTTP 200`（`commit=b7f2ae728e62`）；`RSS 43.64 MiB`、`/healthz 2.11ms`、`/metrics 0.66ms`、`lands_ok=609`、`train_executes=285`、`http_5xx=0`、`obs_drift_count=0`、`backup_ok=true`、`graft doctor healthy=true` |
| **Wave 12 `017`–`020` 线上功能实测** | `b7f2ae728e62` | 双节点实跑 Web UI 标记、`graft repo get`、`graft maintain --json` 与构建印记 | `/` 实吐 `data-act="heal-peer"` 与 `Scan exclude globs`；`graft repo get thinkseek/graft` 完整输出仓策略；`graft maintain --json` 返回 `bundle_outcome={"kind":"not_requested"}`（N252 `121ms`，desktop `106ms`） |

### 当前检出的 4 项真实端到端产品缺口（直接驱动 Wave 13）

1. **Web 控制台尚未接通 Fleet Train 概览与 Wave 12 维护/热点能力**：`crates/graft-cp/src/web_ui.html:1430–1486` 首页仅拉取 `/api/v1/metrics` 与 `/api/v1/repos`，未接入 `GET /api/v1/fleet/train` 展示跨仓列车 clean/blocked 与分叉汇总；Ops 面板 `renderReadiness`（`L3368`）缺少 `hotspot_paths`，`Run Maintenance`（`L3817`）无法触发 `refresh_bundle: true`，`renderMaintainResult`（`L3404`）未呈现 Wave 12 `019` 的 `bundle_outcome`（含预算跳过与回收字节）。
2. **CLI `graft maintain` 丢弃 `bundle_outcome` 且缺 Webhook 管理命令**：`crates/graft/src/render.rs:1282–1317` 表格输出忽略了 `closed_changes_pruned` 与 `bundle_outcome`（`not_requested`/`refreshed`/`skipped_budget`）；同时控制面已具备完整 Webhook CRUD（`crates/graft-cp/src/http.rs:3729`），但 `graft` CLI 缺少 `graft webhook list|create|delete`（仅允许经 `--secret-env`/`--secret-file` 注入密钥防命令行泄漏）。
3. **出站 Webhook 投递与大仓 Bundle 预算回收在 `/metrics` 不可见**：`crates/graft-cp/src/webhook.rs:347–445` 仅内部累计 `dropped` 且未统计投递成功/失败次数，也未接入 `RuntimeMetrics`；`crates/graft-cp/src/controlplane.rs:7912–7940` 收到 DP 的 `BundleRefreshOutcome::SkippedBudget` 后未写入 `RepoMetrics` 与 Prometheus `/metrics`。
4. **`graftd` 启动声明式仓配置对既有仓库不生效**：Wave 12 `020` 已为 `DeclarativeRepoSpec`（`crates/graftd/src/home.rs:68–95`）补齐全部策略字段，但 `reconcile_declarative_repos`（`crates/graftd/src/main.rs:770–793`）遇到已存在仓库直接跳过（`AlreadyExists => existing += 1`），导致修改 `graftd.json`/`repos.json` 后重启无法生效；须区分“显式声明”与“省略未配”，仅对显式字段幂等执行 `update_repo` 且绝不覆盖运行期独立配置的省略字段。

---

## 2. Wave 13 并行目标分区（`021.json`–`024.json` · 4 路满并发 · 零文件交集）

```text
Spawn Mission #20 并发无冲突分区（Wave 13 · 4 个目标 · 15 个已登记文件 · 0 文件交集 · 0 互依赖）
├── 021 [cap-graft-controlplane]   ──> Web 控制台首页状态栏接入 `/api/v1/fleet/train`，Ops 展示 `hotspot_paths`、`Maintain + Bundle` 与 `BundleRefreshOutcome`
│                                      独占文件: crates/graft-cp/src/web_ui.html
│                                                crates/graftd/tests/web_ui_and_browse_e2e.rs
├── 022 [cap-graft-daemon-and-cli] ──> CLI `graft maintain` 渲染 `bundle_outcome`/`closed_changes_pruned`，新增 `graft webhook list|create|delete`
│                                      独占文件: crates/graft/src/args.rs
│                                                crates/graft/src/commands.rs
│                                                crates/graft/src/render.rs
│                                                crates/graftd/tests/ops_ci_link4_e2e.rs
├── 023 [cap-graft-controlplane]   ──> 控制面与 Prometheus `/metrics` 导出 Webhook 投递计数（delivered/failed/dropped）与大仓 Bundle 预算回收遥测
│                                      独占文件: crates/graft-core/src/model.rs
│                                                crates/graft-cp/src/store.rs
│                                                crates/graft-cp/src/webhook.rs
│                                                crates/graft-cp/src/controlplane.rs
│                                                crates/graft-cp/src/http.rs
│                                                crates/graftd/tests/metrics_and_obs_e2e.rs
└── 024 [cap-graft-daemon-and-cli] ──> `graftd` 启动对账将 `graftd.json`/`repos.json` 显式声明的策略字段幂等同步至既有仓库（保留省略的运行期配置）
                                       独占文件: crates/graftd/src/home.rs
                                                 crates/graftd/src/main.rs
                                                 crates/graftd/tests/home_init_e2e.rs
```

### Wave 13 验收硬指标

- **全量离线门禁**：全部 4 个目标必过 `rsi/scenarios/check-graft.sh`（`cargo fmt --check`、`cargo clippy --offline --workspace --all-targets -- -D warnings`、`scripts/check-adt.py` `0` 违规、`scripts/check-pr-bloat.py` 控体量、`CP -> DP` 零依赖与零 `Command::new("git")` 守卫、`test_graft_watchdog.py`、`cargo test --offline --workspace`）。
- **Web 控制台可见性与工艺（021）**：`node --check` 与 `web_ui_and_browse_e2e` 绿；`scripts/ui-l1-check.mjs` 桌面与 390px 移动端 `0` 溢出、`0` 控制台报错、`0` 对比度/触控否决。
- **CLI 维护输出与 Webhook 安全闭环（022）**：`ops_ci_link4_e2e` 实跑 `graft maintain` 呈现 `bundle_outcome`、`graft webhook create/list/delete` 经 `--secret-env`/`--secret-file` 闭环且零密钥回显、互斥参数 fail-closed 拦截。
- **控制面与 Prometheus 可观测（023）**：`metrics_and_obs_e2e` 实证 JSON `/api/v1/metrics` 与 Prometheus `/metrics` 均暴露 5 项新指标，且真实 Webhook 投递与预算受限维护均能观测到精确计数；旧持久化快照 `#[serde(default)]` 100% 兼容。
- **声明式策略重启对账（024）**：`home_init_e2e` 实证 3 次真实 `graftd` 重启：显式声明字段生效、运行期独立配置且清单省略的字段（如 `hotspot_paths`）零覆写、同清单二次重启幂等（`updated=0`）。
- **特征地图卫生**：全部目标文件均已登记在 `docs/feature-map/registry.json`，保持 `wild=0, stale=0`。
