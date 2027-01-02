# Graft Frontier Brief (`Wave 12` 规划与 Wave 11 线上实证基线 · SSOT)

**核心判断**：Wave 11（`013`–`016`）、PR `#182`（390px 移动端克隆栏前缀保活）与 Watchdog Python `< 3.11` RFC3339 纳秒兼容修复（`a5f65c015add`）已全部合入并一次性通过 N252 全量离线 V0/V1/V2 校验与不可变打标 **`verified/20270102-0842e6545c3d`**（Rust 全仓 `635/635`、Cairn `2 核 / 563 用例`、`check-adt 0/0/0/0/0/0`、Web UI Chromium L1 `Pass`、上游 Git 套件 `30/30 · 1718/1718`）。N252 已完成 `0842e6545c3d` 原子滚升并将 Wave 11 `015` 原生 `--primary-only --verify` 接通 `/data01/graft/scripts/run-backup.sh` 实跑产绿（彻底移除 Python HTTP/Token 外壳，单条命令备份 18 个 Primary 仓、跳过 1 个影子仓、先演练后裁剪 `verified=true`），`graft doctor --json` 与 `graft-watchdog.service` 全绿；`desktop` 同步滚升至同一标签。下一波 **Wave 12（`017`–`020`）** 直击源码与线上运维实证出的 4 项真缺口：Web UI 一键 `Heal Diverged Peer` 与策略可视化、CLI `graft repo get` 与 `scan_exclude_globs`/`hotspot_paths` 完整参数闭环、`MaintainResponse` 封闭 ADT `BundleRefreshOutcome` 预算/回收结构化遥测、`graftd.json` 声明式仓级策略与 `ref/git-testsuite/run.sh` 保留 `GRAFT_BUILD_SHA` 修复。

> 核验与上线基线：`origin/main@0842e6545c3d`（已发布校验标签 `verified/20270102-0842e6545c3d`，N252 已上线实测并接通原生 `--primary-only --verify` 备份与 Watchdog 探针，双节点对齐推进中）。

---

## 1. Wave 11 线上真实产品验收（2027-01-02 UTC）

| 观测面 | 部署版本 | 实测可用性与核心能力 | 关键实证数据 |
| :--- | :--- | :--- | :--- |
| **`N252` 全量 V0/V1/V2 校验与打标** | `0842e6545c3d` | `scripts/verify-and-tag.sh --push` 零告警一次全绿 | Rust `635/635`（`0 failed, 0 ignored`）、Cairn `2 核 / 563 用例`、`check-adt 0/0/0/0/0/0`、Watchdog `7/7`、Web UI L1 `Pass`、Git 上游 `30/30 · 1718/1718` |
| **`N252` 本地 `127.0.0.1:8420`** | `0842e6545c3d` | `upgrade-systemd.sh` 原子切换，19 仓全绿，`alerts=[]` | `RSS 38.97 MiB`、`/healthz 1.68ms`、`/metrics 0.79ms`、`http_5xx=0`、`obs_drift_count=0`、`unhealthy_peers=[]` |
| **Wave 11 `014` `graft doctor` 实测** | `0842e6545c3d` | 在 N252 实跑 `graft doctor --json` 深度探活 | `healthy=true`，新增 `readyz`（`repos=19 store=ok data_plane=ok`）与 `fleet_peers`（`total_repos=19 unhealthy=0 diverged=0`）全绿 |
| **Wave 11 `015` + `016` 灾备闭环实测** | `0842e6545c3d` | `/data01/graft/scripts/run-backup.sh` 切至原生 `--primary-only --verify` 并触发 Watchdog 复测 | 产出 `snap-20270102T111728Z`（`repos=18, skipped_shadow_repos=1, files=78, verified=true`），Watchdog 实测 `backup_ok=true, backup_age_s=15, alerts=[]` |

### 当前检出的 4 项真实产品与运维缺口（直接驱动 Wave 12）

1. **Web 控制台 Ops 面板尚缺一键自愈与完整策略展示**：`crates/graft-cp/src/web_ui.html` `#peerCard` 仅提供 `Sync Peer Now`，分叉时运维无法直接触发 Wave 10/11 已上线的 `POST /peer/heal` 或查看 HTTP 409 `conflict_paths`；`#readinessCard` 也未展示已持久化的 `required_checks`、`scan_exclude_globs` 与 `closed_change_retention_seconds`。
2. **CLI 尚未闭环 Wave 11 `013` 字段且缺单仓详情命令**：`store.rs` 已持久化 `scan_exclude_globs` 与 `hotspot_paths`，但 `graft repo update` 无 `--scan-exclude-glob` / `--hotspot-path` 开关，且缺少 `graft repo get [owner/name]` 单仓策略检查命令。
3. **大仓 Bundle 预算跳过与回收量未结构化回传**：`crates/graft-dp/src/dataplane.rs:895–908` 触发大仓预算治理并回收陈旧 bundle 后仅打日志并返回 `(0, "")`，`MaintainResponse` 无法向 API/CLI 调用方结构化回报跳过原因与回收字节数。
4. **`graftd.json` 声明式仓配置缺策略字段且 V1 套件覆盖构建 SHA**：`crates/graftd/src/home.rs::DeclarativeRepoSpec`（`deny_unknown_fields`）不支持声明式写入 `bundle_access`/`required_checks`/`scan_exclude_globs`/`hide_ref_prefixes`/`hotspot_paths`/`closed_change_retention_seconds`；同时 `ref/git-testsuite/run.sh:96` 执行 `cargo build --release` 未导出 `GRAFT_BUILD_SHA`，导致 `verify-and-tag.sh` 结束后目标目录中的 release 二进制版本印记被覆写为 `unknown`。

---

## 2. Wave 12 并行目标分区（`017.json`–`020.json` · 4 路满并发 · 零文件交集）

```text
Spawn Mission #20 并发无冲突分区（Wave 12 · 4 个目标 · 14 个已登记文件 · 0 文件交集 · 0 互依赖）
├── 017 [cap-graft-controlplane]   ──> Web UI Ops 面板按需展示 Maintainer 一键 `Heal Diverged Peer`（含 409 冲突路径）与仓策略摘要
│                                      独占文件: crates/graft-cp/src/web_ui.html
│                                                crates/graftd/tests/web_ui_and_browse_e2e.rs
├── 018 [cap-graft-daemon-and-cli] ──> CLI 新增 `graft repo get` 单仓策略视图并补齐 `--scan-exclude-glob` / `--hotspot-path` 参数
│                                      独占文件: crates/graft/src/args.rs
│                                                crates/graft/src/commands.rs
│                                                crates/graft/src/render.rs
│                                                crates/graftd/tests/ops_ci_link4_e2e.rs
├── 019 [cap-graft-dataplane]      ──> `MaintainResponse` 接入封闭 ADT `BundleRefreshOutcome` 结构化回报大仓预算跳过与回收字节
│                                      独占文件: crates/graft-core/src/wire.rs
│                                                crates/graft-dp/src/dataplane.rs
│                                                crates/graft-dp/tests/dp_e2e.rs
│                                                crates/graft-cp/src/controlplane.rs
│                                                crates/graft-cp/tests/common/mod.rs
└── 020 [cap-graft-daemon-and-cli] ──> `graftd.json`/`repos.json` 声明式仓级策略字段与校验 + 修复 `ref/git-testsuite/run.sh` 保留 `GRAFT_BUILD_SHA`
                                       独占文件: crates/graftd/src/home.rs
                                                 crates/graftd/tests/home_init_e2e.rs
                                                 ref/git-testsuite/run.sh
```

### Wave 12 验收硬指标

- **全量离线门禁**：全部 4 个目标必过 `rsi/scenarios/check-graft.sh`（`cargo fmt --check`、`cargo clippy --offline --workspace --all-targets -- -D warnings`、`scripts/check-adt.py` `0` 违规、`scripts/check-pr-bloat.py` 控体量、`CP -> DP` 零依赖与零 `Command::new("git")` 守卫、`test_graft_watchdog.py`、`cargo test --offline --workspace`）。
- **Web 控制台自愈与策略可见（017）**：`node --check` 与 `web_ui_and_browse_e2e` 绿；仅分叉且 `maintainer+` 才渲染 `Heal Diverged Peer`，保持健康仓桌面与 390px 移动端版式零回归。
- **CLI 策略闭环（018）**：`ops_ci_link4_e2e` 真实二进制跑通 `graft repo update --scan-exclude-glob/--hotspot-path`、`graft repo get` 表格与 JSON 输出以及清除/互斥参数 fail-closed 校验。
- **数据面预算结构化遥测（019）**：`dp_e2e` 实证 `NotRequested` / `Refreshed` / `SkippedBudget` 三态结构化返回与旧 JSON 100% 兼容，零新增 `bool` 字段。
- **声明式策略与构建印记（020）**：`home_init_e2e` 实证 `graftd.json` 声明式策略启动对账与非法值 fail-closed 拒绝；`ref/git-testsuite/run.sh` 经 `bash -n` 校验且不再将 `GRAFT_BUILD_SHA` 覆写为 `unknown`。
- **特征地图卫生**：全部目标文件均已登记在 `docs/feature-map/registry.json`，保持 `wild=0, stale=0`。
