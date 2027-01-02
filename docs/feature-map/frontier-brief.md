# Graft Frontier Brief (`Wave 11` 规划与 Wave 10 线上实证基线 · SSOT)

**核心判断**：Wave 10（`009`–`012`）与 PR `#178`–`#181`（Web UI 暗色对比度/移动端 390px 标签栏抛光 + `cairn.manifest.v1` 证明清单闭环）已全部落地并完成 **`N252` + `desktop`（公网 `https://graft.chenllm.com`）双节点原子滚升与齐版验证**（`verified/20270102-cca3713eb786`）；线上实跑验证 `nwverse/persona` 维护任务首次触发 Wave 10 `011` 大仓 Bundle 预算治理，安全跳过 1.63 GiB 裸仓静态打包并当场回收 `4` 个陈旧 bundle 文件（`1.43 GiB`），单仓占盘从 `3.1 GiB` 实降至 `1.6 GiB`。下一波 **Wave 11（`013`–`016`）** 直击源码与线上运维核出的 4 项真缺口：补齐 `RepoPatch.scan_exclude_globs` 持久化和后台 `PeerAutoHeal` 接线、补齐 `graft repo update` 策略参数与 `graft doctor` 深度就绪/车队诊断、为 `graftd backup` 增加原生 `--primary-only` 与先演练后裁剪 `--verify`、为 `graft-watchdog.py` 补齐备份新鲜度探测与可选 L1 分叉自愈。

> 核验与上线基线：`origin/main@cca3713eb786`（已发布校验标签 `verified/20270102-cca3713eb786`，双节点 `N252` 与公网 `https://graft.chenllm.com` 均在线运行 `cca3713eb786`）。

---

## 1. Wave 10 线上真实产品验收（2027-01-02 UTC）

| 观测面 | 部署版本 | 实测可用性与核心能力 | 关键实证数据 |
| :--- | :--- | :--- | :--- |
| **`N252` 本地 `127.0.0.1:8420`** | `cca3713eb786` | `healthz/readyz` `200`，19 仓全绿，`unhealthy_peers=[]`，`obs_drift_count=0`，`alerts=[]` | `RSS 53.25 MiB`、`/healthz 2.48ms`、`/metrics 1.45ms`、`http_5xx=0`；`orgs/thinkseek/train` 一次聚合 17 仓（`unhealthy=0, diverged=0`） |
| **`desktop` 与公网 `https://graft.chenllm.com`** | `cca3713eb786` | `healthz/readyz` `200`，承载全量 `thinkseek/*` Primary 写路径与公网入口 | `repos=20`、`unhealthy_peers=[]`、`lands_ok=544`、`train_executes=269`、`staging_cleanup_failed=0`、`http_5xx=0`；`thinkseek/graft` 双端对齐 `cca3713eb786` |
| **Wave 10 `011` 大仓 Bundle 治理实测** | `cca3713eb786` | 在 `N252` 对真实大仓 `nwverse/persona` 执行 `graft maintain --refresh-bundle` | 准确判定 `repo_bytes=1.63 GiB > 512 MiB` 跳过打包并回收 `4` 个陈旧 bundle（`1.43 GiB`），同时压缩 ODB（`packs 11->2`、`ref_tables 3->1`），占盘由 `3.1 GiB` 降至 `1.6 GiB` |
| **Wave 10 `009`/`010`/`012` 与门禁** | `cca3713eb786` | Cairn 批执行/Saga/自愈核热路径真接线、`graft fleet train`/`peer heal`/`scan --baseline` 与 `.graft/policy.json` 预设 | 全仓 `621/621` 测试通过、`cairnc` 2 核 / `563` 用例 verify+lint 绿、`check-adt` `0/0/0/0/0/0`、Web UI L1 `35/35` 全绿、GitHub CI 绿 |

### 当前检出的 4 项真实产品与运维缺口（直接驱动 Wave 11）

1. **两处 Wave 10 控制面能力尚未完成真接线**：
   - `crates/graft-core/src/model.rs:2250` 已为 `RepoPatch` 增加 `scan_exclude_globs`，但 `crates/graft-cp/src/store.rs::apply_repo_patch`（L3900–3958）未处理该字段，导致 `PATCH /api/v1/repos/{owner}/{repo}` 更新 `scan_exclude_globs` 静默丢失。
   - `crates/graft-cp/src/controlplane.rs:5756` 已实现 Cairn 证明保护的 `maybe_auto_heal_diverged_peer`，但后台巡检 `run_peer_reconcile_pass`（L8496）尚无调用点，生产守护无法按需开启自动无损分叉自愈。
2. **CLI 缺少已有服务端策略配置项且 `graft doctor` 存在假绿盲区**：`store.rs::apply_repo_patch` 已支持 `required_checks`、`bundle_access`、`hide_ref_prefixes` 与 `closed_change_retention_seconds`，但 `graft repo update` 无对应参数；`graft doctor` 仅探测 `/healthz`、`whoami` 与本地 `git`，未探测 `/readyz` 与 `/api/v1/fleet/train`，节点未就绪或 Peer 分叉时仍报 `healthy: true`。
3. **每日备份脚本依赖 HTTP/Token 外壳且先删旧快照后演练**：`N252` 生产脚本 `/data01/graft/scripts/run-backup.sh` 需内嵌 Python 调 `GET /api/v1/repos` 拼 `--repos` 才能跳过 `1.6 GiB` 只读影子仓 `nwverse/persona`，而 `graftd backup` 本身已直接读取落盘 `Store`；同时 `--keep` 未提供先跑完整 `restore-drill` 再裁剪旧备份的 `--verify` 护栏。
4. **Watchdog 缺少备份新鲜度巡检与可选 L1 分叉自愈**：双节点已启用每日 `graft-backup.timer`，但 `scripts/graft-watchdog.py` 未校验最新 `backup-manifest.json` 有效性与时效；对 `diverged` Peer 也尚无可选 L1 `POST /peer/heal` 尝试与 HTTP 409 冲突路径上浮。

---

## 2. Wave 11 并行目标分区（`013.json`–`016.json` · 4 路满并发 · 零文件交集）

```text
Spawn Mission #20 并发无冲突分区（Wave 11 · 4 个目标 · 13 个已登记文件 · 0 文件交集 · 0 互依赖）
├── 013 [cap-graft-controlplane]   ──> 持久化 RepoPatch.scan_exclude_globs + 后台 Peer 巡检按需接入 Cairn 自动无损自愈
│                                      独占文件: crates/graft-cp/src/store.rs
│                                                crates/graft-cp/src/controlplane.rs
│                                                crates/graft-cp/tests/http_e2e.rs
│                                                crates/graft-cp/tests/peer_and_terminal_invariants.rs
├── 014 [cap-graft-daemon-and-cli] ──> CLI `graft repo update` 补齐策略参数 + `graft doctor` 深度 `/readyz` 与车队 Peer 健康诊断
│                                      独占文件: crates/graft/src/args.rs
│                                                crates/graft/src/commands.rs
│                                                crates/graft/src/render.rs
│                                                crates/graftd/tests/ops_ci_link4_e2e.rs
├── 015 [cap-graft-daemon-and-cli] ──> `graftd backup` 原生 `--primary-only` 过滤与先演练后裁剪 `--verify` 护栏
│                                      独占文件: crates/graftd/src/backup.rs
│                                                crates/graftd/src/main.rs
│                                                crates/graftd/tests/backup_restore_drill_e2e.rs
└── 016 [cap-graft-gates-and-docs] ──> `graft-watchdog.py` 每日备份新鲜度/清单探针 + 可选 L1 `POST /peer/heal` 与 409 冲突上浮
                                       独占文件: scripts/graft-watchdog.py
                                                 scripts/test_graft_watchdog.py
```

### Wave 11 验收硬指标

- **全量离线门禁**：全部 4 个目标必过 `rsi/scenarios/check-graft.sh`（`cargo fmt --check`、`cargo clippy --offline --workspace --all-targets -- -D warnings`、`scripts/check-adt.py` `0` 违规、`scripts/check-pr-bloat.py` 控体量、`CP -> DP` 零依赖与零 `Command::new("git")` 守卫、`test_graft_watchdog.py`、`cargo test --offline --workspace`）。
- **控制面真接线（013）**：`http_e2e` 实证 `PATCH /api/v1/repos/{o}/{r}` 持久化、去重排序、清空及非法控制字符 fail-closed 拒绝 `scan_exclude_globs`；`peer_and_terminal_invariants` 实证 `PeerAutoHealPolicy` 默认 `Disabled {}` 不触发、开启后无损自愈分叉仓、语义冲突严格 fail-closed。
- **CLI 与深度诊断（014）**：`ops_ci_link4_e2e` 真实二进制跑通 `graft repo update` 4 项策略参数设置与清空，以及 `graft doctor --json` 在健康与真实分叉 Peer 场景下的 `readyz` + `fleet_peers` 判定。
- **原生自包含灾备（015）**：`backup_restore_drill_e2e` 真实二进制跑通混合 Primary/Shadow 仓的 `graftd backup --primary-only --verify --keep 2 --json`（跳过影子仓且先演练后裁剪）。
- **24/7 Watchdog 可观测性（016）**：`test_graft_watchdog.py` 覆盖备份清单有效/过期/缺失/损坏与 `POST /peer/heal` 200/409/500 闭环，零第三方依赖且默认兼容既有参数。
- **特征地图卫生**：全部目标文件均已登记在 `docs/feature-map/registry.json`，保持 `wild=0, stale=0`。
