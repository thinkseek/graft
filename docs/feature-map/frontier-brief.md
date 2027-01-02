# Graft Frontier Brief (`Wave 10` 规划与 Wave 9 线上实证基线 · SSOT)

**核心判断**：Wave 9（`005`–`008`）与 `d86cc3c98d29`（Cairn 0.3.1 证明刷新 + `RepoPatch.required_checks` 补齐）已全量通过 N252 验证门禁（全仓单测/E2E、`cairnc 0.3.1` 487 用例、`check-adt` `0/0/0/0/0/0`、Chromium UI L1 `35/35` 视图零告警）并完成 **`N252` + `desktop`（公网 `https://graft.chenllm.com`）双节点原子滚升**；双节点首次建成每日滚动备份与 `restore-drill` 定时演练，N252 完成生产备份 `graftd restore` 真实起服与 `git ls-remote` 演练；`desktop` 实测 Wave 9 `POST /peer/heal` 在 `thinkseek/oge-ashen-bell` 真实 6 路径语义冲突上准确 fail-closed（HTTP 409，零破坏）。下一波 **Wave 10（`009`–`012`）** 聚焦将 Wave 9 形式化证明核真实接入控制面热路径、补齐 CLI 运维与 CI 扫描基线工作流、治理大仓 Bundle 占盘翻倍与测试夹具误报。

> 核验与上线基线：`origin/main@d86cc3c98d29`（已发布校验标签 `verified/20270102-d86cc3c98d29`，双节点 `N252` 与公网 `https://graft.chenllm.com` 均在线运行 `d86cc3c98d29`）。

---

## 1. Wave 9 线上真实产品验收（2027-01-02 UTC）

| 观测面 | 部署版本 | 实测可用性与核心能力 | 关键实证数据 |
| :--- | :--- | :--- | :--- |
| **`N252` 本地 `127.0.0.1:8420`** | `d86cc3c98d29` | `healthz/readyz` `200`，19 仓全绿，`unhealthy_peers=[]`，`alerts=[]` | `RSS 24.55 MiB`、`/healthz 5.09ms`、`/metrics 1.35ms`；`GET /api/v1/fleet/train` 一次聚合 19 仓（43 open / 25 clean / 4 blocked）；`orgs/thinkseek/train` 聚合 17 仓 |
| **`desktop` 与公网 `https://graft.chenllm.com`** | `d86cc3c98d29` | `healthz/readyz` `200`，承载 Spawn 全量 `thinkseek/*` Primary 写路径与公网入口 | 累计 `lands_ok=493`、`train_executes=245`、`git_fetches=84,898`、`git_pushes=1,637`、`http_5xx=0`；`GET /api/v1/fleet/train` HTTP 200 实跑通过 |
| **Web 控制台 L1（`scripts/ui-l1-check.mjs`）** | `d86cc3c98d29` | 桌面+移动、暗+亮与 CAP-19 批执行/Ops 闭环交互全覆盖 | `35/35` 视图全绿：`overflow=0`、`consoleErrors=0`、`contrastVeto=0`、`contrastAaFail=0`、`touchVeto=0`、`touchWarn=0`（Wave 8 遗留 1 条移动端触控告警已清零） |
| **CAP-15 真实灾备闭环（`graft-backup.timer`）** | `d86cc3c98d29` | `N252` 与 `desktop` 双节点启用每日 `graftd backup --keep 7` + `restore-drill` | `N252` 18 Primary 仓 `530 MiB`（`17s`）+ `graftd restore` 真实起服 & `git ls-remote` 命中 `d86cc3c98d29`；`desktop` 12 Primary 仓 `504 MiB`（`10s`，`1,132` refs `fsck` 通过） |
| **Wave 9 `007` 分叉自愈实测** | `d86cc3c98d29` | 对 `desktop` 真实分叉仓 `thinkseek/oge-ashen-bell` 调用 `POST /peer/heal` | 精准识别 6 个 feature-map 语义冲突路径并 fail-closed 返回 HTTP 409（`conflict_manual_required`），零 ref 损坏 |

### 当前检出的 4 项真实产品缺口（直接驱动 Wave 10）

1. **形式化证明核尚未接入生产热路径**：Wave 9 `006` 在 `reconcile_gates_verified.rs` 新增并验证了 3 个核心判决函数（`decide_batch_execute`、`decide_batch_saga_rollback`、`decide_peer_self_heal`，共 487 用例），但 `crates/graft-cp/src/controlplane.rs` 仅导入旧的 3 个函数，新证明核尚未真正接管 `execute_train_batch` 与 `try_heal_diverged_peer`。
2. **CLI 缺少 Wave 9 运维与 CI 扫描基线工作流**：`graft` CLI 尚无 `graft fleet train [--org]` 与 `graft peer heal`，且 `graft scan` 缺少 `--baseline` / `--write-baseline` 增量差异门禁，导致历史仓库无法零误报接入 CI 阻断扫描。
3. **大仓静态 Bundle 无体积预算治理**：`N252` 上 `nwverse/persona` 裸仓 ODB 仅 `1.52 GiB`，但维护任务无条件生成 `1.5 GiB` `bundles/base.bundle`，导致占盘翻倍至 `3.0 GiB` 且单次维护抖动 `31s`。
4. **策略层缺少测试夹具扫描排除预设**：各仓库需在 `.graft/policy.json` 手工维护冗长的 `scan_exclude_globs`，缺少内置 `scan_exclude_presets`（如 `test-fixtures`、`generated-snapshots`）与向后兼容的 `policy_hash` 折叠。

---

## 2. Wave 10 并行目标分区（`009.json`–`012.json` · 4 路满并发 · 零文件交集）

```text
Spawn Mission #20 并发无冲突分区（Wave 10 · 4 个目标 · 11 个已登记文件 · 0 文件交集）
├── 009 [cap-graft-controlplane]   ──> Cairn 批执行 / Saga 回滚 / Peer 自愈核真接线至 controlplane.rs 热路径
│                                      独占文件: crates/graft-cp/src/controlplane.rs
│                                                crates/graft-cp/tests/reconcile_gates_wiring.rs
├── 010 [cap-graft-daemon-and-cli] ──> CLI 补齐 `graft fleet train`、`graft peer heal` 与 `graft scan --baseline` CI 增量门禁
│                                      独占文件: crates/graft/src/args.rs
│                                                crates/graft/src/commands.rs
│                                                crates/graft/src/render.rs
│                                                crates/graftd/tests/ops_ci_link4_e2e.rs
├── 011 [cap-graft-dataplane]      ──> 大仓 Bundle-URI 磁盘预算治理（GRAFT_BUNDLE_MAX_REPO_BYTES，默认 512 MiB）与超限陈旧 bundle 安全回收
│                                      独占文件: crates/graft-dp/src/dataplane.rs
│                                                crates/graft-dp/src/gitexec.rs
│                                                crates/graftd/tests/scale_hardening_e2e.rs
└── 012 [cap-graft-core-protocol]  ──> `.graft/policy.json` 严格 `scan_exclude_presets`（test-fixtures / generated-snapshots）与零破坏 policy_hash 兼容
                                       独占文件: crates/graft-core/src/policy.rs
                                                 crates/graft-core/src/model.rs
```

### Wave 10 验收硬指标

- **全量离线门禁**：全部 4 个目标必过 `rsi/scenarios/check-graft.sh`（`cargo fmt --check`、`cargo clippy --offline --workspace --all-targets -- -D warnings`、`scripts/check-adt.py` `0` 违规、`scripts/check-pr-bloat.py` 控体量、`CP -> DP` 零依赖与零 `Command::new("git")` 守卫、`cargo test --offline --workspace`）。
- **真接线实证（009）**：`reconcile_gates_wiring.rs` 源码守卫 + 行为测试证明 `controlplane.rs` 真实调用 `decide_batch_execute`、`decide_batch_saga_rollback` 与 `decide_peer_self_heal`，且 `train_batch_execute_e2e` 与 `peer_reconcile_e2e` 100% 通过。
- **真实 CLI 二进制 E2E（010）**：`ops_ci_link4_e2e.rs` 使用真实 `graftd` + `graft` 二进制跑通 `fleet train`、`peer heal` 与 `scan --write-baseline` -> `scan --baseline` 增量阻断。
- **真实大仓预算 E2E（011）**：`scale_hardening_e2e.rs` 实证小仓正常生成 `base.bundle`、超预算仓安全跳过并回收陈旧 `bundles/` 且 `git clone` 仍成功。
- **黄金哈希零破坏（012）**：既有 `policy_hash` Go 黄金向量字节级不变；未知 preset 名 fail-closed 返回 `PolicyError::InvalidPolicy`。
- **特征地图卫生**：全部目标文件均已登记在 `docs/feature-map/registry.json`，保持 `wild=0, stale=0`。
