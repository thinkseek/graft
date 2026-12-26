# Graft Issue Graph & Backlog Truth Index (`全量任务与代码核验状态` · SSOT)

> 代码核验基线：[`thinkseek/graft@main`](https://github.com/thinkseek/graft)（Wave 6 全量收官，2026-12-26）。
> 本文件**不再描述旧 Go 布局**（`cmd/`、`internal/`、`nwverse/graft@897173f`）；当前实现为 Rust workspace（`crates/graft-core|graft-cp|graft-dp|graft|graftd|graft-git`，详见 [SPINE.tree.md](SPINE.tree.md) §3）。
>
> GitHub Issue [#1–#45](https://github.com/thinkseek/graft/issues) 均已被关闭，但“关闭”不等于能力入仓。下表的交付状态以**当前 `origin/main` 代码与真实 `cargo test`/E2E 证据**为准，遵守 [VERIFICATION.tree.md](VERIFICATION.tree.md) 的唯一公式 `Done(I) ⇔ V0 ∧ V1 ∧ V2(I) ∧ V3(I)`。

## 0. 状态图例与总览

- ✅ **Verified delivered**：Rust 生产代码接线 + 可运行测试/E2E 证据（标注 `file:line` 或测试名）。
- 🟡 **Partial**：部分子能力已在 Rust 落地；Issue 验收边界仍有明确缺口（见条目说明）。
- ⬜ **Not delivered**：`origin/main` 无对应实现（仅有基础邻接能力或仅在旧 Go 设计中）。

核验结果：**37 ✅ / 0 🟡 / 0 ⬜ = 37 Sub-Issues**；8 个 Epic 见下。

| Epic | 主题 | 核验计数 | Rust 主锚点 |
| :--- | :--- | :--- | :--- |
| [#1](https://github.com/thinkseek/graft/issues/1) | Git 协议与传输层（Archive/SSH/Bundle-URI/HTTP2） | 5 ✅ · 0 🟡 | `graft-dp/{httpdcompat,ssh,lfs,gitexec}.rs` |
| [#2](https://github.com/thinkseek/graft/issues/2) | CP/DP 契约、持久化、鉴权、多 DP、ODB 维护 | 5 ✅ · 0 🟡 | `graft-cp/{store,nodes,auth}.rs`、`graft-dp/{dataplane,gitexec}.rs` |
| [#3](https://github.com/thinkseek/graft/issues/3) | GitHub 对齐 REST / Git Data / PR / SSE / CheckRuns | 5 ✅ · 0 🟡 | `graft-cp/{http,github,webhook,compat}.rs` |
| [#4](https://github.com/thinkseek/graft/issues/4) | 投机列车、机械冲突解、Land 模式、预算预警 | 5 ✅ · 0 🟡 | `graft-cp/controlplane.rs`、`graft-core/{policy,mechanical,wire}.rs` |
| [#5](https://github.com/thinkseek/graft/issues/5) | 可信策略、隔离扫描、租约、证明门禁、Globstar | 5 ✅ · 0 🟡 | `graft-cp/{controlplane,http}.rs`、`graft-core/{policy,pattern}.rs` |
| [#6](https://github.com/thinkseek/graft/issues/6) | persona 影子同步、透写、适配、遥测、多仓 | 5 ✅ · 0 🟡 | `graft-cp/{controlplane,github,http,store}.rs`、`graftd/{home,main}.rs` |
| [#7](https://github.com/thinkseek/graft/issues/7) | CLI、CAS、可观测性、Web 看板 | 4 ✅ · 0 🟡 | `crates/graft`、`graft-cp/{http,timex}.rs`、`web_ui.html` |
| [#8](https://github.com/thinkseek/graft/issues/8) | CI、混沌、发布与 systemd 升级 | 3 ✅ · 0 🟡 | `.github/workflows/ci.yml`、`scripts/{check,release,verify-and-tag}.sh`、`deploy/systemd/` |

> 旧文档中的 `Depends-On` DAG 仍作为历史依赖保留在 §2；当前 `origin/main` 已合入其中绝大多数前置。

## 1. 完整交付状态树（含 Rust 证据）

```text
thinkseek/graft :: BACKLOG_VERIFIED [37✅ · 0🟡 · 0⬜]
├── #1 Git 协议与传输层
│   ├── #9  ✅ upload-archive 与 /all 路由一致性
│   │        证据: graftd/tests/git_protocol_link1_e2e.rs::test_issue9_upload_archive_and_all_route_parity
│   ├── #10 ✅ SSH 入口 graftd ssh-serve / ForceCommand + 虚拟 refs
│   │        证据: graft-dp/src/ssh.rs、graftd/src/sshserve.rs；test_issue10_ssh_git_transport_serve_and_virtual_refs
│   ├── #11 ✅ Bundle-URI 静态基线包 + `creationToken` 递增增量链（`inc-<tok>.bundle`）+ 数量/体积阈值自动基线轮转与旧包清理 + HTTP Range 静态直出（严守仅落 DP 磁盘）已交付
│   │        证据: graft-dp/src/{dataplane,gitexec,rpc}.rs、graft-core/src/{http_body,wire}.rs；test_issue11_auto_bundle_uri_incremental_rotation_and_cold_clone + V1 `t5558-clone-bundle-uri.sh`
│   ├── #12 ✅ allowRefInWant 能力探测 + HTTP/2 一致性（含手写 HPACK）
│   │        证据: graft-dp/src/httpdcompat/{h2,hpack}.rs；test_issue12_allow_ref_in_want_gating_and_http2_conformance
│   └── #13 ✅ graft-git 与 CP Push Option 对齐（lease/agent/session）
│              证据: graft-git/src/main.rs；test_issue13_align_graft_git_and_cp_push_options
├── #2 控制面/数据面契约、持久化与鉴权
│   ├── #14 ✅ FencingEpoch 高水位原子落盘并跨重启恢复
│   │        证据: graft-dp/src/dataplane.rs load_persisted_epochs/check_epoch（epoch.meta temp+fsync+rename）；
│   │        dp_e2e.rs epoch_meta_persists_across_restart
│   ├── #15 ✅ 存储 WAL 增量追加 + 分页/压缩 + 闭单按时间保留窗口（`closed_change_retention_seconds`、`compact_closed_changes`、启动/WAL/维护联动剔除且保序）已交付
│   │        证据: graft-cp/src/store.rs::{prune_expired_closed_changes,compact_closed_changes}；test_issue15_closed_change_retention_window_and_wal_compaction
│   ├── #16 ✅ 组织级 AuthN/AuthZ、Principal 强绑定、防 X-Graft-Actor 伪造
│   │        证据: graft-cp/src/auth.rs；test_issue16_authn_authz_principal_binding_and_anti_spoof
│   ├── #17 ✅ 多 DP 节点注册表、按仓路由、RPC 熔断/幂等重试
│   │        证据: graft-cp/src/nodes.rs；test_issue17_multi_dp_registry_routing_and_retry
│   └── #18 ✅ ODB 维护（geometric repack + `--write-midx` + commit-graph + 显式 `pack-refs --auto/--all` reftable 压缩 + CAS 制品 TTL GC + shallow 边界保护）已交付
│           证据: graft-dp/src/gitexec.rs::{maintain_odb,count_ref_fragments}、dataplane::maintain；test_issue18_odb_reftable_compaction_and_shallow_safety
├── #3 GitHub 对齐 REST / Git Data / PR / 事件 / 状态
│   ├── #19 ✅ GitHub 对齐 Git Data REST API（`GET /git/trees/{sha}?recursive=1`、`GET /git/blobs/{sha}`、`GET /contents/{path...}?ref=`、带 `FencingEpoch` 原子 CAS 与 `RepoMode`/隐藏 ref 护栏的 `GET/POST/PATCH/DELETE /git/refs/...`）已交付
│   │        证据: graft-core/src/wire.rs::BlobLookup、graft-dp/src/gitexec.rs::{list_tree,read_git_blob,update_ref}、graft-cp/src/{controlplane,http}.rs；test_issue19_github_aligned_git_data_rest_api
│   ├── #20 ✅ PR 完整 REST 生命周期（create/get/list/diff/land + PATCH + PUT /merge + GET /files + GET /commits + /reviews + /comments）已交付
│   │        证据: graft-cp/src/{store,http}.rs；test_issue20_pr_patch_merge_files_commits、test_issue20_pr_reviews_and_comments
│   ├── #21 ✅ PATCH /repos/{owner}/{repo} 动态配置 + RepoMode 状态机
│   │        证据: test_issue21_repo_config_update_and_mode_transition
│   ├── #22 ✅ SSE 顺序回放（?since= / Last-Event-ID 头）+ 事件类型过滤（?types=）+ HMAC-SHA256 Webhook 异步投递已交付
│   │        证据: graft-cp/src/{webhook,store,http}.rs；test_issue22_sse_last_event_id_filter_and_hmac_webhook_delivery
│   ├── #23 ✅ Check-Runs 创建/列表（分页+ref解析）/PATCH更新 与 Combined Commit Status（GET /commits/{ref}/status）已交付
│   │        证据: graft-cp/src/{store,http}.rs；test_issue23_check_runs_patch_pagination_and_combined_status
├── #4 AI-Native 投机列车与冲突/预算
│   ├── #24 ✅ 批量 merge-tree RPC 支撑 Simulate/Radar，TrainPosition/SpeculativeTreeOID 持久化
│   │        证据: wire::BatchMergeTreeRequest；controlplane::simulate_train/build_radar；model::Change 字段；store WAL
│   ├── #25 ✅ 物化投机树 → 精确证明门禁 → 原子批量落地/遇红剔除 → 再物化
│   │        证据: controlplane::{materialize_train,execute_train}；
│   │        train_proof_writethrough_e2e.rs::test_issue25_speculative_merge_train_execution_controller
│   ├── #26 ✅ 可信策略分类 `is_mechanical_only` + sorted-lines-union 自动解算 + generated 策略 + 精确树重建
│   │        证据: graft-core/src/mechanical.rs；test_issue26_mechanical_conflict_auto_resolution、test_issue26_generated_conflict_policy_resolution（PR #74 `8b99b29`）
│   ├── #27 ✅ 封闭 ADT `wire::LandMode`（`squash`/`merge`/`ff_only`）+ `graft land --mode` + 落地后全量在途 Open PR 批量重算 Mergeability
│   │        证据: graft-core/src/wire.rs::LandMode；graft-dp/src/dataplane.rs::land；graft-cp/src/controlplane.rs::{land_change_with_mode,recompute_open_mergeability}；test_issue27_land_modes_and_post_land_mergeability_recomputation
│   └── #28 ✅ 删除路径悬空引用扫描（直接触碰 + 有界 ODB 内容引用边界匹配）与策略可配置累计预算阈值告警（Hotspot/TouchedPaths/Deletions/CoreBlast）已交付
│           证据: graft-core/src/{model,policy}.rs、graft-cp/src/controlplane.rs::{scan_dangling_deletions,evaluate_budget_alerts}；test_issue28_dangling_deletion_scan_and_budget_threshold_alerts
├── #5 可信策略 / 扫描 / 租约 / 证明
│   ├── #29 ✅ 修复 allow-protected 自声明绕过，改为 RBAC + 一次性审批 token
│   │        证据: controlplane 受保护路径裁决；test_issue29_fix_allow_protected_path_bypass_vulnerability
│   ├── #30 ✅ 全提交隔离区扫描、大二进制拦截、自定义隐私规则
│   │        证据: gitexec::streaming_quarantine_scan；test_issue30_quarantine_full_commit_scan_and_binary_size_guard
│   ├── #31 ✅ 租约边界匹配、仓级强制与合入自动释放
│   │        证据: store 租约；test_issue31_lease_boundary_overlap_enforcement_and_auto_release
│   ├── #32 ✅ LandChange/Persona 面强制精确 (base_oid, head_oid, policy_hash) 证明门禁
│   │        证据: test_issue32_enforce_exact_head_policy_hash_attestation_gate
│   └── #33 ✅ `**` 递归 Globstar（`pattern.rs`）+ 推送期 `.graft/policy.json` 严格未知字段与自定义正则 fail-closed 校验（`parse_policy_file_strict`）已交付
│           证据: graft-core/src/{pattern,policy}.rs、graft-cp/src/controlplane.rs::handle_hook；test_issue41_and_33_prometheus_metrics_readyz_and_strict_policy
├── #6 persona 对接与组织多仓
│   ├── #34 ✅ ModeShadowWriteThrough 本地预检 → 上游分支 + PR 同步（本地 mock GitHub 实证）
│   │        证据: test_issue34_shadow_write_through_upstream_push_and_pr_sync
│   ├── #35 ✅ 影子同步 >100 PR Link 分页、ETag 条件请求、闭 PR ref 回收、错误上报
│   │        证据: controlplane 分页/ETag；github_http.rs::paginates_beyond_100_and_honors_etag_304
│   ├── #36 ✅ Persona Code-Host 适配器完整契约（结构化 `merge_proof` + 封闭 ADT `delivery_gate` + 确定性 `mergeable` + `GET/POST /pulls`、`PUT|POST /pulls/{n}/merge`、`GET/POST /pulls/{n}/comments`、`GET /events` SSE + repo-scope RBAC 与 `RepoMode` 护栏）已交付
│   │        证据: graft-core/src/wire.rs::{DeliveryGateState,MergeProof,PersonaPRStatus}、graft-cp/src/http.rs::dispatch_persona；test_issue36_persona_code_host_adapter_full_contract
│   ├── #37 ✅ 影子时间序列快照、封闭 ADT `DriftOutcome` 精准对账账本与 Phase 0 主干回归预测命中率指标（`predicted_hits`/`false_positives`/`prediction_hit_rate`/`early_interception_rate`）及 `graft shadow report` 紧凑展示已交付
│   │        证据: graft-core/src/model.rs::{DriftOutcome,DriftHitRecord,ShadowReport}、graft-cp/src/store.rs::{classify_reconciled_drift,get_shadow_report}、crates/graft/src/render.rs::render_shadow_report；test_issue37_shadow_telemetry_and_drift_prediction_ledger
│   └── #38 ✅ 启动期声明式多仓加载（`graftd.json` `repos` / `--repos-file` / `config/repos.json` / `spawn-graft.json` map）与组织枚举/批量接入（`GET /orgs/{org}/repos`、`POST /orgs/{org}/repos/bulk`）已交付
│           证据: graftd/src/{home,main}.rs、graft-cp/src/http.rs；test_issue38_declarative_multi_repo_startup_and_org_bulk_onboarding
├── #7 Agent 体验 / CAS / 可观测 / Web
│   ├── #39 ✅ graft CLI 子命令与紧凑输出（repo/changes/radar/train/land/lease/check/artifact/events/shadow/peer/doctor）
│   │        证据: crates/graft/src/{args,commands}.rs；test_issue39_complete_graft_cli_subcommands_and_output
│   ├── #40 ✅ SHA-256 CAS 64 KiB 流式上传/下载（CP 零缓冲零落盘 + 临时文件原子 rename）、HTTP `Range`（`206`/`416`）与 `ETag`（`304`）、`GET /artifacts?change=<n>` 过滤及离线 `graft artifact migrate-refs` 迁移工具已交付
│   │        证据: graft-core/src/traits.rs::ArtifactStream、graft-dp/src/{dataplane,rpc}.rs、graft-cp/src/http.rs::try_handle_streaming_artifact、crates/graft/src/commands.rs::artifact_migrate_refs；test_issue40_streaming_cas_artifacts_range_and_migrator
│   ├── #41 ✅ JSON `/api/v1/metrics`、Prometheus 0.0.4 文本 `/metrics`（+ `?format=prometheus`/`Accept` 协商与按仓鉴权隔离）、`/healthz`、`/readyz` 就绪探针、可选 `GRAFT_LOG_FORMAT=json` 结构化日志与 session-id 透传已交付
│   │        证据: graft-cp/src/{http,controlplane,timex}.rs；test_issue41_and_33_prometheus_metrics_readyz_and_strict_policy
│   └── #42 ✅ 零依赖只读 Web 看板 `/` 与 `/index.html`（Radar/Train/Shadow/Leases/Attestations）
│              证据: graft-cp/src/http.rs:1300（路由 `/`、`/index.html`）；graft-cp/src/web_ui.html；web_ui_and_browse_e2e.rs
└── #8 验证自动化 / 混沌 / 发布
    ├── #43 ✅ GitHub Actions CI 流水线（`.github/workflows/ci.yml` 标准 `ubuntu-latest` 强制执行 `V0` `scripts/check.sh` 与 `V1` `scripts/run-git-suite.sh --mode httpd` + `UPSTREAM.lock` 缓存）与本地 `ADR-018` `verify-and-tag.sh` 不可变打标门禁双轨完备
    │        证据: .github/workflows/ci.yml、scripts/verify-and-tag.sh；test_issue43_github_actions_ci_enforcing_unique_verification、test_issue43_n252_local_verify_and_tag_gate
    ├── #44 ✅ CP/DP 多节点混沌与并发压测套件（megarepo）
    │        证据: graftd/tests/megarepo_chaos_sim.rs::test_issue44_megarepo_multinode_decentralized_chaos_simulation
    └── #45 ✅ 可复现打包（确定性 tar/sha256）+ systemd 原子切换/回滚
               证据: scripts/release.sh、scripts/upgrade-systemd.sh、deploy/systemd/graftd.service；test_issue45_*
```

## 2. 与旧 Go 设计的对应关系（重构而非平移）

| 旧 Go 位置（已不存在） | 当前 Rust 位置 |
| :--- | :--- |
| `cmd/graftd` | `crates/graftd`（`main.rs` + `home.rs` + `sshserve.rs`） |
| `cmd/graft` | `crates/graft`（CLI，`args.rs`/`commands.rs`/`render.rs`） |
| `cmd/graft-git` | `crates/graft-git` |
| `internal/model` | `crates/graft-core/src/model.rs` |
| `internal/wire` | `crates/graft-core/src/wire.rs` |
| `internal/policy` | `crates/graft-core/src/{policy,pattern,mechanical}.rs` |
| `internal/store` | `crates/graft-cp/src/store.rs` |
| `internal/controlplane` | `crates/graft-cp/src/{controlplane,http,auth,nodes,github,compat}.rs` |
| `internal/gitexec` | `crates/graft-dp/src/gitexec.rs` |
| `internal/dataplane` | `crates/graft-dp/src/{dataplane,rpc,hooks,httpdcompat,lfs,ssh}.rs` |

平面边界由编译期依赖图强制：`graft-cp` 只依赖 `graft-core`，`check.sh` 额外禁止 `graft-cp` 出现 `Command::new("git")`。

## 3. 认领与验证指南（Rust）

1. 从本文件选择 🟡/⬜ 条目，先在 GitHub Issue 评论认领；依赖（原 `Depends-On`）见 Issue 本身与上文树结构。
2. 按 [VERIFICATION.tree.md](VERIFICATION.tree.md) 先写红测：命名 `test_issue<N>_<slug>`（或 `issue_<N>_*`），必须经真实 `graftd` 二进制 + 真实 `git` 子进程/HTTP 入口。
3. 实现只改对应 crate，遵守 `AGENTS.md`：零 `unsafe`、封闭 ADT、CP 不依赖 DP、无 AI 署名 trailer。
4. 提交前在隔离 `CARGO_TARGET_DIR`（如 `/data01/autoprogram/target/graft`）与 `TMPDIR` 下运行：
   ```bash
   ./scripts/check.sh                                   # V0: fmt + clippy + ADT + 边界 + cargo test + release
   ./scripts/run-git-suite.sh --mode httpd             # V1（触及 graft-dp 时必跑，30/30）
   cargo test --workspace -- test_issue<N>_             # V2 唯一确定性证明
   ```
5. PR 指向 `thinkseek/graft` 的 `main`；**不要**运行 `scripts/verify-and-tag.sh`（由合并后的父流程打 tag）；不要推送/写入 `nwverse/persona`。
6. 合并后回填本文件状态（🟡→✅）与证据行；任何“已交付”声明必须能在 `origin/main` 复跑对应测试。
