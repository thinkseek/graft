# Graft Architecture Spine (`主心骨` · SSOT)

> 控制面与数据面物理拆分、上游 Git 源码（锁定 `v2.52.0`，见 `ref/git-testsuite/UPSTREAM.lock`）底层利用及 Persona/Spawn 平台衔接详见 [docs/CONTROL-DATA-PLANE.tree.md](CONTROL-DATA-PLANE.tree.md)。

```text
thinkseek/graft :: SPINE [LIVE · v0.2]
├── 0_North_Star (最终产品效果定义 · 唯一目标)
│   ├── External_Contract         ──> 100% 标准 Git Wire Protocol (Smart HTTP v2 + Push Options + proc-receive + bundle-uri)
│   │                                 + GitHub-aligned Git Data / Pulls / Check-Runs REST API + Persona Adapter API + SSE 事件流；
│   │                                 任意未修改的 git / Claude Code / Codex / AGY / Persona code_host 开箱即用
│   ├── Plane_Split_Internals     ──> **薄控制面 (`controlplane`) × 高吞吐数据面 (`dataplane`)** 严格分离：
│   │                                 控制面零 `.git` IO，专责主权/虚拟视图/FencingEpoch/租约/列车调度/雷达/精确验证账本；
│   │                                 数据面专责 Git Smart HTTP v2、Reftable 裸仓、批量 `merge-tree --stdin`、隔离包隐私扫描、影子拉取与 CAS 制品存储
│   └── Persona_First_Rollout     ──> 首个生产锚点为 `nwverse/persona`：先以 Shadow 模式实时镜像真实代码与 PR 流量，
│                                     用真实数据量化「瘦身率 / 提前拦截率 / 冲突预测命中率」后再渐进切流
│
├── 1_Persona_Pain_Map [EMPIRICAL @ 2026-12-18 · 10 痛点 -> 唯一服务端解法]
│   ├── P01 · Red_Main_Drift      ──> [实证: 20/63 (31.7%) Open Issue 为 Since #... 主干漂移; 240 PR/天]
│   │                                 Git 表面: `git push origin HEAD:refs/for/main` (或普通分支 push) + `/train` API
│   │                                 内部机制: 控制面调度 + 数据面单进程 `git merge-tree --write-tree --stdin` 投机合并列车，
│   │                                           累加计算 `main + C1 + C2...` 并预警共享预算热点，隔离冲突项不阻塞后续独立 PR
│   ├── P02 · Ref_Worktree_Race   ──> [实证: #2705/#16759/#10584/#18771 FETCH_HEAD 与共享 refs 竞态]
│   │                                 Git 表面: 标准 `ls-refs` / `upload-pack` / `receive-pack` + `refs/changes/<id>/head`
│   │                                 内部机制: 控制面裁决虚拟 Ref 视图 + `proc-receive` 零分支名碰撞 + 跨 rebase 稳定 `ChangeID` + Reftable 原子事务
│   ├── P03 · Binary_Ref_Bloat    ──> [实证: 2.44 GB / 982 分支中 311 条 artifacts/pr-assets 占 ~940 MiB]
│   │                                 Git 表面: 标准 `git clone` / `git fetch` (`filter=blob:none`, `bundle-uri`, `/all/{owner}/{repo}.git` 全量视图)
│   │                                 内部机制: `uploadpack.hideRefs` 默认屏蔽二进制垃圾前缀 + 影子拉取负 refspec 过滤 + 数据面独立 CAS 制品仓
│   ├── P04 · Comment_Claim_Race  ──> [实证: 19 KB collaboration.md 靠人工 `Claim:` 评论抢占与 24h 手算过期]
│   │                                 Git 表面: Push Options (`-o claim=34725 -o agent=silk -o strict-lease=true`) + `/leases` REST API
│   │                                 内部机制: 控制面带 TTL 的原子 `Lease` (按 Issue / 路径前缀互斥) + 推送期 sideband 实时告警/拦截
│   ├── P05 · Blind_Blast_Radius  ──> [实证: #27870/#28023 单测全绿却打破全局 archguard/doc_paths/budget/core-paths]
│   │                                 Git 表面: `git push` sideband 实时回传 + `/compare` & `/pulls/:n` 结构化摘要
│   │                                 内部机制: 控制面按可信 `base` 策略计算模块影响面、Core 路径命中、删除路径引用与共享热点 (`archguard`/`prompt_sizes`/`i18n`/`module-classification`)
│   ├── P06 · GitHub_Poll_Limits  ──> [实证: rate_limit、分钟级轮询、mergeable=UNKNOWN (#2024)、check 乱序 (#34709)]
│   │                                 Git 表面: GitHub 对齐 REST API + Persona Adapter API + `/events` SSE 推送
│   │                                 内部机制: 数据面直接计算确定性 `Mergeability` (永无 UNKNOWN)，控制面事件驱动零轮询限流
│   ├── P07 · Untrusted_Policy    ──> [实证: 必须由 trusted `HEAD^1` 运行门禁，PR 不可削弱 `SUPER_RULES`/scripts]
│   │                                 Git 表面: `git-receive-pack` `pre-receive` 隔离包校验 + sideband 拒绝原因
│   │                                 内部机制: 控制面严格从可信 `base` 树读策略，数据面在 `GIT_QUARANTINE_PATH` 入库前完成隐私/密钥扫描
│   ├── P08 · Missing_Provenance  ──> [实证: pr_watch_repair 需重建 base worktree 才能判断“是否 main 本身就红”]
│   │                                 Git 表面: `/commits/:sha/check-runs` + Persona `DeliveryGateState`
│   │                                 内部机制: 控制面不可变 `Attestation` 严格绑定 `(base_oid, head_oid, check_id, policy_hash)` 与 O(1) `base_also_failed` 归因
│   ├── P09 · Mechanical_Conflict ──> [实证: wire_gen.go / baselines / 排序清单在高频合并下反复机械冲突]
│   │                                 Git 表面: 透明服务端合并与 `/radar` 冲突分级 (`mechanical_only`)
│   │                                 内部机制: 按可信 `base` `.gitattributes` (`linguist-generated=true`) 与规则区分机械冲突与真实语义冲突
│   └── P10 · Zero_Risk_Adoption  ──> [实证: Persona 每日 240 PR 在线奔跑，绝不可停摆硬切]
│                                     Git 表面: 标准 Git 远端地址 + Persona `repositorywire` 兼容接口
│                                     内部机制: 三态 `RepoMode` (`ShadowReadOnly` -> `ShadowWriteThrough` -> `Primary`) + `FencingEpoch` 写栅栏平滑演进
│
├── 2_Core_Closed_ADTs (Sum/Product 严格分离 · 非法态不可表示)
│   ├── NodeRole     := AllInOne {} | ControlPlane {} | DataPlane {} | Hook {}
│   ├── RepoMode     := ShadowReadOnly | ShadowWriteThrough | Primary
│   ├── Mergeability := Clean { result_tree_oid } | Conflict { conflict_paths[], mechanical_only } | Unchecked { reason }
│   ├── ChangeState  := Open | Queued | Merged { merged_commit_oid } | Closed
│   ├── PolicyVerdict:= Allow { warnings[], core_paths[], blast_modules[], hotspot_hits[] } | Reject { code, rule_id, summary, paths[] }
│   ├── Attestation  := Pass | Fail { base_also_failed } | InfraError  # 严格绑定 (base_oid, head_oid, check_id, policy_hash)
│   ├── Principal    := Human { login } | Agent { login, agent_id, machine_id, session_id }
│   ├── BundleAccess := AuthenticatedOnly {} | PublicRead {}
│   ├── MainDriftVerdict := Unchanged {} | DisjointClean {} | Overlapping { overlapping_paths[] } | Unverifiable { reason }  # 严格调度提示，绝不绕过精确 base 门禁
│   ├── TreeScanScope    := FullTree { rev } | Delta { base, head }  # 零检出裸 ODB 扫描范围
│   ├── TreeScanBinaryMode := ScanRaw {} | SkipBinary {}  # 默认 fail-closed 扫描二进制，SkipBinary 需显式声明并绑定 rules_digest
│   ├── TreeScanOutcome  := Clean {} | Findings {} | Truncated { reason }  # 超限/超大 blob/预算截断一律 fail-closed
│   └── FencingEpoch := 单调递增 `uint64` (由控制面按仓库签发，数据面所有写操作必须检验 epoch 严防脑裂/过期覆写)
│
├── 3_Package_Layout (Rust workspace · 零外部 Git 依赖 · 单静态二进制 · 强制平面隔离)
│   ├── crates/graftd/          ──> 单二进制入口 `src/main.rs` (`--role all-in-one|control-plane|data-plane`；`init` / `hook` / `ssh-serve` / `httpd-compat` 子命令；`home.rs` 解析 GRAFT_HOME)
│   ├── crates/graft/           ──> CLI `src/{main,args,commands,httpclient,render}.rs`
│   │                             子命令: repo(create/list/update/delete)、changes/pulls、change、radar、scan、train(status/materialize/execute/plan/bisect)、land、lease、check、artifact、events、shadow、peer、maintain、doctor
│   ├── crates/graft-git/       ──> Drop-in Git CLI 封装 `src/main.rs` (`git graft ...` 分发；从环境注入 `lease`/`agent`/`session` Push Option，#13)
│   ├── crates/graft-core/      ──> 纯契约/逻辑 crate (零 git、零网络):
│   │                             `model.rs` 封闭 ADT；`wire.rs` CP↔DP JSON 契约；`traits.rs` 平面边界；
│   │                             `policy.rs` 可信 Base 策略/扫描/机械分类；`mechanical.rs` #26 确定性冲突解算纯函数；
│   │                             `pattern.rs` glob/globstar；`federation.rs` Ed25519/COB；`tls.rs`、`http_body.rs`
│   ├── crates/graft-cp/        ──> 控制面 crate (禁止依赖 graft-dp / `Command::new("git")`):
│   │                             `http.rs` REST/SSE/WebUI(`web_ui.html`) + `/api/v1/persona/*`；`controlplane.rs`
│   │                             Radar/Train/Materialize/Execute/Shadow/Hook 编排；`store.rs` WAL+分页；
│   │                             `auth.rs` RBAC/Principal；`nodes.rs` 多 DP 注册表；`github.rs`；`compat.rs` Go JSON 兼容
│   ├── crates/graft-dp/        ──> 数据面 crate:
│   │                             `dataplane.rs` DP 服务/epoch/CAS/artifact/Merkle 树扫描快照 (`TreeScanSnapshot`) 与大小绑定 `(verdict, size)` blob 缓存；`read_cache.rs` 每仓 `maintain_gen` + 内容寻址 ODB/CommitTree/MergeBase/MergeTree/ScanFullTree/ScanDelta 缓存；
│   │                             `gitexec.rs` ODB/`merge-tree --stdin`/8 路并行 `cat-file --batch` 裸仓扫描/`diff_tree_scan_changes`/批量缺对象检查/`maintain_odb` 空闲快路径/机械冲突重建/GC；`hooks.rs` pre/post-receive；
│   │                             `rpc.rs` `/internal/dp/*`；`httpdcompat/` Smart HTTP v2 (read-through pull-on-miss + 256 KiB gzip 预读上限) + 手写 HTTP/2/HPACK；
│   │                             `lfs.rs` Git LFS Batch API；`ssh.rs` SSH 传输
│   ├── ref/git-testsuite/      ──> 上游 `git/git@v2.52.0` 一致性套件锁定参考与执行器 (`UPSTREAM.lock` / `run.sh`)
│   ├── scripts/                ──> `check.sh`(V0)、`run-git-suite.sh`(V1)、`release.sh`、`upgrade-systemd.sh`、`verify-and-tag.sh`
│   └── deploy/systemd/graftd.service ──> N252 零中断 systemd 单元
│
└── 4_Capability_Proof_Tree (Rust 1-to-1 生产接线证明 · 真实 `graftd` 二进制 + 真实 git 子进程 E2E；测试名见 `crates/*/tests/`)
    ├── CAP-00 · Plane_Boundary_Guard       ──> `cargo tree -p graft-cp` 无 graft-dp + `check.sh` G2 grep `Command::new("git")`
    ├── CAP-01 · GitSmartHTTP_VirtualRefs   ──> `graft-dp/src/httpdcompat/smart.rs`        <- `git_protocol_link1_e2e.rs::test_issue9_*` / `v2_e2e.rs` (hidden refs、reftable)
    ├── CAP-02 · PreReceive_Policy_Sideband ──> `graft-dp/src/hooks.rs` + CP 裁决          <- `security_gates_e2e.rs::test_issue29_*` / `security_hardening_e2e.rs::test_issue30_*`
    ├── CAP-03 · ProcReceive_RefsForMain    ──> `hooks.rs` + `controlplane.rs`             <- `train_proof_writethrough_e2e.rs::test_issue25_*`
    ├── CAP-04 · Batch_MergeTree_Train      ──> `gitexec::batch_merge_tree` + DP RPC      <- `test_issue25_*` (`--stdin` + FencingEpoch)
    ├── CAP-05 · Live_Overlap_Radar         ──> `controlplane::build_radar`               <- `megarepo_chaos_sim.rs` (`test_issue44_*`, radar pair 断言)
    ├── CAP-06 · Enforceable_Leases        ──> `store.rs` + CP                           <- `security_hardening_e2e.rs::test_issue31_*`
    ├── CAP-07 · ExactHead_Attestations     ──> `store.rs` + `persona_gate`               <- `train_proof_writethrough_e2e.rs::test_issue32_*`
    ├── CAP-08 · DP_CAS_Artifact_Offload    ──> `dataplane.rs` artifact + `http_body.rs` <- `artifact_put_get_and_attestation` (crates/graft-cp/tests/http_e2e.rs:265)
    ├── CAP-09 · Persona_Shadow_Sync         ──> `controlplane` + DP fetch + mock GitHub    <- `train_proof_writethrough_e2e.rs::test_issue34_*` (本地 mock 实跑；未直连 nwverse/persona)
    ├── CAP-10 · Persona_CodeHost_Contract  ──> `http.rs` `/api/v1/persona/repos/*` (分页读/写适配 + 严格 `(base,head)` `merge_proof`/`delivery_gate` 一致性，#36/#158/#159) <- `train_proof_writethrough_e2e.rs::test_issue36_persona_code_host_adapter_full_contract`
    ├── CAP-11 · Git_Suite_Conformance      ──> `httpdcompat/{smart,dispatch,h2}.rs` + `graft-git` <- `./scripts/run-git-suite.sh --mode httpd` (30/30; 详见 [docs/GIT-CONFORMANCE.tree.md](GIT-CONFORMANCE.tree.md))
    ├── CAP-12 · ZeroLag_Shadow_ReadThrough ──> `smart.rs` pull-on-miss + 60s 负缓存 + 公开 `bundle-uri` + HMAC-SHA256 入站 webhook (`#155`–`#157`/`#159`) <- `test_shadow_read_through_pull_on_miss_and_public_bundle_access` & `test_inbound_github_webhook_drives_subsecond_branch_and_pr_refresh`
    ├── CAP-13 · Train_Plan_Bisect_Drift    ──> `controlplane.rs` 子集批规划 (`graft-train-batch-v2` + 幂等 `materialize`) + 单快照 `O(log2 N)` 二分 + fail-closed 调度态漂移检查 (`#158`–`#159`) <- `test_phase2_train_plan_bisect_drift_check_and_persona_pulls_pagination`
    ├── CAP-14 · ZeroCheckout_ODB_Scan      ──> `POST /scan` + `graft scan` CLI + `graft-core::policy` SIMD `str::find` + DP 8 路并行 `cat-file --batch` + `(blob_oid, rules_digest)` 262k 大小绑定缓存 + `ScanFullTree`/`ScanDelta` 精确缓存与 `TreeScanSnapshot` Merkle `diff-tree` 增量更新 (`#161`–`#164`) <- `test_zero_checkout_odb_tree_and_delta_scan_caching_and_security` & `test_merkle_scan_incremental_parity_and_tight_blob_limit`
    ├── CAP-15 · Native_Backup_RestoreDrill ──> `graftd backup` (CP 状态+WAL+epoch+CAS+`git bundle create --all`+`list-heads` 原子 SHA-256 manifest, 严格排除凭据) + `graftd restore-drill` (隔离沙箱校验、重放计数、`fsck`、全 ref 逐字节对齐与 `--verify-against-home` 祖先校验, `#170`) <- `backup_restore_drill_e2e.rs::backup_and_verified_restore_drill_v2_e2e`
    ├── CAP-16 · WebConsole_AI_Intel        ──> `web_ui.html` 原生交互面板 (`POST /scan` 全树/PR Delta、`POST /train/plan` 批规划与 `MainDriftVerdict`、`POST /train/bisect` 二分拆批、Ops `bundle_access`/shadow 就绪面) + Chromium CDP 抗抖加固 (`#169`) <- `web_ui_and_browse_e2e.rs` & `scripts/ui-l1-check.mjs` (30/30)
    ├── CAP-17 · Cairn_Z3_Reconcile_Gates   ──> `spec/cairn/reconcile_and_gates.ca` (65/65 穷举证明 `decide_peer_reconcile`/`decide_main_drift`/`decide_tree_scan_outcome`/`decide_attestation_gate`) 编译零 `unsafe` Rust 核接线 `graft-cp`/`graft-dp` + `scripts/check.sh` 可选 `cairnc proof verify` (`#167`) <- `graft-core/tests/reconcile_gates.rs` & `graft-cp/tests/reconcile_gates_wiring.rs`
    ├── CAP-18 · Fleet_48Way_Concurrency    ──> `http.rs` `BaseWorkerPool` (`DEFAULT_BASE_WORKERS=64`, `idle > queue.len()` 零误溢/零 SSE 队头阻塞) + `scan_gate` `4->16` 有界等待 + DP `RwLock` 读缓存 (`#168`) <- `fleet_concurrency_e2e.rs::test_48_way_mixed_fleet_concurrency` (456/456 0 失败 `overflow_peak=0`)
    └── CAP-19 · BatchDigest_Atomic_Execute ──> `POST /train/plan/execute` + `graft train execute-batch` CLI: fail-closed 校验 `base_oid`/`batch_digest`/精确三元组 `(speculative_commit_oid, base_oid, policy_hash)` 批证明后单次 `FencingEpoch` CAS 原子落地、Saga 补偿回滚与自动释租 (`#171`) <- `train_batch_execute_e2e.rs`
```
