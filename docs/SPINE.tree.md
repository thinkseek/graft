# Graft Architecture Spine (`主心骨` · SSOT)

> 控制面与数据面物理拆分、上游 Git 源码（`v2.98-rc2`）底层利用及 Persona/Spawn 平台衔接详见 [docs/CONTROL-DATA-PLANE.tree.md](CONTROL-DATA-PLANE.tree.md)。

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
│   └── FencingEpoch := 单调递增 `uint64` (由控制面按仓库签发，数据面所有写操作必须检验 epoch 严防脑裂/过期覆写)
│
├── 3_Package_Layout (零外部依赖 · 单静态二进制 · 强制平面隔离)
│   ├── cmd/graftd/             ──> 单二进制入口 (`--role all-in-one|control-plane|data-plane` + `hook` + `httpd-compat` 子命令)
│   ├── cmd/graft/              ──> CLI (repo / shadow / radar / train / pulls / lease)
│   ├── cmd/graft-git/          ──> Drop-in Git CLI 封装 (`GIT_TEST_INSTALLED` 兼容、`git graft ...` 分发与租约 Push Option 透传)
│   ├── ref/git-testsuite/      ──> 上游 `git/git@v2.52.0` 一致性测试套件锁定参考与可复现执行器 (`UPSTREAM.lock` / `run.sh`)
│   ├── internal/model/         ──> 封闭 ADT 与核心契约结构 (纯数据结构，零 IO)
│   ├── internal/wire/          ──> CP <-> DP RPC 契约 + Persona `repositorywire` 兼容类型 (纯契约，零 IO)
│   ├── internal/policy/        ──> 纯可信 Base 策略解析、隐私/密钥扫描器、影响面与机械冲突分类 (零 gitexec 依赖)
│   ├── internal/store/         ──> 控制面原子状态仓 (Repos / RefEpoch / Changes / Leases / Attestations / Shadow / SSE)
│   ├── internal/gitexec/       ──> 数据面 OS/Git 原语 (`reftable` 裸仓、`merge-tree --stdin` 批处理、`commit-graph`、负 refspec)
│   ├── internal/dataplane/     ──> 数据面核心 (Git Smart HTTP v2 + Hooks + ODB/Batch Merge/Scan/Land/ShadowFetch + CAS Artifacts + `/internal/dp/*`)
│   └── internal/controlplane/  ──> 控制面核心 (REST/SSE/Persona API + Hook 裁决 + Radar/Train/Shadow 编排 + `/internal/cp/*`，零 gitexec!)
│
└── 4_Capability_Proof_Tree (P1 · 1-to-1 生产接线证明树 · 全部在真实双进程 CP/DP 分离模式实证)
    ├── CAP-00 · Plane_Boundary_Guard       ──> `internal/controlplane` 零 `gitexec` 导入 <- `TestArchitectureBoundaryControlPlaneZeroGitExec`
    ├── CAP-01 · GitSmartHTTP_VirtualRefs   ──> `internal/dataplane/githttp.go`          <- `TestSplitModeGitCloneFetchHiddenRefsAndReftable`
    ├── CAP-02 · PreReceive_Policy_Sideband ──> `internal/dataplane/hooks.go` + CP       <- `TestSplitModePushPolicyPrivacyAndSideband`
    ├── CAP-03 · ProcReceive_RefsForMain    ──> `internal/dataplane/hooks.go` + CP       <- `TestSplitModeRefsForMainTrainAndLand`
    ├── CAP-04 · Batch_MergeTree_Train      ──> `internal/gitexec` + `dataplane` + CP    <- `TestSplitModeRefsForMainTrainAndLand` (`--stdin` + `FencingEpoch`)
    ├── CAP-05 · Live_Overlap_Radar         ──> `internal/controlplane/controlplane.go`  <- `TestSplitModeOverlapRadarConflictsAndHotspots`
    ├── CAP-06 · Enforceable_Leases         ──> `internal/store/store.go` + CP           <- `TestSplitModeLeasesAttestationsArtifactsAndPersonaAPI`
    ├── CAP-07 · ExactHead_Attestations     ──> `internal/store/store.go` + CP           <- `TestSplitModeLeasesAttestationsArtifactsAndPersonaAPI`
    ├── CAP-08 · DP_CAS_Artifact_Offload    ──> `internal/dataplane/dataplane.go`        <- `TestSplitModeLeasesAttestationsArtifactsAndPersonaAPI`
    ├── CAP-09 · Persona_Shadow_Sync        ──> `internal/controlplane` + DP fetch       <- `TestSplitModeShadowSyncStripsBloat` + 真实 `nwverse/persona` 实跑
    ├── CAP-10 · Persona_CodeHost_Contract  ──> `internal/controlplane/http.go`          <- `TestSplitModeLeasesAttestationsArtifactsAndPersonaAPI`
    └── CAP-11 · Git_Suite_Conformance      ──> `internal/dataplane/{githttp,httpdcompat}.go` + `cmd/graft-git` <- `./scripts/run-git-suite.sh` (详见 [docs/GIT-CONFORMANCE.tree.md](GIT-CONFORMANCE.tree.md))
```
