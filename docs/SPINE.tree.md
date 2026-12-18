# Graft Architecture Spine (`主心骨` · SSOT)

```text
nwverse/graft :: SPINE [LIVE · v0.1]
├── 0_North_Star (最终产品效果定义 · 唯一目标)
│   ├── External_Contract         ──> 100% 标准 Git Wire Protocol (Smart HTTP v2 + Push Options + proc-receive)
│   │                                 + GitHub-aligned Git Data / Pulls / Check-Runs REST API + SSE 事件流；
│   │                                 任意未修改的 git / Claude Code / Codex / AGY / Persona code_host 开箱即用
│   ├── Internal_Intelligence     ──> 服务端全面重写为 AI-Native 内核：虚拟 Ref 视图、包隔离预检、无 worktree 内存三路合并、
│   │                                 投机合并列车 (Speculative Merge Train)、影响面与冲突雷达、可强制执行租约 (Lease)、
│   │                                 内容寻址精确 Head 验证证明 (Attestation)、独立 CAS 制品仓
│   └── Persona_First_Rollout     ──> 首个生产锚点为 `nwverse/persona`：先以 Shadow 模式实时镜像真实代码与 PR 流量，
│                                     用真实数据量化「瘦身率 / 提前拦截率 / 冲突预测命中率」后再渐进切流
│
├── 1_Persona_Pain_Map [EMPIRICAL @ 2026-12-18 · 10 痛点 -> 唯一服务端解法]
│   ├── P01 · Red_Main_Drift      ──> [实证: 20/63 (31.7%) Open Issue 为 Since #... 主干漂移; 240 PR/天]
│   │                                 Git 表面: `git push origin HEAD:refs/for/main` (或普通分支 push) + `/train` API
│   │                                 内部机制: `git merge-tree --write-tree --merge-base` 零 worktree 投机合并列车，
│   │                                           按队列叠加 `main + C1 + C2...` 并累计计算预算/棘轮增量，只放行绿树
│   ├── P02 · Ref_Worktree_Race   ──> [实证: #2705/#16759/#10584/#18771 FETCH_HEAD 与共享 refs 竞态]
│   │                                 Git 表面: 标准 `ls-refs` / `upload-pack` / `receive-pack` + `refs/changes/<id>/head`
│   │                                 内部机制: 虚拟隔离 Ref 视图 + `proc-receive` 零分支名碰撞 + 跨 rebase 稳定 `ChangeID`
│   ├── P03 · Binary_Ref_Bloat    ──> [实证: 2.44 GB / 982 分支中 311 条 artifacts/pr-assets 占 ~940 MiB]
│   │                                 Git 表面: 标准 `git clone` / `git fetch` (支持 `filter=blob:none`, `/all/{owner}/{repo}.git` 取全量)
│   │                                 内部机制: `uploadpack.hideRefs` 默认屏蔽二进制垃圾前缀 + 影子拉取负 refspec 过滤 + 独立 CAS 制品存储
│   ├── P04 · Comment_Claim_Race  ──> [实证: 19 KB collaboration.md 靠人工 `Claim:` 评论抢占与 24h 手算过期]
│   │                                 Git 表面: Push Options (`-o claim=34725 -o agent=silk`) + `/leases` REST API
│   │                                 内部机制: 服务端带 TTL 的原子 `Lease` (按 Issue / 路径前缀互斥) + 推送期 sideband 冲突告警
│   ├── P05 · Blind_Blast_Radius  ──> [实证: #27870/#28023 单测全绿却打破全局 archguard/doc_paths/budget/core-paths]
│   │                                 Git 表面: `git push` sideband 实时回传 + `/compare` & `/pulls/:n` 结构化摘要
│   │                                 内部机制: 服务端增量 tree-diff 计算模块影响面、Core 路径命中、删除路径引用、共享预算热点
│   ├── P06 · GitHub_Poll_Limits  ──> [实证: rate_limit、分钟级轮询、mergeable=UNKNOWN (#2024)、check 乱序 (#34709)]
│   │                                 Git 表面: GitHub 对齐 REST API + `/events` SSE 推送
│   │                                 内部机制: 本地裸仓直接计算确定性 `Mergeability` (永无 UNKNOWN)，事件驱动零轮询限流
│   ├── P07 · Untrusted_Policy    ──> [实证: 必须由 trusted `HEAD^1` 运行门禁，PR 不可削弱 `SUPER_RULES`/scripts]
│   │                                 Git 表面: `git-receive-pack` `pre-receive` 隔离包校验 + sideband 拒绝原因
│   │                                 内部机制: 所有隐私正则与受保护路径策略严格从可信 `base` 树读取，在 `GIT_QUARANTINE_PATH` 入库前拦截
│   ├── P08 · Missing_Provenance  ──> [实证: pr_watch_repair 需重建 base worktree 才能判断“是否 main 本身就红”]
│   │                                 Git 表面: `/commits/:sha/check-runs` + `refs/notes/graft/verify`
│   │                                 内部机制: 不可变 `Attestation` 严格绑定 `(base_oid, head_oid, check_id, policy_hash)` 与基线缓存
│   ├── P09 · Mechanical_Conflict ──> [实证: wire_gen.go / baselines / 排序清单在高频合并下反复机械冲突]
│   │                                 Git 表面: 透明服务端合并与 `/radar` 冲突分级 (`mechanical` vs `semantic`)
│   │                                 内部机制: 区分生成文件/追加型清单与真实语义冲突，标注可自动重建/自动重栈项
│   └── P10 · Zero_Risk_Adoption  ──> [实证: Persona 每日 240 PR 在线奔跑，绝不可停摆硬切]
│                                     Git 表面: 标准 Git 远端地址 + Persona `repositorywire` 兼容 URL 布局 (`/pull/:n`, `/issues/:n`)
│                                     内部机制: 三态 `RepoMode` (`ShadowReadOnly` -> `ShadowWriteThrough` -> `Primary`) 平滑演进
│
├── 2_Core_Closed_ADTs (Sum/Product 严格分离 · 非法态不可表示)
│   ├── RepoMode :=
│   │   ├── ShadowReadOnly     { upstream_url, hide_ref_prefixes, sync_interval_sec }
│   │   ├── ShadowWriteThrough { upstream_url, hide_ref_prefixes, auto_forward_push }
│   │   └── Primary            { mirror_url, hide_ref_prefixes, train_enabled }
│   │
│   ├── Mergeability :=
│   │   ├── Clean              { result_tree_oid, base_oid, head_oid }
│   │   ├── Conflict           { base_oid, head_oid, conflict_paths[], mechanical_only }
│   │   └── Unchecked          { reason }   # 仅对象缺失等明确前提未备态，绝非 GitHub 式无原因 UNKNOWN
│   │
│   ├── ChangeState :=
│   │   ├── Open               { change_id, ref, head_oid, base_oid }
│   │   ├── Queued             { change_id, head_oid, train_position, speculative_tree_oid }
│   │   ├── Merged             { change_id, head_oid, result_commit_oid, merged_at }
│   │   └── Closed             { change_id, head_oid, reason }
│   │
│   ├── PolicyVerdict :=
│   │   ├── Allow              { warnings[], core_paths[], blast_modules[], overlaps[] }
│   │   └── Reject             { code, rule_id, summary, paths[] }
│   │
│   ├── AttestationVerdict :=
│   │   ├── Pass               { duration_ms, summary, artifact_digest }
│   │   ├── Fail               { duration_ms, summary, base_also_failed, artifact_digest }
│   │   └── InfraError         { summary }
│   │
│   └── Principal :=
│       ├── Human              { login }
│       └── Agent              { owner_login, agent_id, machine_id, session_id }
│
├── 3_Wire_And_API_Contract (对齐标准 Git + GitHub 核心子集 + AI-Native 扩展)
│   ├── Git_Smart_HTTP_v2
│   │   ├── GET  /{owner}/{repo}.git/info/refs?service=git-upload-pack|git-receive-pack  (可选 `/all/{owner}/{repo}.git/...` 全量视图)
│   │   ├── POST /{owner}/{repo}.git/git-upload-pack    # 支持 protocol v2, partial clone, 虚拟隐藏垃圾 refs
│   │   └── POST /{owner}/{repo}.git/git-receive-pack   # 启用 push-options, pre-receive, proc-receive (refs/for/*)
│   │
│   ├── Git_Data_And_Forge_REST_v1 (对齐 GitHub 语义，零限流)
│   │   ├── GET  /healthz
│   │   ├── GET/POST /api/v1/repos
│   │   ├── GET  /api/v1/repos/{owner}/{repo}
│   │   ├── GET  /api/v1/repos/{owner}/{repo}/git/refs
│   │   ├── GET  /api/v1/repos/{owner}/{repo}/git/commits/{sha}
│   │   ├── GET  /api/v1/repos/{owner}/{repo}/compare/{base}...{head}
│   │   ├── GET/POST /api/v1/repos/{owner}/{repo}/pulls           # 对齐 GitHub PR 视图，内嵌精确 Mergeability/Overlaps/Blast
│   │   ├── GET  /api/v1/repos/{owner}/{repo}/pulls/{number}
│   │   └── GET/POST /api/v1/repos/{owner}/{repo}/commits/{sha}/check-runs
│   │
│   └── AI_Native_Control_Endpoints
│       ├── GET/POST/DELETE /api/v1/repos/{owner}/{repo}/leases   # 原子声明与自动过期租约
│       ├── GET  /api/v1/repos/{owner}/{repo}/radar               # 全仓活跃变更冲突与热点预算矩阵
│       ├── GET/POST /api/v1/repos/{owner}/{repo}/train           # 投机合并列车实时演算与入队
│       ├── GET/POST /api/v1/repos/{owner}/{repo}/shadow/status   # 影子同步状态、瘦身量化、漂移预测账本
│       ├── POST /api/v1/repos/{owner}/{repo}/shadow/sync         # 触发/上报一次上游影子同步
│       ├── POST/GET /api/v1/repos/{owner}/{repo}/artifacts       # 独立内容寻址制品存储 (截图/日志脱离 Git 历史)
│       └── GET  /api/v1/repos/{owner}/{repo}/events              # SSE 实时事件流 (零轮询)
│
├── 4_Package_Layout (极简正交 · 零外部依赖 · 单静态二进制)
│   ├── cmd/graftd/         ──> HTTP/Git Smart Server 入口 (含内部 `hook` 子命令供 git-receive-pack 回调)
│   ├── cmd/graft/          ──> CLI (shadow sync / radar / train / lease / repo 管理)
│   ├── internal/model/     ──> 封闭 ADT 与核心契约结构 (纯数据结构，零 IO)
│   ├── internal/gitexec/   ──> 轻量 OS 原语封装 (`git` 裸仓操作、`merge-tree`、`diff-tree`、ref 统计、负 refspec 同步)
│   ├── internal/store/     ──> 单目录原子持久化状态仓 (元数据 + 变更 + 租约 + 证明 + CAS 制品 + 事件总线)
│   ├── internal/policy/    ──> 可信 Base 策略加载器、隐私/密钥预检、受保护路径、模块影响面与热点预算识别
│   ├── internal/engine/    ──> 核心 AI-Native 引擎 (Mergeability、Overlap Radar、Speculative Merge Train、Change 生命周期)
│   ├── internal/shadow/    ──> 上游 GitHub 影子镜像器 (代码洁净拉取 + PR/Issue 元数据同步 + 漂移回归对比账本)
│   └── internal/server/    ──> Git Smart HTTP v2 处理器 + Pre-Receive/Proc-Receive Hook 闭环 + REST/SSE API
│
└── 5_Capability_Proof_Tree (P1 · 1-to-1 生产接线证明树 · 严禁零调用空壳)
    ├── CAP-01 · GitSmartHTTP_VirtualRefs  ──> `internal/server/githttp.go`   <- `TestGitCloneFetchHiddenRefs` + 实仓 clone
    ├── CAP-02 · PreReceive_Policy_Sideband──> `internal/server/hooks.go`     <- `TestGitPushPolicyPrivacyAndSideband`
    ├── CAP-03 · ProcReceive_RefsForMain   ──> `internal/server/hooks.go`     <- `TestGitPushRefsForMainChangeID`
    ├── CAP-04 · ZeroWorktree_MergeTrain   ──> `internal/engine/train.go`     <- `TestSpeculativeMergeTrain`
    ├── CAP-05 · Live_Overlap_Radar        ──> `internal/engine/radar.go`     <- `TestOverlapRadarDetectsConflictsAndHotspots`
    ├── CAP-06 · Enforceable_Leases        ──> `internal/store/store.go`      <- `TestLeaseAcquisitionContentionAndExpiry`
    ├── CAP-07 · ExactHead_Attestations    ──> `internal/store/store.go`      <- `TestAttestationBoundToBaseAndHead`
    ├── CAP-08 · CAS_Artifact_Offload      ──> `internal/store/artifacts.go`  <- `TestArtifactCASOffload`
    └── CAP-09 · Persona_Shadow_Sync       ──> `internal/shadow/sync.go`      <- `TestShadowSyncStripsBloat` + 真 `nwverse/persona` 实跑
```
