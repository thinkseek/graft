# Graft Control Plane & Data Plane Architecture (`控制面 / 数据面设计` · SSOT)

> 本设计锚定三份一手源码实证：
> 1. **上游 Git 源码**（`git/git v2.98-rc2`：`serve.c`、`ls-refs.c`、`upload-pack.c`、`builtin/receive-pack.c`、`builtin/merge-tree.c`、`refs/refs-internal.h`、`odb.h`、`bundle-uri.adoc`、`packfile-uri.adoc`、`large-object-promisors.adoc`、`reftable.adoc`）；
> 2. **Persona 平台架构**（`nwverse/persona`：薄 Hub / Managers / Resident Node、`repositorywire` 零 IO 契约包、`repomirrors` 节点镜像、`DeliveryGateState` / `MergeProof`）；
> 3. **Spawn 与业界代码平台架构**（`thinkseek/spawn` 薄公网控制面 + DB-blind 算力节点 + `FencingToken` + R2 旁路；GitHub `babeld/Spokes/GitRPC`、GitLab `Workhorse/Gitaly`、Meta `Mononoke`）。

```text
thinkseek/graft :: CONTROL_DATA_PLANE [LIVE · v0.2]
├── 0_Top_Level_Topology (薄控制面 × 高吞吐数据面 × 同构单二进制三角色)
│
│   Git Clients / Agents (git, gh, Claude, Codex, AGY, herdr)
│     │                                      │
│     │ Git Smart HTTP v2 / SSH              │ GitHub-aligned REST / AI-Native REST / SSE / Persona Adapter
│     ▼                                      ▼
│   ┌───────────────────────────────────┐  ┌────────────────────────────────────────────┐
│   │  DATA PLANE (`graftd data-plane`) │  │   CONTROL PLANE (`graftd control-plane`)   │
│   │  (部署于 N252 / n199 等高 I/O 节点)│  │   (部署于薄控面节点如 gcp-edge / 零 .git)    │
│   │                                   │  │                                            │
│   │  1. Git Wire Ingress/Egress       │◄─┼── Authorize + Virtual Ref View + BundleURI │
│   │     - Protocol v2 (ls-refs/fetch/ │  │                                            │
│   │       filter/ref-in-want/bundle)  │  │  1. Authoritative Coordination State       │
│   │     - receive-pack + Quarantine   ├──┼─► Hooks (pre-receive / proc-receive / post)│
│   │       + push-options + sideband   │  │     - Change-ID 分配与生命周期              │
│   │  2. Storage & ODB                 │  │     - Monotonic `RefEpoch` 写栅栏          │
│   │     - Bare Git (`reftable` ref    │  │     - TTL 原子 `Lease` (替代 Claim: 评论)  │
│   │       backend + commit-graph +    │  │     - Exact-Head `Attestation` 账本        │
│   │       geometric repack / MIDX)    │  │  2. AI-Native Intelligence Engine          │
│   │     - 独立 CAS 制品仓 (截图/日志   │◄─┼── Typed DP RPC (`/internal/dp/*`)          │
│   │       永久脱离 Git packfile)      │  │     - Overlap Radar (调 DP 批量 merge-tree) │
│   │     - Bundle/Packfile-URI 静态源  │  │     - Speculative Merge Train 调度与演算   │
│   │  3. Stateless Warm Compute        │  │     - Trusted-Base Policy 裁决与哈希绑定   │
│   │     - `git merge-tree --stdin`    │  │     - Shadow 编排 (GitHub PR API + 账本)   │
│   │       批处理内存 ORT 三路合并      │  │  3. External & Persona Surfaces            │
│   │     - 隔离包隐私/密钥流式扫描      │  │     - GitHub-aligned Git/Pulls/Checks REST │
│   │     - 上游影子拉取 (负 refspec)    │  │     - SSE `/events` 实时事件流 (零轮询)    │
│   └───────────────────────────────────┘  │     - Persona `repositorywire` 兼容接口    │
│                                          └────────────────────────────────────────────┘
│
├── 1_Git_Source_Insights (直接来自 git/git 源码的 6 项底层利用)
│   ├── I1 · Protocol_v2_Command_Split   ──> `serve.c:146-190`: Protocol v2 天生无状态分命令 (`ls-refs` / `fetch` / `bundle-uri` /
│   │                                        `object-info` / `server-option` / `session-id` / `promisor-remote`)：
│   │                                        控制面可按主权与视图裁决 `HiddenRefPrefixes` 与 `BundleURI`，数据面只管高速吐包
│   ├── I2 · ReceivePack_5Stage_Pipeline ──> `builtin/receive-pack.c:2056-2175`:
│   │                                        (1) 解包入 `odb_transaction` 隔离区 (`GIT_OBJECT_DIRECTORY`) + `check_connected` ->
│   │                                        (2) `pre-receive` 在隔离期内执行（数据面本地扫隐私/密钥 + 调控制面核策略/租约，拒绝即销毁隔离区零污染）->
│   │                                        (3) `odb_transaction_commit` 落盘 ->
│   │                                        (4) `proc-receive` 接管 `refs/for/*` 映射为稳定 `refs/changes/<n>/head` ->
│   │                                        (5) `execute_commands` + `post-receive` 通知控制面刷新变更与事件流
│   ├── I3 · Batch_MergeTree_Stdin       ──> `builtin/merge-tree.c:615-658`: 单进程 `git merge-tree --write-tree --name-only --no-messages --stdin`
│   │                                        支持 `<base> -- <tree1> <tree2>` 与 `<b1> <b2>` 混合批量输入，输出 `1|0\0<tree>\0[paths\0]\0`；
│   │                                        复用热 mmap packfile + commit-graph，百条 PR 雷达与列车演算从百次 fork 降为 1 次调用
│   ├── I4 · Reftable_Ref_Backend        ──> `refs/refs-internal.h` + `reftable.adoc`: 裸仓默认 `--ref-format=reftable` 初始化，
│   │                                        消除 `packed-refs` O(N) 重写锁竞争，单 ref 查表 20µs、原子推送 O(变更量)
│   ├── I5 · Bundle_And_Packfile_URIs    ──> `bundle-uri.adoc` + `packfile-uri.adoc` + `large-object-promisors.adoc`:
│   │                                        大仓冷克隆通过 Protocol v2 `bundle-uri` 指向 R2/CDN/LAN 静态 bundle（带 `creationToken` + `filter=blob:none`），
│   │                                        99% 静态历史绕过 Git 服务器直下，与 Spawn R2 旁路哲学完全同构
│   └── I6 · ODB_Geometric_Maintenance   ──> `odb.h:121-149`: 影子同步与批量写入后运行 `commit-graph write --reachable --changed-paths`，
│                                            让 `diff-tree`、`merge-base` 与 `upload-pack` 维持毫秒级路径过滤
│
├── 2_Strict_Plane_Boundaries (硬隔离不变量 · 编译期 + 测试门禁锁死)
│   ├── CP_Zero_Git_IO                   ──> `internal/controlplane` **严禁导入 `internal/gitexec` 或调用本地 `git` 二进制**，
│   │                                        不持有任何 `.git` 目录或二进制制品文件（由 `TestArchitectureBoundaryControlPlaneZeroGitExec` 机检锁死）
│   ├── DP_Zero_Business_Truth           ──> `internal/dataplane` 不持有 `Changes`/`Leases`/`Attestations`/`RepoMode` 业务状态，
│   │                                        一切准入/虚拟视图/租约/变更号均由控制面裁决；所有写操作受 `FencingEpoch` 单调递增栅栏保护
│   ├── Single_Wire_Contract             ──> `internal/wire` 为 CP <-> DP 与 Persona 适配的唯一纯数据结构契约包（零 IO）；
│   │                                        `AllInOne` 与分布式 `ControlPlane` + `DataPlane` 共用同一套 `wire.DataPlaneClient` 接口
│   └── Raw_Bytes_Stay_In_DP             ──> 隔离包 diff 扫描、packfile 流、截图/日志 CAS 制品全部留在数据面执行与存储，
│                                            不把大 diff 或二进制载荷灌入薄控制面内存
│
├── 3_CP_DP_RPC_Surface (`internal/wire` · 鉴权头 `X-Graft-Internal-Token`)
│   ├── CP_To_DP (`/internal/dp/*`)
│   │   ├── POST /internal/dp/repos/ensure       ──> 初始化 reftable 裸仓、配置 Git v2 与 hook 入口
│   │   ├── POST /internal/dp/git/refs           ──> 列出裸仓 refs（供控制面按虚拟视图过滤）
│   │   ├── POST /internal/dp/git/commit         ──> 读取单提交元数据
│   │   ├── POST /internal/dp/git/diff           ──> 计算 merge-base 与增/改/删路径清单
│   │   ├── POST /internal/dp/git/blob           ──> 严格从可信 `base_oid` 读单个策略文件 (`schema/core-paths.txt`/`.gitattributes`)
│   │   ├── POST /internal/dp/git/merge-tree     ──> 单次/批量 `git merge-tree --stdin` 内存三路合并（支撑 Radar & Train）
│   │   ├── POST /internal/dp/git/scan           ──> 数据面本地执行隔离包隐私/密钥正则与提交信息扫描（零大 diff 跨网）
│   │   ├── POST /internal/dp/git/update-ref     ──> 带 `fencing_epoch` 与 `expected_old_oid` 的原子 CAS ref 更新
│   │   ├── POST /internal/dp/git/land           ──> 带 `fencing_epoch` 的无 worktree 原子 `merge-tree` + `commit-tree` + CAS 落地
│   │   ├── POST /internal/dp/shadow/fetch       ──> 上游 `ls-remote` 盘点 + 负 refspec 洁净拉取 + PR 批量拉取 + `commit-graph` 维护
│   │   └── PUT/GET /internal/dp/artifacts/{dig} ──> 内容寻址二进制制品存取（脱离 Git 历史与控制面）
│   │
│   └── DP_To_CP (`/internal/cp/*`)
│       ├── POST /internal/cp/authorize          ──> Git Smart HTTP 入口鉴权 + 返回 `HideRefPrefixes` / `BundleURI` / `RepoMode`
│       └── POST /internal/cp/hooks              ──> `pre-receive` / `proc-receive` / `post-receive` 统一回调控制面裁决与入列
│
├── 4_Deployment_Modes (`graftd --role <mode>` · 封闭和类型)
│   ├── `all-in-one`    ──> 开发/单机影子模式：单进程同端口挂载 CP + DP，走内存 `LocalClient` 零网络开销，但严格保持代码边界隔离
│   ├── `control-plane` ──> 薄公网/主控面模式（如 `gcp-edge`）：零 `.git`、零大磁盘，通过 `--dp-url` 调度远端数据面
│   ├── `data-plane`    ──> 高 I/O 数据与计算节点模式（如 `N252`/`n199`）：承载 Git Smart HTTP v2、Reftable ODB、批量合并与影子镜像，通过 `--cp-url` 回调控制面
│   └── `hook`          ──> `git-receive-pack` 子进程内联回调模式
│
└── 5_Persona_Native_Integration (与 `nwverse/persona` 平台无缝衔接)
    ├── Git_URL_Compat       ──> Persona 节点 `repomirrors` 直接将 `clone_url` 指向 Graft Data Plane，零客户端改动即可剥离 311 条垃圾分支
    ├── Code_Host_Adapter    ──> Control Plane 提供 `/api/v1/persona/repos/{owner}/{repo}/pulls/{number}`：
    │                            直接返回对齐 `repositorywire.AdapterPRGetResult` + `MergeProof` + `DeliveryGateState` 的精确结构，
    │                            彻底消除 GitHub 分钟轮询与 `mergeable: UNKNOWN`
    └── Shared_DNA_With_Spawn──> 同构的「薄控制面 + 无状态/DB-blind 数据计算面 + FencingEpoch + CAS 制品旁路」体系
```
