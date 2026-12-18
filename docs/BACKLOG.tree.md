# Graft Open Issue Graph & Backlog Index (`全量任务与证据链索引` · SSOT)

> 锚定代码基线：`nwverse/graft@897173f`。全仓共 **8 个父级 Epic × 37 个可执行 Sub-Issue = 45 个 Open Issues**，所有父子关系已通过 GitHub Native Sub-Issues 强绑定；所有单据统一遵守 [docs/VERIFICATION.tree.md](VERIFICATION.tree.md) 唯一验证公式 `Done(I) ⇔ V0 ∧ V1 ∧ V2(I) ∧ V3(I)`。

- **立即可并行认领（`Depends-On: none`）**：**25 / 37** 个 Sub-Issue，任意组织内开发者或 AI Agent 可零阻塞并行推进。
- **严格有向无环图（DAG）**：所有依赖链已机检无环；未注明 `Depends-On` 的子单之间彼此正交、修改域分离。

## 1. Epic 总览（8 大主轴）

| Epic | 主题 | 阶段 | CAP / Pain 映射 | Sub-Issues |
| :--- | :--- | :--- | :--- | :--- |
| [#1](https://github.com/nwverse/graft/issues/1) | Git 协议与传输层全对齐（HTTP/Archive/SSH/Bundle-URI/100% 测试收敛） | `Phase 0 → Phase 1` | `CAP-01, CAP-11 / P02, P03` | #9, #10, #11, #12, #13 |
| [#2](https://github.com/nwverse/graft/issues/2) | 控制面 / 数据面契约加固、持久化存储与生产级鉴权 | `Phase 0 → Phase 1` | `CAP-00, CAP-04 / P07, P10` | #14, #15, #16, #17, #18 |
| [#3](https://github.com/nwverse/graft/issues/3) | GitHub 对齐 REST API、Git Data CRUD 与可重放事件流全补齐 | `Phase 1` | `CAP-06, CAP-07, CAP-10 / P06, P10` | #19, #20, #21, #22, #23 |
| [#4](https://github.com/nwverse/graft/issues/4) | AI-Native 投机合并列车闭环、机械冲突自动解与影响面深度分析 | `Phase 1 → Phase 2` | `CAP-03, CAP-04, CAP-05 / P01, P05, P09` | #24, #25, #26, #27, #28 |
| [#5](https://github.com/nwverse/graft/issues/5) | 可信基线策略防绕过、隔离区流式安全扫描与强租约执行 | `Phase 0 → Phase 1` | `CAP-02, CAP-06, CAP-07 / P04, P07, P08` | #29, #30, #31, #32, #33 |
| [#6](https://github.com/nwverse/graft/issues/6) | `nwverse/persona` 深度对接、Phase 1 透写切流与组织多仓扩展 | `Phase 0 → Phase 1 → Phase 2` | `CAP-09, CAP-10 / P03, P06, P10` | #34, #35, #36, #37, #38 |
| [#7](https://github.com/nwverse/graft/issues/7) | Agent 体验增强、CLI 补全、流式 CAS 制品仓与全链路可观测性 | `Phase 0 → Phase 1` | `CAP-08 / P03, P06` | #39, #40, #41, #42 |
| [#8](https://github.com/nwverse/graft/issues/8) | 唯一验证共识自动化、GitHub Actions CI、混沌压测与零中断发布 | `Phase 0 → Phase 2` | `CAP-00, CAP-11 / P10` | #43, #44, #45 |

## 2. 完整父子树与依赖关系（37 个 Sub-Issues）

```text
nwverse/graft :: BACKLOG_DAG [8 Epics · 37 Sub-Issues · 25 Ready-Now]
├── #1 Git 协议与传输层全对齐（HTTP/Archive/SSH/Bundle-URI/100% 测试收敛）
│   ├── #9 [P1|phase:0-shadow] git-protocol: 生产数据面与一体模式补齐 git-upload-archive 与 /all 路由一致性  (deps: READY)  [V2: TestIssue9_DataPlaneUploadArchiveAndAllRouteParity]
│   ├── #10 [P1|phase:1-write-through] git-protocol: 新增 SSH Git 传输入口（graftd ssh-serve / ForceCommand）  (deps: #16)  [V2: TestIssue10_SSHGitTransportServeAndVirtualRefs]
│   ├── #11 [P1|phase:0-shadow] git-protocol: 数据面自动生成 Git Protocol v2 bundle-uri 静态包与增量轮转  (deps: READY)  [V2: TestIssue11_AutoBundleURIGenerationAndColdClone]
│   ├── #12 [P1|phase:0-shadow] git-protocol: 动态能力探测 allowRefInWant 与补齐 t5559 HTTP/2 全量 100% 零失败收敛  (deps: READY)  [V2: TestIssue12_AllowRefInWantGatingAndHTTP2Conformance]
│   └── #13 [P0|phase:0-shadow] git-protocol: 对齐 graft-git 与控制面 Push Option 协议（修复 graft.lease vs claim/lease-id 命名分裂）  (deps: READY)  [V2: TestIssue13_AlignGraftGitAndControlPlanePushOptions]
├── #2 控制面 / 数据面契约加固、持久化存储与生产级鉴权
│   ├── #14 [P0|phase:0-shadow] cp-dp: 数据面 FencingEpoch 高水位原子落盘，消除重启后写栅栏失效风险  (deps: READY -> blocks #17, #44)  [V2: TestIssue14_PersistDataPlaneFencingEpochAcrossRestarts]
│   ├── #15 [P0|phase:1-write-through] cp-dp: 控制面存储升级为增量持久化 + 分页/保留窗口（消除全仓大 JSON 写放大）  (deps: READY)  [V2: TestIssue15_ControlPlaneIncrementalStoreAndPagination]
│   ├── #16 [P0|phase:1-write-through] cp-dp: 实现组织级 AuthN/AuthZ、Principal 强绑定与防 X-Graft-Actor 头伪造  (deps: READY -> blocks #10, #29)  [V2: TestIssue16_AuthNAuthZPrincipalBindingAndAntiSpoof]
│   ├── #17 [P1|phase:2-primary] cp-dp: 多数据面节点注册表、按仓路由调度与 RPC 熔断/幂等重试  (deps: #14 -> blocks #44)  [V2: TestIssue17_MultiDataPlaneRegistryRoutingAndRetry]
│   └── #18 [P1|phase:0-shadow] cp-dp: 数据面后台 ODB 几何维护（geometric repack / MIDX / reftable 压缩 / CAS 制品 GC）  (deps: READY)  [V2: TestIssue18_DataPlaneODBMaintenanceAndCASGC]
├── #3 GitHub 对齐 REST API、Git Data CRUD 与可重放事件流全补齐
│   ├── #19 [P1|phase:1-write-through] forge-api: 补齐 GitHub 对齐 Git Data REST API（trees / blobs / refs CRUD / contents）  (deps: READY -> blocks #20)  [V2: TestIssue19_GitHubAlignedGitDataRESTAPI]
│   ├── #20 [P1|phase:1-write-through] forge-api: 补齐 Pull Request 全生命周期 API（PATCH / PUT merge / files / commits / reviews / comments）  (deps: #19, #27 -> blocks #36)  [V2: TestIssue20_PullRequestFullLifecycleRESTAPI]
│   ├── #21 [P0|phase:1-write-through] forge-api: 支持 PATCH /repos/{owner}/{repo} 动态配置更新与 RepoMode 状态机安全切换  (deps: READY -> blocks #34)  [V2: TestIssue21_RepoConfigUpdateAndModeTransition]
│   ├── #22 [P1|phase:1-write-through] forge-api: SSE /events 支持 Last-Event-ID 断点重放、事件过滤与 HMAC-SHA256 Webhook 投递  (deps: READY -> blocks #42)  [V2: TestIssue22_SSEReplayFilteringAndWebhooks]
│   └── #23 [P1|phase:1-write-through] forge-api: 对齐 GitHub Check-Runs 与 Combined Commit Status API（支持 PATCH 更新与分页）  (deps: READY -> blocks #32)  [V2: TestIssue23_GitHubAlignedCheckRunsAndCommitStatus]
├── #4 AI-Native 投机合并列车闭环、机械冲突自动解与影响面深度分析
│   ├── #24 [P0|phase:0-shadow] merge-train: 批量优化 SimulateTrain/BuildRadar RPC 并将 TrainPosition 与 SpeculativeTreeOID 持久化回写  (deps: READY -> blocks #25, #26, #42)  [V2: TestIssue24_BatchTrainRPCAndPersistTrainPosition]
│   ├── #25 [P0|phase:2-primary] merge-train: 实现投机合并列车执行闭环（物化投机树 → 精确证明门禁 → 原子批量落地 / 遇红自动剔除）  (deps: #24, #27, #32)  [V2: TestIssue25_SpeculativeMergeTrainExecutionController]
│   ├── #26 [P1|phase:2-primary] merge-train: 机械冲突自动解算引擎（排序清单 union-sorted 合并与可信生成文件策略）  (deps: #24, #33)  [V2: TestIssue26_MechanicalConflictAutoResolver]
│   ├── #27 [P1|phase:1-write-through] merge-train: 支持 LandChange 合并模式（squash/merge/ff-only）与落地后自动重算在途 PR Mergeability  (deps: READY -> blocks #20, #25)  [V2: TestIssue27_LandStrategyModesAndPostLandReeval]
│   └── #28 [P2|phase:1-write-through] merge-train: 删除路径悬空引用检查与多 PR 累计预算/热点阈值预警  (deps: READY)  [V2: TestIssue28_DeletedPathRefCheckAndCumulativeBudgetAlert]
├── #5 可信基线策略防绕过、隔离区流式安全扫描与强租约执行
│   ├── #29 [P0|phase:1-write-through] policy-security: 修复 -o allow-protected=true 自声明绕过漏洞，改为 RBAC/签名审批门禁  (deps: #16 -> blocks #34)  [V2: TestIssue29_FixAllowProtectedPathBypassVulnerability]
│   ├── #30 [P0|phase:0-shadow] policy-security: 修复隔离包扫描 100 提交截断漏洞，补齐流式扫描、大二进制拦截与自定义隐私规则集  (deps: READY)  [V2: TestIssue30_QuarantineFullCommitScanAndBinarySizeGuard]
│   ├── #31 [P1|phase:1-write-through] policy-security: 修复路径租约前缀误碰撞并支持仓级强制执行与合入自动释放  (deps: READY)  [V2: TestIssue31_LeaseBoundaryOverlapEnforcementAndAutoRelease]
│   ├── #32 [P0|phase:1-write-through] policy-security: 在 LandChange 与 Persona 状态面强制校验精确 (base_oid, head_oid, policy_hash) 证明门禁  (deps: #23 -> blocks #25, #36)  [V2: TestIssue32_EnforceExactHeadPolicyHashAttestationGate]
│   └── #33 [P1|phase:0-shadow] policy-security: 支持 ** 递归 Globstar 匹配与 .graft/policy.json 严格模式校验  (deps: READY -> blocks #26)  [V2: TestIssue33_GlobstarMatcherAndStrictPolicySchema]
├── #6 `nwverse/persona` 深度对接、Phase 1 透写切流与组织多仓扩展
│   ├── #34 [P0|phase:1-write-through] persona-shadow: 实现 Phase 1 ModeShadowWriteThrough（本地隔离预检 → 自动回写 GitHub 分支与 PR）  (deps: #21, #29, #35)  [V2: TestIssue34_ShadowWriteThroughUpstreamPushAndPRSync]
│   ├── #35 [P0|phase:0-shadow] persona-shadow: 修复 Shadow Sync 分页截断（>100 PR）、引入 ETag 条件轮询、回收已闭 PR 引用并上报拉取错误  (deps: READY -> blocks #34, #38)  [V2: TestIssue35_ShadowSyncPaginationETagPruneAndErrorHandling]
│   ├── #36 [P0|phase:1-write-through] persona-shadow: 完整对齐 nwverse/persona repositorywire 与 code_host.go 适配器契约  (deps: #20, #32)  [V2: TestIssue36_PersonaCodeHostAdapterFullContract]
│   ├── #37 [P1|phase:0-shadow] persona-shadow: 影子观察时间序列指标与主干回归预测命中率账本（Phase 0 退出证据自动化）  (deps: READY -> blocks #38, #42)  [V2: TestIssue37_ShadowTelemetryAndDriftPredictionLedger]
│   └── #38 [P2|phase:2-primary] persona-shadow: 声明式多仓配置与 @nwverse 全组织仓库接入（含 graft 自举镜像）  (deps: #35, #37)  [V2: TestIssue38_DeclarativeOrgMultiRepoOnboarding]
├── #7 Agent 体验增强、CLI 补全、流式 CAS 制品仓与全链路可观测性
│   ├── #39 [P1|phase:0-shadow] dx-ops: 补全 graft CLI 子命令（land / check / artifact / events / repo update / doctor）与紧凑终端输出  (deps: READY)  [V2: TestIssue39_CompleteGraftCLISubcommandsAndOutput]
│   ├── #40 [P1|phase:1-write-through] dx-ops: CAS 制品仓升级为流式传输、支持 Range/按变更列举与 artifacts/* 分支离线迁移工具  (deps: READY)  [V2: TestIssue40_StreamingCASArtifactsRangeAndMigrator]
│   ├── #41 [P1|phase:0-shadow] dx-ops: 接入结构化 slog 日志、Prometheus /metrics、/readyz 就绪探针与 Git session-id 链路追踪  (deps: READY)  [V2: TestIssue41_StructuredLogsMetricsReadyzAndSessionID]
│   └── #42 [P2|phase:1-write-through] dx-ops: 内置零依赖只读 Web 看板（/ui/ 实时展示 Radar / Train / Shadow / Leases / Attestations）  (deps: #22, #24, #37)  [V2: TestIssue42_EmbeddedReadOnlyLiveWebDashboard]
└── #8 唯一验证共识自动化、GitHub Actions CI、混沌压测与零中断发布
    ├── #43 [P0|phase:0-shadow] verification-ci: 建立 GitHub Actions CI 流水线强制执行 V0∧V1∧V2 唯一验证公式  (deps: READY)  [V2: TestIssue43_GitHubActionsCIEnforcingUniqueVerification]
    ├── #44 [P1|phase:1-write-through] verification-ci: 构建 CP/DP 分离模式混沌故障注入与并发压测套件  (deps: #14, #17)  [V2: TestIssue44_SplitPlaneChaosAndConcurrencyEnduranceSuite]
    └── #45 [P2|phase:0-shadow] verification-ci: 可复现发布打包脚本与 N252 systemd 零中断原子升级/回滚流程  (deps: READY)  [V2: TestIssue45_ReproducibleReleaseAndAtomicSystemdUpgrade]
```

## 3. 协作者快速认领指南

1. 优先从标记 `(deps: READY)` 的 `P0` / `P1` 子单中挑选一个未认领 Issue（可直接筛选 `type:sub` + `P0`）。
2. 严格对照该 Issue 的 `现状实证（证据链）` 与 `唯一验证公式`：先按 `TestIssue<N>_<Slug>` 写红测，再做最小接线实现。
3. 提交 PR 前本地跑通 `V2(I)` → `./scripts/check.sh`（`V0`）→ 若触及协议/ODB 再跑 `./scripts/run-git-suite.sh --mode httpd`（`V1`），PR 正文附 `Closes #<N>` 与实跑结果即可闭环。
