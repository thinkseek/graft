# RFC-001：Graft 联邦去中心化架构方案

**本方案将 Graft 设计为联邦去中心化代码管理网络，通过公钥身份、Git 原生签名元数据与可迁移主序器，把 GitHub 纳入网络作为一个对等节点，在完整保留 GitHub 生态的同时实现自主定制与无中心锁定。**

- 状态：草稿讨论 · 讨论单 [#46](https://github.com/nwverse/graft/issues/46)
- 锚定基线：`nwverse/graft@f9d2b43` · 关联验证共识 [docs/VERIFICATION.tree.md](../VERIFICATION.tree.md)

## 1. 核心矛盾与分层架构

现有 Git 协作仍高度中心化：代码历史虽在本地，但身份账号、PR、Review、测试证明与合并权限全部锁在单一平台数据库中。这导致两类直接限制：团队无法自由改造服务端合并与门禁逻辑，外部协作者也必须注册同一平台账号才能互通状态。

全量转为无主 P2P 同样不可行。根据 CAP 约束，系统必须按一致性需求切分为两层：

- **完全去中心化层**：代码对象、公钥身份、PR 与测试证明记录、基于确定基线计算的冲突雷达均为只增不改或确定性计算，任意节点离线复制后可独立验签并收敛到同一状态。
- **单仓定序层**：`refs/heads/main` 线性推进与独占路径租约 `Lease` 需要全局全序。`nwverse/persona` 日均约 240 个 PR 并发合入，缺乏唯一主序器会造成主干持续分叉，投机合并列车无法维持连续基线。

```mermaid
flowchart LR
  subgraph A["完全去中心化层 · 任意节点可完整复制与离线验签"]
    ODB["Git ODB · bundle-uri · CAS 制品"]
    ID["Ed25519 / SSH 公钥身份"]
    COB["签名元数据 refs/graft/cob/*"]
    RADAR["本地确定性冲突雷达"]
  end

  subgraph B["单仓定序层 · 由可信基线 .graft/delegates.json 授权"]
    SEQ["可迁移主序器 / 3 节点 Quorum"]
    MAIN["main 投机合并列车 · FencingEpoch"]
    LEASE["路径与 Issue 强互斥 Lease"]
  end

  GH["GitHub 对等节点\nShadow · Write-Through · Mirror"]
  EXT["外部组织 Graft 节点\n自有定制 · 公钥直连"]

  A --> B
  SEQ --> MAIN
  SEQ --> LEASE
  GH <-->|"标准 Git + PR 桥接"| B
  EXT <-->|"Git + 签名 COB 同步"| A
```

## 2. GitHub 作为网络节点的演进角色

采用去中心化拓扑后，GitHub 成为网络中一个标准对等节点，随阶段平滑切换职责，避免迁移期生态断裂：

| 演进阶段 | GitHub 节点角色 | Graft 节点角色 | 协作效果 |
| :--- | :--- | :--- | :--- |
| **Phase 0 · Shadow**（N252 已运行） | 上游主写节点 | 只读同步、剥离 311 条二进制分支、运行冲突雷达与列车预演 | 11.2s 极速克隆，现有工作流零改动 |
| **Phase 1 · Write-Through** | 上游目标节点 | 承接团队推送，完成隔离隐私扫描、强租约与门禁后自动透写 GitHub | 外部协作者无感，内部启用全部 AI 门禁 |
| **Phase 2 · Primary** | 公开镜像与社区节点 | 担任主序器执行高频投机合并列车，单向同步结果至 GitHub | 内部高频合入脱离限流，公开生态完整保留 |

## 3. 路线对比与利弊分析

面向高并发多 Agent 协作负载，三种架构的核心差异如下：

| 评估维度 | 中心化 | **联邦去中心化（推荐）** | 无主纯 P2P |
| :--- | :--- | :--- | :--- |
| **服务端自由定制** | 受外部平台规则约束 | **完全自主，本节点改完即生效** | 完全自主 |
| **抗单点与数据主权** | 单点故障，元数据锁在中心库 | **每节点含完整代码与签名账本，授权切主即接管** | 零单点 |
| **240 PR/天投机列车** | 毫秒级定序 | **毫秒级定序，主序器可按仓迁移** | 异步联签与 Gossip 延迟高，列车难以连续 |
| **跨组织零账号协作** | 需注册同一平台账号 | **公钥验签直连，无需互开中心账号** | 公钥直连 |
| **标准 `git` 兼容** | 100% | **100%，零客户端改造** | 需专用客户端或本地代理 |

采用**联邦去中心化**的具体收益、对应代价与收敛解法：

| 维度 | 核心收益 | 必须承担的代价 | 工程对策 |
| :--- | :--- | :--- | :--- |
| **定制自由度** | 隔离扫描、预算门禁、机械冲突解算随时按需修改 | 多节点版本演进可能引发协议字段差异 | 锁定 `internal/wire` 契约与向后兼容签名信封 |
| **容灾与迁移** | 主节点宕机或更换宿主时，热备节点凭完整副本秒级接管 | 相比单库多出一层节点间状态复制 | 元数据直接存入 Git `refs/graft/cob/*`，复用 Git 原生传输，零新增中间件 |
| **互斥锁边界** | 正常联网时支持毫秒级强互斥 `Lease`，消除 Agent 并发踩踏 | 跨分区断网时无法物理上同时满足全局强锁与离线可写 | 连主序器走强互斥，断网显式降级为软冲突告警 |
| **GitHub 互通** | 保留全部社区、Issue 与外部工具生态 | 需维护与 GitHub 的 PR 编号和状态双向映射 | 通过现有 `RepoMode` 状态机内建桥接，不引入双轨工具 |

## 4. 基于现有代码的 4 项增量扩展与验证

现有 `nwverse/graft` 已完成控制面/数据面分离、`FencingEpoch` 写栅栏、`TrustedPolicy` 与 CAS 制品仓，只需叠加 4 项扩展即可具备完整联邦能力：

| 扩展项 | 衔接 Open Issue | 核心改动 |
| :--- | :--- | :--- |
| **公钥主体身份** | `#16` | `model.Principal` 绑定 `Ed25519` 或 SSH 公钥指纹，脱离中心账号 |
| **Git 签名协作日志** | `#15` | PR、Review、Attestation 写入隐藏引用 `refs/graft/cob/*`，控制面存储退化为可重建索引 |
| **仓内授权与切主** | `#14` `#17` | 可信基线 `.graft/delegates.json` 声明授权节点，以 `FencingEpoch` 任期防脑裂 |
| **跨节点与 GitHub 桥接** | `#22` `#34` `#36` | 支持标准 Git 互推签名证明，以及 Phase 1 透写回 GitHub 分支与 PR |

立项后的唯一结案判据与全仓保持一致：

$$\text{Done}(I) \iff \mathbf{V0} \land \mathbf{V1} \land \mathbf{V2}(I) \land \mathbf{V3}(I)$$

| `V2` 确定性证明 | 验证场景 | 通过标准 |
| :--- | :--- | :--- |
| `TestDecentralized_OfflineCOBConverge` | 两节点离线各自写入 PR 与证明后互拉同步 | 合并后的物化索引字节级完全一致 |
| `TestDecentralized_LeaderFailoverZeroLoss` | 强杀主序器并删空其索引，另一节点阈值切主 | 零数据丢失，旧主序器复活后旧 `FencingEpoch` 写请求 100% 被拒 |
| `TestDecentralized_ForgedAttestationRejected` | 推送篡改签名或 `policy_hash` 的验证证明 | 离线验签直接拒收 |
| `TestDecentralized_CrossOrgFederatedPR` | 两个无共享数据库的独立节点互提 PR 并合入 | 仅经标准 Git 与签名 COB 完成雷达演算与验签落地 |

## 5. 待讨论决策

1. **架构选型**：确认采用**联邦去中心化并将 GitHub 纳为对等节点**，还是改走无主纯 P2P。
2. **元数据载体**：将 PR、Review 与 Attestation 存入 Git 隐藏引用 `refs/graft/cob/*`，还是仅留控制面本地存储。
3. **推进节奏**：先推进 `nwverse/persona` Phase 0 至 Phase 1，并在 `#15` 与 `#16` 预留公钥字段和追加事件格式；还是立即单开去中心化原型分支。
