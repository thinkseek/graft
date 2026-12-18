# RFC-001: Graft 能否做成去中心化架构？（讨论稿 · Draft）

- **状态**: `Draft / Open for Discussion`（锚定源码基线 `nwverse/graft@f9d2b43`）
- **关联文档**: [docs/SPINE.tree.md](../SPINE.tree.md) · [docs/CONTROL-DATA-PLANE.tree.md](../CONTROL-DATA-PLANE.tree.md) · [docs/VERIFICATION.tree.md](../VERIFICATION.tree.md) · [docs/BACKLOG.tree.md](../BACKLOG.tree.md)
- **核心问题**: 在不破坏 `nwverse/persona` 高并发多 Agent 协作（~240 PR/天、零漂移投机合并列车、强租约防踩踏）的前提下，Graft 能否以及应该做到什么程度的**去中心化（Decentralized）**？

---

## 1. 一句话结论

**能，但必须按数学边界分层解耦：不能把“内容/身份/审计”与“主干定序/互斥锁”混为一谈。**

- **数据、身份、PR 变更流、验证证明、冲突雷达与 CAS 制品**：天然符合 **CALM 定理 / CRDT 单调追加模型**，可 **100% 去中心化**（任何节点离线可复制、可独立验签、可无损分叉迁移，零中心数据库锁定）。
- **唯二受 CAP/FLP 约束的强一致原语**：(1) `refs/heads/main` 的单一线性推进（投机合并列车落地）；(2) 强互斥 `Lease`（路径/Issue 独占锁）。
- **推荐方向（Option 1 · 联邦去中心化 / 每仓可迁移主序器）**：底层采用 **全去中心化的加密主体 + Git 原生签名元数据（COB）+ P2P ODB/`bundle-uri` 复制**；仅对每仓 `main` 推进与强租约采用**由仓库可信基线 `.graft/delegates.json` 授权的可切换主序器 / 小规模 Quorum（如 3 节点 Raft）**。兼得「零单点锁定、任意节点接管、跨组织联邦协作」与「毫秒级多 Agent 投机合并列车」。

---

## 2. 按计算机科学边界拆解 Graft（为什么能分、分在哪里）

对照当前 `nwverse/graft@f9d2b43` 的全部核心模块，逐项判定可去中心化性：

| Graft 核心能力（当前实现） | 数学性质 | 能否完全去中心化 | 原因与机制 |
| :--- | :--- | :---: | :--- |
| **Git ODB / Packfile / Reftable** (`internal/gitexec`) | 内容寻址 Merkle DAG | **100% 可以** | Git 原生即去中心化；任意节点可同步并用 SHA 验证完整性 |
| **冷克隆 `bundle-uri` / CAS 制品仓** (`internal/dataplane`) | 不可变内容寻址（SHA-256） | **100% 可以** | 天然支持多镜像、LAN/CDN/R2/P2P 旁路分发，零中心信任 |
| **身份主体 `Principal`** (`internal/model` / `#16`) | 非对称密码学签名 | **100% 可以** | 改为 `Ed25519` / SSH 公钥（`did:key`），消除中心账号体系 |
| **Changes / Reviews / Comments** (`internal/store` / `#15`) | 因果有序追加日志（CRDT） | **100% 可以** | 可存为签名 Git 引用（如 `refs/graft/cob/*`），离线可写、合并确定收敛 |
| **Exact-Head `Attestation`** (`(base, head, check, policy_hash)`) | 不可变签名陈述 | **100% 可以** | 验证节点对 `(base_oid, head_oid, policy_hash, verdict)` 签名，任何节点 O(1) 离线验真 |
| **Trusted Policy & Overlap Radar** (`internal/policy`, `BuildRadar`) | 确定性纯函数 | **100% 可以** | 输入全来自 `base_oid` 与各 PR `head_oid`，任意节点本地 `merge-tree --stdin` 结果完全一致 |
| **`refs/heads/main` 落地 & 投机合并列车** (`LandChange`, `#25`) | **全序线性化（Total Order）** | **需每仓主序器 / Quorum** | 240 PR/天高频合并下，无全序会导致 `main` 分叉、投机列车树失效、31.7% 红主干回归重演 |
| **强互斥 `Lease`** (`AcquireLease`, `#31`) | **分布式互斥锁（Mutual Exclusion）** | **需主序器或降级为软租约** | 分区期间物理上不可同时满足强互斥与高可用（CAP），必须显式选择「强锁走主序器」或「断网降级告警」 |

---

## 3. 四种架构拓扑全景对比

```mermaid
flowchart LR
  subgraph L1["Layer A: 100% 去中心化层 (任意节点可复制 / 离线可验签)"]
    ODB["Git ODB + bundle-uri + CAS"]
    ID["Ed25519 / SSH 公钥身份"]
    COB["签名元数据 refs/graft/cob/* (Changes / Reviews / Attestations)"]
    RADAR["本地确定性 Radar & Train 预演"]
  end

  subgraph L2["Layer B: 每仓可迁移定序层 (由 base 树 .graft/delegates.json 授权)"]
    SEQ["Per-Repo Sequencer / 3-Node Quorum (N252 / n199 / gcp-edge)"]
    MAIN["refs/heads/main 原子推进 (FencingEpoch = Term)"]
    LEASE["强互斥 Lease (可选降级软租约)"]
  end

  L1 --> L2
  SEQ --> MAIN
  SEQ --> LEASE
```

| 维度 | Option 0：当前基线<br/>（单 CP + 多 DP） | **Option 1：联邦去中心化 ⭐**<br/>（全去中心化数据/签名 + 每仓可迁移主序器） | Option 2：完全 P2P Local-First<br/>（Radicle 式无主序器 Gossip + M-of-N） | Option 3：区块链 / 公链 BFT |
| :--- | :--- | :--- | :--- | :--- |
| **单点与供应商锁定** | 单 CP 故障即停写；依赖单一中心库 | **零锁定**：任意副本含 100% 代码 + 签名 PR/证明，主序器挂掉 1 次阈值切换即接管 | **零单点**：节点完全自治、离线优先 | 极高外部依赖与复杂度 |
| **240 PR/天投机合并列车** | 极佳（<10ms 定序） | **极佳（<20ms 定序，支持单仓 Raft/切主）** | **较差**：异步 M-of-N 签名与 Gossip 延迟打断连续投机列车 | 极差（出块延迟与状态膨胀） |
| **强互斥 Lease 防踩踏** | 原生支持 | **支持**（连主序器强一致，断网可降级软告警） | 仅能软告警，无法实时硬互斥 | 不适用 |
| **跨组织协作** | 需全部加入同一 CP 实例 | **原生联邦**：不同组织 Graft 节点互推签名 Change / Attestation，无需同一平台账号 | 原生 P2P 互推 | 过度设计 |
| **标准 `git` 客户端兼容** | 100% | **100%**（Smart HTTP v2 / SSH / `bundle-uri` 零改动） | 需专用 `rad` 客户端或额外本地代理 | 破坏标准工作流 |
| **工程复杂度（对比当前 `f9d2b43`）** | 已落地 | **低～中**（复用 95% 现有 CP/DP、`FencingEpoch`、`TrustedPolicy`） | 高（重写全套 Gossip/DHT/阈值合入流程） | 明确反模式（**Non-Goal**） |

---

## 4. 对标业界先例与当前 `nwverse/graft` 源码双向核验

| 业界方案 | 值得吸收之处（更好替换 / 真缺失新增） | 不适合 Graft / 我方已更强之处（直删 / 不照搬） | 与当前 `nwverse/graft@f9d2b43` 衔接点 |
| :--- | :--- | :--- | :--- |
| **Radicle (Heartwood / COBs)** | (1) **Git 原生签名元数据对象（COBs）**：PR/Review/Issue 作为签名 Git 对象随仓同步，彻底消灭中心数据库锁定；(2) **Per-Repo Delegates 信任根** 写入仓库内受保护配置 | 无中心定序器的纯 Gossip 传播无法支撑 20+ Agent 同仓高并发投机合并列车与毫秒级 Lease；`rad` 偏离标准 `git` 客户端开箱即用 | 直接衔接 `#15`（Store 追加日志）、`#16`（Principal 公钥身份）与 `internal/policy` 可信 `base` 读取 |
| **Git-bug / Git-appraise** | 将评审、验证记录存于独立命名空间 `refs/graft/*`（默认虚拟视图隐藏，不污染分支列表），零外部库依赖 | 无服务端批量 `merge-tree --stdin` 冲突雷达、无隔离区安全拦截、无二进制垃圾分支剥离 | 复用 Graft 已有的 `uploadpack.hideRefs` 虚拟视图与 `Reftable` 高密 ref 引擎 |
| **Nostr-Git (NIP-34) / ForgeFed (ActivityPub)** | 跨组织联邦事件发现与标准加密签名信封（使组织 A 的 Agent 可向组织 B 仓发 PR 并携带可验签的验证证明） | 公共 Relay 不可靠、缺乏强一致写栅栏与精确 `policy_hash` 门禁 | 复用 `#22`（可重放事件流 + 签名 Webhook）作为跨实例联邦传输层 |

---

## 5. 基于现有代码平滑演进的 4 块最小原语（零推倒重来）

现有 `nwverse/graft@f9d2b43` 的架构天然已为 Option 1 做好了地基（CP/DP 物理分离、`FencingEpoch` 写栅栏、`TrustedPolicy` 从 `base_oid` 读取、`ChangeID` 跨 rebase 稳定、SHA-256 `CAS`）。若决定推进去中心化，仅需顺序叠加 **4 个正交原语**：

1. **原语 1 · 密码学主体身份（嵌入 `#16`）**
   - `model.Principal` 增加不可变公钥指纹 `PublicKey`（Ed25519 / SSH pubkey），支持签名推送（`git commit -S` / SSH 认证）与 API 请求验签，消除中心账号依赖。
2. **原语 2 · Git 原生签名元数据日志 `refs/graft/cob/<kind>/<id>`（衔接 `#15`）**
   - 将 `Change`、`Review`、`Attestation`、`ArtifactMeta` 表示为确定性 Canonical JSON + `Principal` 签名，以追加式 Git Commit/Blob 写入隐藏命名空间 `refs/graft/cob/*`（由 `uploadpack.hideRefs` 自动对普通 `git clone` 隐身，显式镜像同步时全量带走）。
   - 控制面本地存储（`#15`）退化为**可从 `refs/graft/cob/*` 100% 重建的物化索引（Materialized View）**！
3. **原语 3 · 仓库内可信代理集 `.graft/delegates.json` 与可切换主序器（衔接 `#14`、`#17`、`#29`）**
   - 在可信 `base_oid` 树内声明合法 `delegates[]`（公钥列表）、阈值 `quorum` 及当前主序器提示；`FencingEpoch` 直接升级为 `(Term, LeaderPubKey, QuorumSig)`。
   - 正常期由当前主序器以毫秒级延迟运行投机合并列车与强 Lease；主序器宕机或组织决定迁移时，任意持有最新副本的节点经 `quorum` 签名提升 `Term` 即可无缝接管，旧主序器因 `FencingEpoch` 栅栏（`#14`）被数据面硬拒。
4. **原语 4 · 跨节点联邦同步与去中心化验证网络（衔接 `#11`、`#22`、`#36`）**
   - 任意外部/组织内 Graft 节点可通过标准 Git 协议拉取 `refs/heads/* + refs/graft/cob/*` 成为热备或只读镜像；外部算力节点可本地跑测并回推**签名 `Attestation`**，主序器无需信任传输通道，只需校验 `(base_oid, head_oid, policy_hash)` 与验证者公钥是否在 `.graft/delegates.json` 信任集合内。

---

## 6. 若进入立项后的唯一收敛验证不变量（对齐 `docs/VERIFICATION.tree.md`）

若本讨论稿拍板进入实施，仍严格服从全仓唯一公式 $\text{Done}(I) \iff \mathbf{V0} \land \mathbf{V1} \land \mathbf{V2}(I) \land \mathbf{V3}(I)$，其中 `V2` 必须固化以下 4 个确定性机检证明：

1. **`TestDecentralized_OfflineCOBConverge`**：两节点离线各自写入不同 `Change`/`Review`/`Attestation` 到 `refs/graft/cob/*`，互拉合并后物化索引字节级完全一致（CRDT 收敛性）。
2. **`TestDecentralized_LeaderFailoverZeroLoss`**：3 节点集群中强杀主序器并删除其控制面索引文件，仅凭另一节点的 Git 裸仓 + 阈值签名晋升新主序器，旧主序器重启后携带旧 `FencingEpoch` 的写操作 100% 被拒（零数据丢失 + 防脑裂）。
3. **`TestDecentralized_ForgedAttestationRejected`**：伪造或篡改 `Attestation` 签名 / `policy_hash` 后推送至节点，被离线密码学验签硬拒。
4. **`TestDecentralized_CrossOrgFederatedPR`**：两个独立 Graft 实例（不同信任域、无共享 DB）仅通过标准 Git + 签名 COB 完成跨节点 PR 提交、重叠雷达演算与验签合入。

---

## 7. 待团队讨论拍板的 4 个核心分岔点

1. **去中心化水位选型**：选择 **Option 1（联邦去中心化 + 每仓可迁移主序器）**，还是追求 **Option 2（无主序器纯 P2P，接受放弃毫秒级强 Lease 与连续投机合并列车）**？
2. **元数据是否进 Git `refs/graft/cob/*`**：同意“Clone 即带走全部 PR/证明/审计链、CP DB 退化为可重建缓存”，还是保持元数据独立在控制面存储、仅同步导出快照？
3. **当前排期与提前埋点策略（推荐）**：
   - **路线 I（务实并行 · 推荐）**：先不偏离当前 `nwverse/persona` Phase 0→1 主航道，但在推进现有 P0 子单 **`#15`（增量存储日志）** 与 **`#16`（Principal 身份体系）** 时，直接预留 **Ed25519 公钥字段 + 确定性追加事件信封**，零额外返工成本，Phase 2 再一键点亮联邦与多节点主序器切换。
   - **路线 II（立即开干去中心化原型）**：当前单开 Epic `#9` 优先落地 COB + 3 节点可切主原型，延后 `nwverse/persona` Phase 1 透写切流。
4. **跨组织信任模型**：验证节点（Attester）公钥白名单放仓库内 `.graft/delegates.json`（随 `base_oid` 版本化受 `PolicyHash` 绑定），还是按组织级统一托管？
