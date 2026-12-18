# RFC-002：将去中心化 Graft 演进为 Spawn 核心代码组件

**本方案将 Graft 的联邦去中心化内核（Ed25519 签名 COB、可信基线 `.graft/delegates.json`、落盘 `FencingEpoch` 与零 worktree `AgentReturn` Bundle 接入）沉淀为 `thinkseek/spawn` 的可嵌入代码与合并组件，使每个 `spawn-node` 既能独立验签与离线收敛协作状态，又能在毫秒级完成跨 Agent 冲突雷达与主干故障切主。**

- 锚定基线：`thinkseek/spawn@9a769149`（`docs/SPAWN-MANUAL.tree.md`、`crates/spawn-core/src/authority.rs`、`crates/spawn-core/src/node_proto/result.rs`）与 `nwverse/graft@c35f153`
- 关联文档：[RFC-001](RFC-001-decentralized-graft.md) · [docs/VERIFICATION.tree.md](../VERIFICATION.tree.md) · Issue `#14` `#46`

## 1. 为什么 Graft 天然适合作为 Spawn 核心组件

对比 `thinkseek/spawn` 与 `nwverse/graft` 的现有源码，两者共享完全一致的底层不变量，但分别补齐对方的核心空白：

| 维度 | `thinkseek/spawn` 现状（源码实证） | 去中心化 `graft` 补齐的能力 | 整合后的直接收益 |
| :--- | :--- | :--- | :--- |
| **节点运行时** | 算力机运行 DB-blind Go `spawn-node`，出站 Ed25519 签名通信 | 零外部依赖纯 Go 静态内核（`internal/federation` + `dataplane`） | 可直接嵌入 Go `spawn-node` 或同机 sidecar，零新语言运行时 |
| **执行权证与防脑裂** | `NodeAuthority { node_id, boot_id }` + `FencingToken { lease_epoch }` (`authority.rs`) | `epoch.meta` 落盘栅栏 + `QuorumCert` 阈值切主（`#14`） | `spawn integrate` 跨机切换主序器时 100% 阻断过期写请求 |
| **Worker 产物回传** | `AgentReturn` 携带 `base..head` Git bundle 与 `bundle_sha256` (`result.rs`) | `/api/v1/spawn/.../ingest-bundle` 直接解包进裸 Reftable ODB | 消除 `WorkspaceStore` 频繁本地合并冲突，秒级算出影响面与列车位置 |
| **验真证明链** | `orb-gate` / `spawn-gate` Ed25519 签名证明与 `trust-anchors.json` | 签名证明写入 Git `refs/graft/cob/attestation/*` 并绑定 `PolicyHash` | 任意节点离线可验真，脱离中心 PG 也能完整恢复全部 PR 与测试记录 |
| **GitHub 生态互通** | `GitBorderAdapter` 仅在 `.sources/` 边界做单仓投影 | GitHub 作为标准对等节点（Shadow / Write-Through / Mirror） | 内部多节点高频合并与外部 GitHub 社区零割裂并存 |

```mermaid
flowchart LR
  subgraph SN["算力节点 Go spawn-node (N252 / n199 / desktop)"]
    W["Worker Agent\n产出 Git Bundle + SHA-256"]
    GATE["spawn-gate / orb-gate\n签发 Ed25519 Attestation"]
    GDP["内嵌 / 同机 Graft Core\nReftable ODB · refs/graft/cob/* · epoch.meta"]
  end

  subgraph CTRL["控制与仲裁面 (gcp-edge / 3 节点 Quorum)"]
    SP["spawn serve / integrate\nMission · Task · FencingToken"]
    GCP["Graft Control Plane\nOverlap Radar · Merge Train · Quorum Failover"]
  end

  PEER["其他组织 Graft 节点\n标准 Git + 签名 COB 互推"]
  GH["GitHub 对等节点\nShadow · Write-Through · Mirror"]

  W -->|"POST /api/v1/spawn/.../ingest-bundle"| GCP
  GATE -->|"POST /api/v1/spawn/.../attest"| GCP
  SP <-->|"FencingToken / Change / Attestation"| GCP
  GCP <-->|"Authenticated DP RPC + FencingEpoch"| GDP
  GDP <-->|"refs/heads/* + refs/graft/cob/*"| PEER
  GDP <-->|"标准 Git 桥接"| GH
```

## 2. 本次 PR 落地的 4 项生产级原语

| 原语 | 实现位置 | 核心契约 |
| :--- | :--- | :--- |
| **零依赖 Ed25519 与 Spawn 权证镜像** | `internal/federation/federation.go` | 1:1 对齐 `spawn-core` 的 `NodeAuthority`、`FencingToken`、`FencingVerdict`，内置规范 JSON 签名、`.graft/delegates.json` 解析与 `QuorumCert` 阈值验签 |
| **持久化 `FencingEpoch` 与防重启脑裂（`#14`）** | `internal/dataplane/dataplane.go` | 按仓原子 `fsync + rename` 持久化 `epoch.meta`，重启自动加载并永久拒绝旧任期写入 |
| **Git 原生签名 COB 与无损切主** | `internal/gitexec` · `internal/controlplane/federation.go` | `POST /api/v1/federation/.../{cobs,sync,failover}` 支持离线写入、标准 Git 同步确定收敛（CRDT `StateDigest`）及控制面索引清空后的全量重建 |
| **Spawn Bundle 零 worktree 接入** | `internal/wire/spawn.go` · `POST /api/v1/spawn/.../{ingest-bundle,attest}` | 校验 `FencingToken` 与 `bundle_sha256` 后直接解包至裸 Reftable ODB，即时返回确定性 `Mergeability` 与影响面 |

## 3. 确定性验证证明（对齐 `docs/VERIFICATION.tree.md`）

$$\text{Done}(\text{PR}) \iff \mathbf{V0} \land \mathbf{V1} \land \mathbf{V2}_{\text{federation}}$$

| `V2` 永久入仓测试名 | 覆盖核心不变量 |
| :--- | :--- |
| `TestIssue14_PersistDataPlaneFencingEpochAcrossRestarts` | 数据面重启后从 `epoch.meta` 恢复高水位，硬拒旧 `FencingEpoch` 写请求 |
| `TestDecentralized_OfflineCOBConverge` | 两个独立 Graft 节点离线写入不同 COB 后经标准 Git 互同步，物化 `StateDigest` 字节级一致 |
| `TestDecentralized_LeaderFailoverZeroLoss` | 强杀旧主序器并清空控制面状态，2-of-3 `QuorumCert` 切主后零丢数重建且旧主写请求被拒 |
| `TestDecentralized_ForgedAttestationRejected` | 伪造签名、未授权公钥或篡改 `policy_hash` 的证明被离线硬拒（HTTP 403） |
| `TestDecentralized_CrossOrgFederatedPRAndSpawnBundleIngest` | 模拟 `spawn-node` 生成真实 Git Bundle + `FencingToken` 入库 → Ed25519 `spawn-gate` 证明验签 → 跨节点同步并原子落地 |
