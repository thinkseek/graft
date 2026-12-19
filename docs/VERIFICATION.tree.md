# Graft Unique Verification Consensus (`唯一验证公式` · SSOT)

> 本文档是 `thinkseek/graft` 全仓与全部 GitHub Issue / PR 的**唯一验证宪法**。任何贡献者（人或 Agent）在认领、实现、评审、关闭任一 Issue 时，**必须且只需**满足以下唯一收敛公式；严禁主观口头验收、严禁临时手工验收替代入仓证明、严禁双轨豁免。

## 1. 唯一收敛公式（The Unique Formula）

对任意待关闭的 Sub-Issue $I$，其完成判据**唯一且充要**：

$$\text{Done}(I) \;\iff\; \mathbf{V0} \;\land\; \mathbf{V1}(\text{scope}(I)) \;\land\; \mathbf{V2}(I) \;\land\; \mathbf{V3}(I)$$

对任意父级 Epic $E$，其完成判据**唯一且充要**：

$$\text{Done}(E) \;\iff\; \Big(\forall\, I \in \text{SubIssues}(E),\; \text{Done}(I)\Big) \;\land\; \mathbf{V0} \;\land\; \mathbf{V1}(\text{all}) \;\land\; \mathbf{V2}_{\text{e2e}}(E)$$

```text
thinkseek/graft :: VERIFICATION_FORMULA [SSOT · v1.0]
├── V0 · Repo_Spine_Gate (必过 · 零豁免)
│   ├── Command   ──> `./scripts/check.sh` (exit 0)
│   └── Enforces  ──> (1) `cargo fmt --all -- --check` + `cargo clippy --workspace --all-targets -- -D warnings`
│                     (2) `python3 -I scripts/check-adt.py` (`tagged_unit_variant=0`, `bool_cartesian_struct=0`, `dead_or_unused=0`, `too_many_lines=0`, `too_many_arguments=0`, `unsafe=0`)
│                     (3) 编译期平面隔离守护 (`cargo tree -p graft-cp` 零 `graft-dp`、`crates/graft-cp/src` 零 `Command::new("git")`)
│                     (4) 全仓 `cargo test --workspace` + 原生 `cargo build --release --workspace` (`graftd`/`graft`/`graft-git`)
│                     (5) 零明文密钥 + 零 `Co-Authored-By` / AI 署名尾巴
│
├── V1 · Upstream_Git_Conformance_Gate (按修改域强制触发 · 只允许收敛绝不回退)
│   ├── Scope_HTTP  ──> 触及 `crates/graft-dp/`:
│   │                   `./scripts/run-git-suite.sh --mode httpd` 必须退出 0 (`30/30` 套件, `1,718/1,718` 子用例 PASS)
│   ├── Scope_Full  ──> 触及 `crates/graft-git/`、Ref/ODB 存储格式或传输底层:
│   │                   `./scripts/run-git-suite.sh --mode all --jobs 64` 与 `--mode reftable --jobs 64`
│   │                   相对 `docs/GIT-CONFORMANCE.tree.md` 基线 **新增失败数 = 0**
│   └── Baseline    ──> 锁定上游 `git/git@v2.52.0` (`ref/git-testsuite/UPSTREAM.lock`)
│
├── V2(I) · Issue_Unique_Deterministic_Proof (一 Issue 唯一命名测试 · 永久固化入 V0)
│   ├── Naming      ──> 每个 Sub-Issue `#N` 声明唯一确定性测试名 `issue_<N>_<slug>`（或 `test_issue_<N>_*`）
│   ├── Command     ──> `cargo test --workspace -- issue_<N>_`（或指定确定性脚本命令）退出 0
│   ├── Real_Wiring ──> 必须经由真实生产入口验证（真实 `git` 子进程 / 真实 HTTP+SSE / 真实双进程 CP↔DP RPC / 真实 CLI），
│   │                   严禁只测内部私有函数或用 mock 绕过接线
│   └── Permanence  ──> 该测试必须在关闭 `#N` 的同一笔 PR 合入代码仓，从此永久成为 `V0` 子集
│
└── V3(I) · Live_Empirical_Delta (仅触及 Shadow / Persona / 性能 / 运维类 Issue 适用，否则为 true)
    ├── Method      ──> 在真实 `nwverse/persona` 影子数据或标准化压测脚本上采集「改前 → 改后」可复现量化指标 (`Δ`)
    └── Evidence    ──> 精确指标与命令输出贴入 PR 描述与 Issue 结案评论
```

## 2. 绝对收敛三公理（Why It Always Converges）

设时刻 $t$ 的未闭环 Issue 集合为 $\mathcal{O}_t$，每合入一笔关闭 Issue $I$ 的 PR 强制满足：

1. **单调降维（Monotonic Backlog Shrink）**：关闭 $I$ 当且仅当 `V0 ∧ V1 ∧ V2(I) ∧ V3(I)` 全绿；不存在“先关单再补测”或“仅合并空壳”。
2. **测试前沿单调扩张（Monotonic Proof Frontier）**：$\text{Tests}(\mathbf{V0}_{t+1}) = \text{Tests}(\mathbf{V0}_t) \cup \{\mathbf{V2}(I)\}$，已修补的缺口在数学上不可无声回退。
3. **协议基线单调收敛（Monotonic Git Conformance）**：$\text{Failures}(\mathbf{V1}_{t+1}) \le \text{Failures}(\mathbf{V1}_t)$，直至 `t5559.5` 闭环达到 **1,025/1,025 套件、0 失败** 的全局不动点。

## 3. 认领与交付闭环协议（面向所有外部/组织内协作者与 Agent）

1. **认领（Claim）**：从 [docs/BACKLOG.tree.md](BACKLOG.tree.md) 或 GitHub Open Issues 选择前置 `Depends-On` 已关闭的 `type:sub` Issue，评论声明认领（或通过 Graft Lease 锁定路径前缀）。
2. **先写红测（Proof-First）**：按 Issue 内指定的 `V2(I)` 唯一测试名 `TestIssue<N>_<Slug>` 写最小复现测试，确认改前失败。
3. **最小接线实现**：严守 `AGENTS.md`（CP 零 `gitexec`、零多余依赖、封闭 ADT、无死代码），当场接通真实入口。
4. **一次性全公式验真**：按序运行 `V2(I)` → `V0` → `V1`（若触及域）→ `V3`（若适用），全部退出 `0`。
5. **结案闭环**：PR 描述引用 `Closes #<N>` 并粘贴四项验证命令实跑结果；合并后自动关闭 Sub-Issue，父级 Epic 待全部 Sub-Issue 闭环且 `TestEpic<E>_*` 通过后关闭。
