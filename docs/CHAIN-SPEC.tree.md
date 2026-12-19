# ADR-015 · Graft Minimal-Verifiable Chain (`CHAIN-SPEC.tree.md`)

> 本文定义 `thinkseek/graft` 的**最小可验证链（Minimal-Verifiable Chain）**。
> 每一个 Link 都是一次不可伪造的状态跃迁：它从一个已验证的 Base 出发，只改动一个
> 明确的 Scope，维持一组 **ADT/ETT 不变量**，并通过一组确定性 **Check**，
> 产出一个可被父级 / 复审者独立重放的 **Outcome**。
>
> 链的唯一账本是 [`chain-ledger.json`](chain-ledger.json)；本文件是其人类可读 SSOT。
> 公式沿用 [`VERIFICATION.tree.md`](VERIFICATION.tree.md) 的 V0/V1/V2 唯一收敛宪法。

## 1. 链的代数定义

```text
Link := (Base, Scope, Invariants, Check) -> Outcome

Base       : 上一 Link 已验证的不可变提交（S_n = <sha>）。
Scope      : 本 Link 允许触碰的最小文件/模块集合（越界即链断裂）。
Invariants : ADT 封闭性 / ETT（Edit-Test-Truth）一致性 / 架构红线 / 零漂移。
Check      : 必须在干净目标目录真实退出 0 的命令与永久测试。
Outcome    : 新的 S_{n+1}、精确指标、证据路径、已知 delta。
```

一个 Link 只有在以下条件全部成立时才允许写入账本：

1. **Base 可复现**：`git rev-parse HEAD` 与账本 `base.sha` 一致（或显式记录 rebase）。
2. **Scope 最小**：`git diff --stat <base>..<head>` 全部落在声明的 Scope 内。
3. **Invariants 0/0/0/0/0/0**：`python3 -I scripts/check-adt.py` 六项计数全 0。
4. **Check 全绿**：`scripts/check.sh` exit 0；按触域触发的 `run-git-suite.sh` 退出 0。
5. **V2 永久证明**：新增的 `test_issueN_*` 真实二进制/真实 git/真实 HTTP，随代码合入。
6. **指标诚实**：记录实跑的 Tests / Pass / Fail，不造数、不跳过、不把宿主环境 delta 记成代码回归。

## 2. 创世锚点 S_0

```text
S_0 = dfeb740356c29d602a8222ca592f5ed69afd8376
     "fix(dp): prune dangling shallow boundary OIDs ... (#57) (#58)"
     (branch main)
```

S_0 的已验证基线（N252 · git 2.52.0 · 2026-12-18，详见 `GIT-CONFORMANCE.tree.md`）：

- `check.sh`：exit 0（fmt / clippy `-D warnings` / check-adt `0/0/0/0/0/0` /
  `cp-no-dp` / `cp-no-git` / workspace tests / release build）。
- Upstream `--mode all`：**896 OK**（含 C `unit-tests` 216/216）、`128` 环境前置 skip、`0 FAIL`（1,024/1,025 套件）；
  唯一挂起项为 `t5559`（Rust `S_0` 的 `httpd-compat -DSSL` 尚未接入 TLS；此外 N252 `curl-8.16.0` 未编入 `libnghttp2`）。
- Upstream `--mode httpd`：**30/30 suites · 1,718/1,718 subtests PASS (100%)**。
- 唯一 **Rust 侧 TLS/HTTP2 delta** 归入 **Link 3（`#12 + #54`）**；每个 Link 均不得回退既有基线。

## 3. Link 路线图（Link 1..4 · 13 个链上 Issue 100% 清零）

每个 Link 都必须是可独立合并、独立验证、独立回滚的最小跃迁；禁止把多个 Link 压成一笔。

```text
S_0 dfeb740
  │
  ├── Link 1 · Option/Lease Single-Truth + Archive/All Parity  (#13 + #9)
  │     Scope : graft-core/wire.rs, graft-git, graft-cp(hook/store/http),
  │             graft-dp(gitexec), graftd(main), docs, graftd/tests/git_protocol_link1_e2e.rs
  │     Check : check.sh exit 0（含 git_protocol_link1_e2e 2/2）
  │             run-git-suite.sh --mode httpd exit 0（30/30 · 1718/1718，含 t5003/t5545）
  │     Outcome: S_1
  │
  ├── Link 2 · SSH Git Transport + Path-Lease Enforcement & Auto-Release (#10 + #31 → Epic #5)
  │     Scope : graftd(ssh-serve), graft-dp(ssh/gitexec shared args), graft-cp(store/controlplane/http),
  │             graft-core(LeaseEnforcement ADT), graftd/tests/git_protocol_link2_e2e.rs
  │     Check : check.sh exit 0 + run-git-suite.sh --mode httpd exit 0 (30/30 · 1718/1718)
  │     Outcome: S_2
  │
  ├── Link 3 · Rustls TLS (-DSSL/HTTPS) + allowRefInWant + AI Drop-In E2E (#12 + #54 → Epic #1)
  │     Scope : graft-dp(httpdcompat TLS/h2, gitexec dynamic allowRefInWant), graft-cp/graftd(native TLS +
  │             non-loopback fail-closed auth), docs/GIT-CONFORMANCE.tree.md,
  │             graftd/tests/tls_and_ai_dropin_e2e.rs
  │     Check : check.sh exit 0 + --mode httpd (30/30) + --mode all & --mode reftable (0 hangs) + real h2/TLS E2E
  │     Outcome: S_3
  │
  ├── Link 4a · Repo PATCH + Complete CLI + Atomic Upgrade/Shim (#21 + #39 + #45 → PR #62)
  │     Scope : graft-cp(PATCH /repos + RepoMode state machine), graft CLI(land/check/artifact/events/repo update/lease/doctor),
  │             build version SHA, scripts/{release,upgrade-systemd,install-git-shim}.sh,
  │             graftd/tests/ops_ci_link4_e2e.rs
  │     Check : check.sh exit 0 + --mode httpd (30/30 · 1718/1718) + N252 live atomic upgrade (< 2s /healthz)
  │     Outcome: S_4a = a76b63342ccffb4acb26aea01505d1c8bf71130f (merged PR #62, verified-merged)
  │
  └── Link 4b · Owner 3B: N252 Local Verify-and-Tag Gate replaces GitHub Actions (#43 + Epic #8)
        Scope : scripts/verify-and-tag.sh, graftd/tests/ops_ci_link4_e2e.rs
                (test_issue43_n252_local_verify_and_tag_gate),
                docs/CHAIN-SPEC.tree.md, docs/chain-ledger.json
                — deliberately NO .github/workflows/ (hosted billing/scope dependency removed).
        Check : check.sh exit 0 (check-adt 0/0/0/0/0/0) + run-git-suite --mode httpd (30/30 · 1718/1718)
                + test_issue43 sandbox E2E (dirty/failing-V0/failing-V1 fail-closed, happy annotated tag).
        Outcome: verified/<UTC-date>-<short12> annotated immutable tag on the parent-committed HEAD;
                working-tree edits left uncommitted for the parent; open issues #43/#8 closed by parent.
```

### 3.1 Owner decision 3B — zero-billing local verification + immutable tag gate

The earlier Link 4b design (`chain/link4b-github-actions-ci-43`, `.github/workflows/ci.yml` +
`git-conformance-nightly.yml`) was **permanently superseded** by the Owner's **3B decision** on
2026-12-19: hosted GitHub Actions CI is replaced by a deterministic, zero-billing verification
formula run on N252 (or any Linux verify host), sealed by an **annotated immutable Git tag**.

The unique convergence formula is implemented in [`scripts/verify-and-tag.sh`](../scripts/verify-and-tag.sh):

```text
preflight : clean git tree (--allow-dirty only for sandboxes) + docs/chain-ledger.json valid JSON
V0        : bash scripts/check.sh
            (fmt + clippy -D warnings + check-adt 0/0/0/0/0/0 + workspace tests incl.
             permanent test_issue* / v2_* E2E proofs + release build)
V1        : bash scripts/run-git-suite.sh --mode <httpd|all|reftable>   (default httpd)
V2        : python3 -m json.tool docs/chain-ledger.json + V0 transcript evidence that
            test_issue* and v2_* suites actually executed and passed
seal      : git tag -a verified/<UTC-YYYYMMDD>-<short12-HEAD> -F <structured proof>
```

Fail-closed guarantees (each enforced by `test_issue43_n252_local_verify_and_tag_gate`):

- Any non-zero V0/V1 exit aborts **before** tag creation and exits non-zero.
- A dirty tree fails closed unless `--allow-dirty` is explicitly supplied (sandbox only).
- An existing tag on **HEAD** is an idempotent confirmation; the same tag name on a **different
  commit** is a hard error and the tag is never moved or overwritten.
- The annotation records `commit: <full-sha>`, `host`, `verified_at` (UTC RFC3339), the exact
  V0 ADT counts, the V1 `Files=/Tests=/Result:` summary, and the V2 evidence — with **zero**
  `Co-Authored-By` / AI trailers.
- `--push` pushes `refs/tags/<tag>` to `origin` only when explicitly requested (off by default).
- `--check-cmd` / `--suite-cmd` / `--skip-run` / `--repo-dir` are deterministic sandbox hooks
  that let the permanent E2E create a real annotated tag in a temp repository in under a second
  without spawning a nested cargo build; override runs are explicitly marked in the annotation.
- The script contains no recursive forced deletion and no hardcoded secrets.
- Repo migrated from nwverse/graft to thinkseek/graft; PeerReconcile 4-way lossless sync
  verified at cd80cc277ab7.

## 4. ETT（Edit–Test–Truth）一致性规则

- **Edit**：只改 Scope 内文件；ADT 形态变化必须同时改所有消费点（graft-git 与 graft-cp
  共享同一 `graft_core::wire::PushOption`，编译器强制）。
- **Test**：先/同时写永久 V2 真实二进制测试；单元测试覆盖纯函数（解析、去重、探测、规划）。
- **Truth**：账本只记录实跑输出；`Files=` / `Tests=` / `Result:` 原文摘录与退出码一并归档。

## 5. 零漂移与红线（每个 Link 强制）

- `#![forbid(unsafe_code)]`、零 `unsafe`、零 `#[allow(...)]`、零 bool-Cartesian 结构、
  零裸 tagged unit variant（serde unit variant 写作 `Variant {}`）。
- `graft-cp` 不得依赖 `graft-dp`，不得 spawn `git`（架构守卫在 `check.sh` G2）。
- 零新增外部 crate（离线构建）；零 `rm -rf`；零 `Co-Authored-By`；零明文密钥。
- 构建统一使用固定工具链与独立 `CARGO_TARGET_DIR`，避免跨 worktree 共享 target 污染。

## 6. 账本字段约定

`chain-ledger.json` 顶层为 `chain`（ADR 编号、名称、创世锚点、生成时间）与 `links[]`。
每个 Link 记录：`id`、`base_sha`、`head_sha`（合并/验证后回填）、`scope`、`invariants`、
`checks`（命令、退出码、精确指标）、`v2_tests`、`known_deltas`、`status`。
实现子代理只负责把工作树做到 **clean verified working-tree edits on `main`**，
**不提交、不推送**；`head_sha` 与最终签名由父级复审 / proof recording / merge 阶段回填。
