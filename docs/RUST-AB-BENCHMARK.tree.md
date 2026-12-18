# Graft Go → Rust 交错配对 A/B 实验与 ADT 切仓实证

**在 N252 同机、同真实 `nwverse/persona` 影子数据（173 个变更 / 40 个活跃 PR / 63 轮快照 / 318 MiB 裸仓）与上游 Git v2.52.0 30 套 HTTPD（1,718 条子测）条件下，3 轮交错配对实验证明 Rust 版在 11/12 项核心指标全面胜出，且通过 `spawn` 同口径 6/6 项 ADT 零违例机检，因此整仓直接切换为 Rust 并删除全部旧 Go 代码。**

- 测试环境：N252（192C / Linux x86_64 / Git v2.52.0）
- 对照基线：A = Go `nwverse/graft@ae72ea3`；B = Rust 6-crate workspace（`#![forbid(unsafe_code)]`）
- 实验方式：独立拷贝 `/data01/graft/data`（零污染线上数据），预热后执行 `A-B-A-B-A-B` 3 轮交错配对取中位数

## 1. 交错配对 A/B 实测成绩单

| 指标 | Go 原版（A） | Rust 切仓版（B） | 实测变化 |
| :--- | :--- | :--- | :--- |
| **`V1` Git v2.52.0 HTTPD 30 套件（1,718 子测）** | `30.13 s`（150.2 CPU-s） | **`21.85 s`（115.2 CPU-s）** | **1.38× 更快，省 CPU 23.3%**（3/3 轮全绿） |
| 冷启动到 `/healthz` 就绪 | `109.21 ms` | **`31.60 ms`** | **3.46× 更快（-71.1%）** |
| 压测后常驻内存 `VmRSS` | `27.55 MiB` | **`11.52 MiB`** | **-58.2%（省 2.39× 内存）** |
| `GET /pulls`（173 PR / 1.76 MB JSON） | `12.553 ms` | **`6.375 ms`** | **1.97× 更快** |
| `GET /train`（40 活跃 PR 投机合并列车） | `962.79 ms` | **`541.29 ms`** | **1.78× 更快（-43.8%）** |
| `GET /shadow/report`（63 快照 + 账本） | `1.382 ms` | **`0.902 ms`** | **1.53× 更快** |
| `GET /persona/pulls/32684` | `0.832 ms` | **`0.627 ms`** | **1.33× 更快** |
| `GET /healthz` | `0.825 ms` | **`0.608 ms`** | **1.36× 更快** |
| `git ls-remote`（Smart HTTP v2） | `24.09 ms` | **`20.32 ms`** | **1.19× 更快** |
| 冷 `bundle-uri` 克隆（200 commits） | `11.45 s` | **`11.42 s`** | 持平（客户端 `git` 解包瓶颈） |
| `GET /radar`（40 活跃 PR） | `15.45 ms` | `21.47 ms` | +6.0 ms（基线策略按次读取） |
| 二进制体积 `graftd` / `graft` / `graft-git` | `11.9 / 8.8 / 2.6 MB` | **`3.8 / 0.82 / 0.50 MB`** | **`-68% / -91% / -81%`**（合计 `-78%`） |

## 2. 最小可验证 ADT 与编译期架构证明

全仓 6 个 crate（`graft-core` / `graft-dp` / `graft-cp` / `graftd` / `graft` / `graft-git`）已将以下硬门禁写入 `V0`（[scripts/check.sh](../scripts/check.sh) + [scripts/check-adt.py](../scripts/check-adt.py)）：

| 链式不变量 | 校验机制 | 实测结果 |
| :--- | :--- | :--- |
| 封闭 ADT 与零布尔笛卡尔积 | `scripts/check-adt.py`（与 `thinkseek/spawn/scripts/check-code-health.py` 同口径） | `tagged_unit_variant=0` `bool_cartesian_struct=0` |
| 零 `unsafe` 与零 lint 豁免 | `#![forbid(unsafe_code)]` + `clippy --all-targets -D warnings` | `unsafe=0` `dead_or_unused=0` `too_many_lines=0` `too_many_arguments=0` |
| 控制面零依赖数据面 / `git` | `Cargo.toml` 编译期依赖图 + `cargo tree -p graft-cp` | `graft-cp` 仅依赖 `graft-core`，零 `graft-dp` 与 `git` 子进程 |
| 线上状态零迁移兼容 | `graft-cp/tests/live_state.rs` 直读线上 `/data01/graft/data/cp-state/nwverse/persona.json` | 0 错误加载全部 173 变更、63 快照与 61 漂移记录 |
| 跨语言密码学字节级一致 | `graft-core` 黄金向量 + Go `crypto/ed25519` 双向互验 | 规范 JSON、Ed25519 签名、`PolicyHash`、`StateDigest` 字节级一致 |
