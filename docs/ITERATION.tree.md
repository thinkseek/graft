# Graft Iteration Workflow (`迭代流程` · SSOT)

```text
nwverse/graft :: ITERATION [LIVE · v0.1]
├── 0_Core_Rules (承接全局工程宪法)
│   ├── Product_Effect_First ──> 每轮迭代只以「用户/Agent 真实可感知效果」定义完成，严禁造无调用抽象或纯内部重构
│   ├── Less_Code_Better     ──> 零外部依赖优先、复用 OS/Git 原语 (`git upload-pack`/`receive-pack`/`merge-tree`)；
│   │                            小改 <=150 LOC，单项能力 <=400 LOC，净增 >800 LOC 必须拆分或瘦身
│   ├── Wired_From_Commit_1  ──> 新能力必须在同一笔改动接入真实 HTTP/Git/CLI 入口并配端到端实跑测试，零空壳
│   ├── Objective_Gate_Only  ──> 每次改动必过 `./scripts/check.sh`（格式、vet、race 单测、真实 git 客户端 E2E、隐私与防膨胀体检）
│   └── Zero_Noise_Git       ──> 零 `Co-Authored-By` / AI 署名尾巴；零明文密钥；临时数据与影子镜像严格落 `--data-dir` (如 `/data01/graft-data`)
│
├── 1_Rollout_Phases (面向 `nwverse/persona` 的三阶段演进 · 可量化退出条件)
│   ├── Phase_0 · Shadow_Observe [CURRENT TARGET]
│   │   ├── Scope            ──> 只读影子镜像 `github.com/nwverse/persona`：
│   │   │                        (1) 负 refspec 剥离 `artifacts/*`/`pr-assets/*`/`screenshots/*`/`evidence/*` 并量化克隆体积与引用数收益；
│   │   │                        (2) 同步 Open PR 头提交与目标基线，实时跑零 worktree `Mergeability`、`Overlap Radar` 与 `Speculative Merge Train`；
│   │   │                        (3) 任意 Agent 可从 `graftd` 极速只读 `git clone` / `git fetch` 并读取 `/radar`、`/train`、`/pulls`。
│   │   └── Exit_Proof       ──> 连续影子同步 `nwverse/persona` 零报错；真实克隆自动过滤 300+ 垃圾分支；
│   │                            能准确列出当前 Open PR 之间的真实文件冲突与预算热点，并记录主干回归预测命中率。
│   │
│   ├── Phase_1 · Shadow_Write_Through [NEXT]
│   │   ├── Scope            ──> 选中若干 Agent（如 N252 集群）将 `git remote` 指向 `graftd`：
│   │   │                        (1) `git push` 先过 `graftd` 隔离包隐私扫描、受保护路径校验、重叠告警与投机列车预演；
│   │   │                        (2) 校验通过后由服务端异步/同步直写回 GitHub 分支并更新 PR，零改动现有 GitHub 协作者；
│   │   │                        (3) 接入 Persona `server/internal/assistant/code_host.go` 扩展 provider 读取实时 SSE 状态与精确 `Mergeability`。
│   │   └── Exit_Proof       ──> 连续 50 笔真实 `persona` PR 经 `graftd` 推送与预检零故障，拦截真实漂移/越权/重叠案例并可回溯。
│   │
│   └── Phase_2 · Primary_AI_Forge [TARGET STATE]
│       ├── Scope            ──> `graftd` 成为 `nwverse` 写主库（GitHub 作为只读公开镜像）：
│       │                        (1) Agent 统一推送 `refs/for/main`，由投机合并列车 + 内容寻址验证证明自动串并合入；
│       │                        (2) `merge-pr.sh` / `pr_watch*.py` / 人工 `Claim:` 评论全部退役，由原生 Lease + Train + Attestation 替代；
│       │                        (3) 扩展覆盖 `nwverse` 全组织其余仓库 (`persona-extensions`, `open-lark`, `astergate`, `muster` 等)。
│       └── Exit_Proof       ──> `main` 因跨 PR 漂移打红率较基线 (31.7%) 下降 >80%；Agent 合并无需本地 `merge origin/main` 重试循环。
│
├── 2_Daily_Iteration_Loop (单笔需求标准闭环 · 5 步)
│   ├── Step_1 · Anchor      ──> 对照 `docs/SPINE.tree.md` 确定所属 `CAP-XX` 与 `persona` 痛点，不越界堆功能
│   ├── Step_2 · Contract    ──> 先定封闭 ADT / HTTP 或 Git 契约，核对 Sum/Product 三连检，拒绝松散 bool 笛卡尔积
│   ├── Step_3 · Wire_Slice  ──> 同笔实现内核逻辑 + Git/HTTP/CLI 接线 + 真实 `git` 子进程集成测试
│   ├── Step_4 · Gate_Verify ──> 严格按 `docs/VERIFICATION.tree.md` 唯一公式跑通 `V2(I) ∧ V0 ∧ V1 ∧ V3`，零主观豁免
│   └── Step_5 · Ship_Sync   ──> 同步更新 `docs/SPINE.tree.md`（仅当能力树/契约变化），干净提交推送 `origin/main` 并关闭对应 Issue
│
└── 3_Automated_Gates (`./scripts/check.sh` · 每笔必过)
    ├── G1 · Format_And_Vet  ──> `gofmt -l .` 为空 + `go vet ./...` 退出 0
    ├── G2 · Zero_Deps_Check ──> 确认 `go.mod` 无非必要重依赖，保持 <2s 编译与静态二进制构建
    ├── G3 · Unit_And_E2E    ──> `go test -race -count=1 ./...`（覆盖 Smart HTTP 真实 `git clone/fetch/push`、
    │                            `proc-receive` `refs/for/main`、隐藏垃圾分支、隐私拦截、合并列车、冲突雷达、租约、证明与影子同步）
    ├── G4 · Hygiene_Guard   ──> 扫描明文密钥、私有路径与 `Co-Authored-By` 尾巴；检查单文件/净增防膨胀预算
    ├── G5 · Git_Conformance ──> `./scripts/run-git-suite.sh --mode httpd`（30/30 HTTPD 套件必绿）与定期 `--mode all` / `--mode reftable` 全量回归（详见 `docs/GIT-CONFORMANCE.tree.md`）
    └── G6 · Live_Smoke      ──> 可选 `--live-persona` 模式：启动真实 `graftd` 对 `nwverse/persona` 跑一次影子同步并输出量化指标
```
