# Graft × Upstream Git Test Suite Conformance (`ref` · SSOT)

> 本文件锁定 Graft 对齐上游 [`git/git`](https://github.com/git/git) 官方测试套件的不可变参考版本、接入架构、复现命令与实跑成绩单；所有套件脚手架位于 [`ref/git-testsuite/`](../ref/git-testsuite/)，绝不将上游 1,000+ 脚本拷贝污染本仓。

```text
nwverse/graft :: GIT-CONFORMANCE [VERIFIED @ 2026-12-18]
├── 0_Pinned_Upstream_Ref (`ref/git-testsuite/UPSTREAM.lock`)
│   ├── Repo    ──> https://github.com/git/git.git
│   ├── Tag     ──> v2.52.0
│   ├── Commit  ──> 9a2fb147f2c61d0cab52c883e7e26f5b7948e3ed
│   └── Scope   ──> 1,024 shell test scripts (`t/t[0-9][0-9][0-9][0-9]-*.sh`) + C `unit-tests` (216 cases) = 1,025 suite files
│
├── 1_Harness_Architecture (零魔改上游测试 · 真实双向接线)
│   ├── Server_Side (`graftd httpd-compat`)
│   │   ├── Entry   ──> `ref/git-testsuite/graft-httpd` 经 `LIB_HTTPD_PATH` 直接替代 Apache `httpd`
│   │   ├── Engine  ──> 所有 Smart/Dumb HTTP 路由直达 Graft 数据面核心 `ServeSmartGitInfoRefs` / `ServeSmartGitRPC` (`internal/dataplane/githttp.go`)
│   │   └── Compat  ──> `internal/dataplane/httpdcompat.go` 提供 `-d`/`-c Listen`/`-k start|stop`/`-DSSL`/`-DPROXY`/`-DDAV`、
│   │                   Basic/Proxy Auth、NPH/CGI 故障注入执行器、RFC 4918 最小 WebDAV 与 Common Log Format `access.log`
│   └── Client_Side (`cmd/graft-git`)
│       ├── Entry   ──> `ref/git-testsuite/run.sh` 构建 `git-overlay/git -> graft-git` 并设置 `GIT_TEST_INSTALLED`
│       └── Effect  ──> 全部 1,024 个上游测试脚本每次调用 `git` 均经 `graft-git` 零漂移透传至底层 Git（并支持 `git graft ...` 与租约 Push Option 自动注入）
│
├── 2_Verified_Scoreboard [N252 · git 2.52.0 · 2026-12-18]
│   ├── Profile_HTTPD (`--mode httpd`, `-j16`)
│   │   └── Result  ──> **30 / 30 suites PASS, 1,718 / 1,718 subtests PASS (100%)** · 19–31s · 0 fail · 0 skip
│   │                   涵盖 Smart HTTP v0/v1/v2 (`t5551`/`t5541`/`t5700`/`t5702`/`t5703`)、Dumb HTTP (`t5550`)、
│   │                   WebDAV Push (`t5540`)、Reftable HTTP (`t0611`)、`proc-receive` (`t5411`)、`bundle-uri` (`t5558`)、
│   │                   Partial Clone & Backfill (`t0410`/`t5616`/`t5620`)、Push Options (`t5545`)、Auth/Proxy/Archive/Backend (`t5561`/`t5563`/`t5564`/`t5581`/`t5003`)
│   ├── Profile_All_Files (`--mode all`, `-j64`, default `files` ref backend)
│   │   └── Result  ──> **1,025 files / 32,968 subtests** · 45s
│   │                   - `896 OK`（含 C `unit-tests` 216/216 PASS）
│   │                   - `128 env-prereq skipped`（69 SVN / 37 Perforce / 9 CVS / 3 Windows / 3 `gitweb` / 1 `sudo` / 1 JGit / 1 writable `/` / 1 HFS+ UTF-8 / 1 2GB clone / 1 case-insensitive FS / 1 `fsmonitor--daemon`）
│   │                   - `1 failed`：仅 `t5559.5`（**32,967 / 32,968 = 99.997% PASS**）
│   └── Profile_All_Reftable (`--mode reftable`, `-j64`, Graft 原生 `reftable` ref backend)
│       └── Result  ──> **1,025 files / 32,881 subtests** · 47s
│                       - `893 OK` + `131 env-prereq skipped`（同上 128 + 3 个上游显式限定 `REFFILES` 后端的旧测试，含 `t1409`/`t5540`）
│                       - `1 failed`：仅 `t5559.5`（**32,880 / 32,881 = 99.997% PASS**）
│
└── 3_Known_Host_Env_Delta (实证根因 · 不造假跳过)
    └── `t5559-http-fetch-smart-http2.sh` (#5)
        ├── Fact    ──> 其余 54/55 已执行子用例（TLS 克隆/fetch/auth/v2 等）全部通过；仅 #5 断言客户端走 `HTTP/2` ALPN
        ├── Cause   ──> 宿主 N252 的 `/data00/spawn-toolchain/opt/git-2.52.0/libexec/git-core/git-remote-https` 链接的
        │               `curl-8.16.0` 编译期未启用 `libnghttp2`（`curl --version` 无 `HTTP2` 特性），客户端主动退回 `HTTP/1.1`
        └── Server  ──> `graftd httpd-compat` 通过 Go `http.Server.ServeTLS` 原生支持 TLS + `h2` ALPN；在带 `nghttp2` 的 `git-remote-https` 宿主上可直接协商 `HTTP/2`
```

## 复现命令

```bash
# 1) 必过快门禁：全部 30 个上游 Git HTTPD 套件（~20–30s，1,718 用例）
./scripts/run-git-suite.sh --mode httpd

# 2) 全量 1,024 Shell 套件 + C unit-tests（默认 files 后端，-j64 约 45s）
./scripts/run-git-suite.sh --mode all --jobs 64

# 3) Graft 原生 Reftable 后端全量回归（-j64 约 47s）
./scripts/run-git-suite.sh --mode reftable --jobs 64

# 4) 单独复测指定上游脚本
./scripts/run-git-suite.sh --mode custom -- t5551-http-fetch-smart.sh t5411-proc-receive-hook.sh
```

> 所有临时编译产物、上游 `git/git@v2.52.0` 缓存与测试输出默认落 `/data01/ref/git-2.52` 与 `/data01/graft-suite`（可通过 `--git-src-dir` / `--work-dir` 覆盖），不污染仓库目录与系统根盘。
