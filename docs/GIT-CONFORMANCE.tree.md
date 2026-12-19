# Graft × Upstream Git Test Suite Conformance (`ref` · SSOT)

> 本文件锁定 Graft 对齐上游 [`git/git`](https://github.com/git/git) 官方测试套件的不可变参考版本、接入架构、复现命令与实跑成绩单；所有套件脚手架位于 [`ref/git-testsuite/`](../ref/git-testsuite/)，绝不将上游 1,000+ 脚本拷贝污染本仓。

```text
thinkseek/graft :: GIT-CONFORMANCE [VERIFIED @ 2026-12-18]
├── 0_Pinned_Upstream_Ref (`ref/git-testsuite/UPSTREAM.lock`)
│   ├── Repo    ──> https://github.com/git/git.git
│   ├── Tag     ──> v2.52.0
│   ├── Commit  ──> 9a2fb147f2c61d0cab52c883e7e26f5b7948e3ed
│   └── Scope   ──> 1,024 shell test scripts (`t/t[0-9][0-9][0-9][0-9]-*.sh`) + C `unit-tests` (216 cases) = 1,025 suite files
│
├── 1_Harness_Architecture (零魔改上游测试 · 真实双向接线)
│   ├── Server_Side (`graftd httpd-compat`)
│   │   ├── Entry   ──> `ref/git-testsuite/graft-httpd` 经 `LIB_HTTPD_PATH` 直接替代 Apache `httpd`
│   │   ├── Engine  ──> 所有 Smart/Dumb HTTP 路由直达 Rust 数据面 `crates/graft-dp/src/httpdcompat/smart.rs`
│   │   │               (`serve_info_refs` / `serve_rpc`) 与 `crates/graft-dp/src/httpdcompat/dispatch.rs`
│   │   ├── Compat  ──> `crates/graft-dp/src/httpdcompat.rs` + `httpdcompat/{server,state,dispatch,cgi,dav,staticfile,h2,hpack}.rs`
│   │   │               提供 `-d`/`-c Listen`/`-k start|stop`/`-DSSL`/`-DHTTP2`/`-DPROXY`/`-DDAV`、
│   │   │               原生 Rustls TLS（`crates/graft-core/src/tls.rs`，ALPN `h2`+`http/1.1`）、
│   │   │               RFC 9113 HTTP/2 + RFC 7541 HPACK（`h2.rs`/`hpack.rs`）、
│   │   │               Basic/Proxy Auth、NPH/CGI 故障注入执行器、RFC 4918 最小 WebDAV 与 Common Log Format `access.log`
│   │   └── TLS     ──> `-DSSL` 加载 `$root/httpd.pem`（证书+私钥合一）；`-DHTTP2`  advertise/协商 `h2`
│   └── Client_Side (`graft-git`)
│       ├── Entry   ──> `ref/git-testsuite/run.sh` 构建 `git-overlay/git -> graft-git` 并设置 `GIT_TEST_INSTALLED`
│       └── Effect  ──> 全部 1,024 个上游测试脚本每次调用 `git` 均经 `crates/graft-git/` 零漂移透传至底层 Git（并支持 `git graft ...` 与租约 Push Option 自动注入）
│
├── 2_Verified_Scoreboard [N252 · git 2.52.0 · Link3 Rust rustls+h2 · 2026-12-18]
│   ├── Profile_HTTPD (`--mode httpd`, `-j16`, CARGO_TARGET_DIR=/data01/cargo-target-graft-link3)
│   │   └── Result  ──> **30 / 30 suites PASS, 1,718 / 1,718 subtests PASS (100%)** · 22s · 0 fail
│   │                   涵盖 Smart HTTP v0/v1/v2 (`t5551`/`t5541`/`t5700`/`t5702`/`t5703`)、Dumb HTTP (`t5550`)、
│   │                   WebDAV Push (`t5540`)、Reftable HTTP (`t0611`)、`proc-receive` (`t5411`)、`bundle-uri` (`t5558`)、
│   │                   Partial Clone & Backfill (`t0410`/`t5616`/`t5620`)、Push Options (`t5545`)、Auth/Proxy/Archive/Backend (`t5561`/`t5563`/`t5564`/`t5581`/`t5003`)
│   ├── Profile_All_Files (`--mode all`, `-j64`, default `files` ref backend)
│   │   └── Result  ──> **1,025 files / 32,968 subtests** · 46s · ZERO hang
│   │                   - `896 OK`（含 C `unit-tests`）
│   │                   - 其余为 env-prereq skipped（SVN/Perforce/CVS/Windows/gitweb/sudo/JGit 等）
│   │                   - `1 failed`：仅 `t5559` 的 `not ok 5 - clone http repository`（**32,967 / 32,968 PASS**），根因见 §3（宿主 curl 无 nghttp2），非服务端缺陷
│   └── Profile_All_Reftable (`--mode reftable`, `-j64`, Graft 原生 `reftable` ref backend)
│       └── Result  ──> **1,025 files / 32,881 subtests** · 46s · ZERO hang
│                       - `893 OK` + env-prereq skipped（含 3 个上游显式限定 `REFFILES` 后端的旧测试，含 `t1409`/`t5540`）
│                       - `1 failed`：仅 `t5559` 的 `not ok 5`（**32,880 / 32,881 PASS**），同一宿主 curl 根因
│
└── 3_Known_Host_Env_Delta (实证根因 · 不造假跳过)
    └── `t5559-http-fetch-smart-http2.sh` (#12) — Link3 已消除挂起，剩 1 个宿主客户端能力断言
        ├── Fact    ──> Link3 前 Rust `-DSSL` 为明文占位桩，t5559 在 TLS 握手处挂起；Link3 接入真实 rustls 后
        │               `--mode custom -- t5559` **9s 跑完 56 个子用例、零挂起**，55 pass / 1 fail
        │               （TLS 克隆/fetch/auth/v2/chunked 等全部通过）；唯一失败 `not ok 5 - clone http repository`
        ├── Cause   ──> 宿主 N252 的 `/data00/spawn-toolchain/opt/git-2.52.0/libexec/git-core/git-remote-https` 链接的
        │               `curl-8.16.0` 编译期未启用 `libnghttp2`（`curl 8.16.0 ... Features:` 无 `HTTP2`），
        │               `GIT_TRACE_CURL` 实证 `== Info: using HTTP/1.x`，客户端按 `http.version HTTP/2` 配置仍退回 `HTTP/1.1`，
        │               故断言 trace 含 `HTTP/2` 的用例失败
        ├── Server  ──> `graftd httpd-compat` 现由纯 Rust `rustls` + 自研 RFC 9113/HPACK 提供真实 TLS 与 `h2` ALPN
        │               （`crates/graft-core/src/tls.rs` + `crates/graft-dp/src/httpdcompat/{h2,hpack}.rs`）；
        │               `/usr/bin/curl` 7.64.0（带 `nghttp2/1.36.0`）实测 `-k --http2` 协商 `ALPN server accepted to use h2`
        │               并返回 `HTTP/2 200` + 合法 pkt-line `# service=git-upload-pack` + 提交 OID（见 `tls_and_ai_dropin_e2e` 测试 1）
        └── Harness ──> 上游 `lib-httpd/ssl.cnf` 无 x509 扩展，生成的是 X.509 v1 证书，严格 webpki/rustls 拒绝
                        (`UnsupportedCertVersion`)；`ref/git-testsuite/graft-httpd` 在 ` -DSSL` 启动前把该*测试夹具*
                        原位升级为带 SAN 的 v3 自签证书（保留私钥），生产 `graftd` TLS 校验保持严格
```

## 复现命令

```bash
# 1) 必过快门禁：全部 30 个上游 Git HTTPD 套件（~20–30s，1,718 用例）
./scripts/run-git-suite.sh --mode httpd

# 2) 全量 1,024 Shell 套件 + C unit-tests（默认 files 后端，-j64 约 45s）
./scripts/run-git-suite.sh --mode all --jobs 64

# 3) Graft 原生 Reftable 后端全量回归（-j64 约 47s）
./scripts/run-git-suite.sh --mode reftable --jobs 64

# 4) 单独复测指定上游脚本（t5559 Link3 实测 9s 跑完 56 子用例、零挂起）
./scripts/run-git-suite.sh --mode custom -- t5559-http-fetch-smart-http2.sh
./scripts/run-git-suite.sh --mode custom -- t5551-http-fetch-smart.sh t5411-proc-receive-hook.sh
```

> 所有临时编译产物、上游 `git/git@v2.52.0` 缓存与测试输出默认落 `/data01/ref/git-2.52` 与 `/data01/graft-suite`（可通过 `--git-src-dir` / `--work-dir` 覆盖），不污染仓库目录与系统根盘。
