# Graft 解耦式跨平台发布指南（Release-Only Cross Compilation）

**日常开发、单测与 `V0/V1/V2` 门禁（`./scripts/check.sh`）严禁耦合交叉编译，仅编当前宿主机原生目标；跨平台构建完全收口在独立的 [scripts/release.sh](../scripts/release.sh) 中，仅在发版时按需触发。**

## 1. 为什么解耦

| 路径 | 入口命令 | 编译目标 | 所需工具链 |
| :--- | :--- | :--- | :--- |
| 日常开发 / PR 门禁 | `./scripts/check.sh` | 仅当前宿主机原生 target | 标准 `rustc` + `cargo`，零交叉链接器依赖 |
| 正式发版打包 | `./scripts/release.sh --target ...` | Linux `x86_64`/`aarch64`（`gnu`/`musl`）、macOS `arm64`/`x86_64` | 仅发版机按需安装对应 `rustup target` 与链接器 |

## 2. 发版命令速查

```bash
# 1. 检查当前机器已安装的 Rust target 与宿主 triple
./scripts/release.sh --check

# 2. 打包本机原生发布包（产出 graft-<ver>-<triple>.tar.gz + SHA256SUMS）
./scripts/release.sh --target native --out /data01/graft-release

# 3. 交叉打包 Linux 双架构静态包（仅发版机需要预先安装对应 target 与 musl/gcc 链接器）
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-gnu-gcc \
  ./scripts/release.sh --all-linux --version v0.2.0 --out /data01/graft-release

# 4. macOS ARM64 / x86_64 发布包（在 Mac24 或 GitHub Actions macos-latest 执行）
./scripts/release.sh --target aarch64-apple-darwin --version v0.2.0 --out ./dist
```

每个发布产物包严格包含 3 个独立二进制（`graftd`、`graft`、`graft-git`）与统一的 `SHA256SUMS` 校验清单，零运行时外部依赖。
