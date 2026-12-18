#!/usr/bin/env bash
set -euo pipefail

# Decoupled release-only cross-platform build & archive script for nwverse/graft.
# Daily dev/test (`./scripts/check.sh`) NEVER runs cross-compilation; only release
# packaging invokes this script.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TARGETS=()
OUT_DIR="${GRAFT_RELEASE_OUT:-$ROOT/dist}"
VERSION="${GRAFT_VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
CHECK_ONLY=0

usage() {
  cat <<'EOF'
Usage: scripts/release.sh [options]

Decoupled release-only cross-platform packager for graftd, graft, and graft-git.
Normal development and CI (`./scripts/check.sh`) stay strictly native and never depend on this script.

Options:
  --target <triple|native>   Build target (repeatable). Presets:
                               native
                               x86_64-unknown-linux-gnu
                               x86_64-unknown-linux-musl
                               aarch64-unknown-linux-gnu
                               aarch64-unknown-linux-musl
                               aarch64-apple-darwin
                               x86_64-apple-darwin
  --all-linux                Build x86_64-unknown-linux-musl + aarch64-unknown-linux-musl
  --out <dir>                Output directory for .tar.gz + SHA256SUMS (default: ./dist)
  --version <ver>            Release version tag (default: git describe)
  --check                    Print toolchain/target readiness without building
  -h, --help                 Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGETS+=("$2"); shift 2 ;;
    --all-linux) TARGETS+=("x86_64-unknown-linux-musl" "aarch64-unknown-linux-musl"); shift ;;
    --out) OUT_DIR="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --check) CHECK_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "release.sh: unknown option '$1'" >&2; usage; exit 2 ;;
  esac
done

if [ "${#TARGETS[@]}" -eq 0 ]; then
  TARGETS=("native")
fi

for d in \
  /data00/spawn-toolchain/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin \
  /data00/spawn-toolchain/cargo/bin \
  /data00/spawn-toolchain/bin \
  "$HOME/.cargo/bin"; do
  if [ -x "$d/cargo" ] && ! command -v cargo >/dev/null 2>&1; then
    export PATH="$d:$PATH"
  fi
done

HOST_TRIPLE="$(rustc -vV | awk '/^host:/{print $2}')"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/data01/cargo-target-graft-release}"

if [ "$CHECK_ONLY" -eq 1 ]; then
  echo "host: $HOST_TRIPLE"
  echo "rustc: $(rustc --version)"
  if command -v rustup >/dev/null 2>&1 && targets_out="$(rustup target list --installed 2>/dev/null)"; then
    echo "installed targets:"
    printf '%s\n' "$targets_out" | sed 's/^/  - /'
  fi
  exit 0
fi

mkdir -p "$OUT_DIR"
SHA_FILE="$OUT_DIR/SHA256SUMS"
: > "$SHA_FILE"

for raw_target in "${TARGETS[@]}"; do
  if [ "$raw_target" = "native" ]; then
    target="$HOST_TRIPLE"
    build_args=(build --release --locked --workspace)
    bin_dir="$CARGO_TARGET_DIR/release"
  else
    target="$raw_target"
    if command -v rustup >/dev/null 2>&1 && ! rustup target list --installed | grep -qx "$target"; then
      echo "release.sh: rust target '$target' not installed; run: rustup target add $target" >&2
      exit 1
    fi
    build_args=(build --release --locked --workspace --target "$target")
    bin_dir="$CARGO_TARGET_DIR/$target/release"
  fi

  echo "==> Building release binaries for $target (version=$VERSION)"
  cargo "${build_args[@]}"

  stage="$(mktemp -d "${TMPDIR:-/data01/tmp}/graft-release-XXXXXX")"
  pkg_name="graft-${VERSION}-${target}"
  mkdir -p "$stage/$pkg_name"
  for bin in graftd graft graft-git; do
    cp "$bin_dir/$bin" "$stage/$pkg_name/$bin"
    chmod 0755 "$stage/$pkg_name/$bin"
  done
  archive="$OUT_DIR/${pkg_name}.tar.gz"
  tar -C "$stage" -czf "$archive" "$pkg_name"
  python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$stage"

  (cd "$OUT_DIR" && sha256sum "$(basename "$archive")") >> "$SHA_FILE"
  ls -lh "$archive"
done

echo "==> Release manifest ($SHA_FILE):"
cat "$SHA_FILE"
