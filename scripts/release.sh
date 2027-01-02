#!/usr/bin/env bash
# Reproducible native & cross-platform release packager for graft.
#
# Default (native): builds graftd/graft/graft-git, stages them under
#   <out>/graft-<version>-linux-amd64/ (or graft-<version>-<target> for cross targets),
# writes a deterministic tarball and a SHA256SUMS manifest covering BOTH the
# staged binaries and the tarball. Daily dev/CI (`./scripts/check.sh`) stays
# strictly native and never runs cross-compilation.
#
# No recursive forced-delete command is used.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TARGETS=()
OUT_DIR="dist"
VERSION=""
TARGET_DIR_ARG=""
ONLINE=0
CHECK_ONLY=0

usage() {
  cat <<'EOF'
Usage: scripts/release.sh [options]

Options:
  --target <triple|native>   Build target (repeatable; default: native)
  --all-linux                Build x86_64-unknown-linux-musl + aarch64-unknown-linux-musl
  --out <dir>                Output directory (default: ./dist)
  --version <ver>            Release version (default: workspace Cargo version)
  --target-dir <dir>         Cargo target dir (default: $CARGO_TARGET_DIR or ./target)
  --online                   Allow a non-offline cargo build (default: --offline)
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
    --target-dir) TARGET_DIR_ARG="$2"; shift 2 ;;
    --online) ONLINE=1; shift ;;
    --check) CHECK_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "release.sh: unknown option '$1'" >&2; usage; exit 2 ;;
  esac
done

if [ "${#TARGETS[@]}" -eq 0 ]; then
  TARGETS=("native")
fi

# Ensure a Rust toolchain is reachable on the shared host.
if ! command -v cargo >/dev/null 2>&1; then
  for d in \
    "$HOME/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin" \
    /data00/spawn-toolchain/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin \
    /data00/spawn-toolchain/cargo/bin \
    "$HOME/.cargo/bin"; do
    if [ -x "$d/cargo" ]; then export PATH="$d:$PATH"; fi
  done
fi

HOST_TRIPLE="$(rustc -vV | awk '/^host:/{print $2}')"

if [ "$CHECK_ONLY" -eq 1 ]; then
  echo "host: $HOST_TRIPLE"
  echo "rustc: $(rustc --version)"
  if command -v rustup >/dev/null 2>&1 && targets_out="$(rustup target list --installed 2>/dev/null)"; then
    echo "installed targets:"
    printf '%s\n' "$targets_out" | sed 's/^/  - /'
  fi
  exit 0
fi

if [ -z "$VERSION" ]; then
  VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)"
fi
if [ -z "$VERSION" ]; then
  VERSION="0.1.0"
fi
export GRAFT_BUILD_VERSION="${GRAFT_BUILD_VERSION:-$VERSION}"
if [ -z "${GRAFT_BUILD_SHA:-}" ]; then
  GRAFT_BUILD_SHA="$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
fi
export GRAFT_BUILD_SHA

if [ -n "$TARGET_DIR_ARG" ]; then
  export CARGO_TARGET_DIR="$TARGET_DIR_ARG"
elif [ -z "${CARGO_TARGET_DIR:-}" ]; then
  export CARGO_TARGET_DIR="$ROOT/target"
fi

mkdir -p "$OUT_DIR"
SHA_FILE="$OUT_DIR/SHA256SUMS"
: > "$SHA_FILE"

for raw_target in "${TARGETS[@]}"; do
  if [ "$raw_target" = "native" ]; then
    label="linux-amd64"
    if [ "$HOST_TRIPLE" != "x86_64-unknown-linux-gnu" ] && [ "$HOST_TRIPLE" != "x86_64-unknown-linux-musl" ]; then
      label="$HOST_TRIPLE"
    fi
    build_args=(build --release --workspace)
    bin_dir="$CARGO_TARGET_DIR/release"
  else
    label="$raw_target"
    if command -v rustup >/dev/null 2>&1 && ! rustup target list --installed | grep -qx "$raw_target"; then
      echo "release.sh: rust target '$raw_target' not installed; run: rustup target add $raw_target" >&2
      exit 1
    fi
    build_args=(build --release --workspace --target "$raw_target")
    bin_dir="$CARGO_TARGET_DIR/$raw_target/release"
  fi
  if [ "$ONLINE" -eq 0 ]; then
    build_args+=(--offline)
  fi

  pkg_name="graft-${VERSION}-${label}"
  stage="$OUT_DIR/$pkg_name"
  archive="$OUT_DIR/${pkg_name}.tar.gz"

  if [ -e "$stage" ]; then
    python3 -I -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$stage"
  fi
  rm -f "$archive"
  mkdir -p "$stage"

  echo "==> Building release binaries (version=$VERSION, target=$raw_target, cargo_target_dir=$CARGO_TARGET_DIR)"
  cargo "${build_args[@]}"

  for bin in graftd graft graft-git; do
    if [ ! -x "$bin_dir/$bin" ]; then
      echo "release.sh: expected executable $bin_dir/$bin" >&2
      exit 1
    fi
    cp "$bin_dir/$bin" "$stage/$bin"
    chmod 0755 "$stage/$bin"
  done

  echo "==> Writing deterministic archive $archive"
  tar --sort=name \
      --mtime='UTC 2020-01-01' \
      --owner=0 --group=0 --numeric-owner \
      -C "$OUT_DIR" -cf - "$pkg_name" \
    | gzip -n -9 > "$archive"

  (
    cd "$OUT_DIR"
    for bin in graftd graft graft-git; do
      sha256sum "$pkg_name/$bin" >> SHA256SUMS
    done
    sha256sum "$(basename "$archive")" >> SHA256SUMS
  )
done

echo "==> Release manifest:"
cat "$SHA_FILE"
echo "==> Verifying manifest"
( cd "$OUT_DIR" && sha256sum -c SHA256SUMS )
echo "release.sh: OK"
