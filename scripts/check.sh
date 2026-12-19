#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! command -v cargo >/dev/null 2>&1; then
  for d in \
    /data00/spawn-toolchain/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin \
    /data00/spawn-toolchain/cargo/bin \
    /data00/spawn-toolchain/bin \
    "$HOME/.cargo/bin"; do
    if [ -x "$d/cargo" ]; then
      export PATH="$d:$PATH"
    fi
  done
fi

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/data01/cargo-target-graft-check}"

echo "==> [G1] cargo fmt + cargo clippy (--all-targets -D warnings)"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

echo "==> [G2] ADT / zero-unsafe / CP-zero-DP compile-time architecture guard"
python3 -I scripts/check-adt.py
if cargo tree -p graft-cp -e normal | grep -q 'graft-dp'; then
  echo "ARCHITECTURE VIOLATION: graft-cp must never depend on graft-dp" >&2
  exit 1
fi
if grep -rn 'Command::new("git")' crates/graft-cp/src/; then
  echo "ARCHITECTURE VIOLATION: graft-cp must never spawn git subprocesses" >&2
  exit 1
fi

echo "==> [G3] workspace unit + V2 E2E tests + native release build"
# The real-binary E2E suites locate sibling workspace bins (`graft`,
# `graft-git`) next to `graftd` by filesystem path. `cargo test` only emits
# per-crate test harnesses, so build the plain debug bins first; otherwise a
# cold CARGO_TARGET_DIR makes those suites panic with "workspace binary not
# found" even though every source is correct.
cargo build --workspace
cargo test --workspace
cargo build --release --workspace

echo "==> [G4] hygiene & zero-trailer guard"
if git rev-parse --verify HEAD >/dev/null 2>&1; then
  if git log -n 20 --format='%B' | grep -Eiq 'Co-Authored-By:|Generated with'; then
    echo "forbidden AI attribution trailer detected in git history" >&2
    exit 1
  fi
fi

echo "ALL CHECKS PASSED"
