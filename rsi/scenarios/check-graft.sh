#!/bin/sh
# Check: Offline Rust fmt + clippy + ADT/CP-zero-DP guard + workspace unit/E2E tests for thinkseek/graft.
set -eu

for d in \
    /data00/spawn-gate-toolchain/current/bin \
    /data00/spawn-toolchain/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin \
    /data00/spawn-toolchain/cargo/bin \
    "$HOME/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin" \
    "$HOME/.cargo/bin"; do
    if [ -x "$d/cargo" ]; then
        export PATH="$d:$PATH"
        break
    fi
done

if [ -z "${CARGO_HOME:-}" ] && [ -d /data00/spawn-toolchain/cargo/registry ]; then
    export CARGO_HOME=/data00/spawn-toolchain/cargo
fi
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/graft-gate-target}"
export GRAFT_SKIP_UI_L1=1

echo "==> [graft-gate] cargo fmt --check"
cargo fmt --all -- --check

echo "==> [graft-gate] cargo clippy --offline --workspace --all-targets -- -D warnings"
cargo clippy --offline --workspace --all-targets -- -D warnings

echo "==> [graft-gate] ADT / CP-zero-DP architecture & watchdog checks"
python3 -I scripts/check-adt.py
if cargo tree --offline -p graft-cp -e normal | grep -q 'graft-dp'; then
    echo "ARCHITECTURE VIOLATION: graft-cp must never depend on graft-dp" >&2
    exit 1
fi
if grep -rn 'Command::new("git")' crates/graft-cp/src/; then
    echo "ARCHITECTURE VIOLATION: graft-cp must never spawn git subprocesses" >&2
    exit 1
fi
python3 -I -m py_compile scripts/graft-watchdog.py
python3 -I scripts/test_graft_watchdog.py

echo "==> [graft-gate] cargo build & test --offline --workspace"
cargo build --offline --workspace
cargo test --offline --workspace

echo "check-graft: OK"
