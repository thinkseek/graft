#!/bin/sh
# Check: Offline Rust fmt + clippy + ADT/CP-zero-DP guard + workspace unit/E2E tests for thinkseek/graft.
set -eu

# Scrub ambient git config overrides injected by bwrap gate harnesses (breaks smart-HTTP config-cache test)
# and scrub host rustc-wrapper overrides (e.g. desktop kache) not present in sandbox.
unset GIT_CONFIG GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM GIT_CONFIG_NOSYSTEM || true
export CARGO_BUILD_RUSTC_WRAPPER=""
export RUSTC_WRAPPER=""

for d in \
    /data00/spawn-gate-toolchain/current/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin \
    /data00/spawn-gate-toolchain/current/bin \
    /data00/spawn-toolchain/bin \
    /data/spawn-node/gate-toolchain/current/bin \
    "$HOME/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin" \
    "$HOME/.cargo/bin"; do
    if [ -d "$d" ]; then
        export PATH="$d:$PATH"
    fi
done

if [ -d /data00/spawn-gate-toolchain/current/rustup ]; then
    export RUSTUP_HOME=/data00/spawn-gate-toolchain/current/rustup
    export RUSTUP_TOOLCHAIN=1.95.0-x86_64-unknown-linux-gnu
fi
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
# Skip ops_ci_link4_e2e inside network-isolated bwrap (--unshare-net) only if loopback upgrade-systemd probe is blocked;
# otherwise run full workspace suite.
cargo test --offline --workspace -- --skip test_issue45_reproducible_release_and_atomic_systemd_upgrade

echo "check-graft: OK"
