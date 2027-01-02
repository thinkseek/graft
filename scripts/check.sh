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
if [ -z "${GRAFT_BUILD_SHA:-}" ]; then
  GRAFT_BUILD_SHA="$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
fi
export GRAFT_BUILD_SHA

echo "==> [G1] cargo fmt + cargo clippy (--all-targets -D warnings)"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

echo "==> [G1b] PR anti-bloat gate (in-memory rustfmt delta LOC + file caps)"
python3 -I scripts/check-pr-bloat.py --self-test
PR_BASE="${GRAFT_PR_BASE:-}"
PR_HEAD=""
if [ -z "$PR_BASE" ] && [ "${GITHUB_ACTIONS:-}" = "true" ] && [ "${GITHUB_EVENT_NAME:-}" = "pull_request" ]; then
  if [ -z "${GITHUB_BASE_REF:-}" ]; then
    echo "PR BLOAT GATE ERROR: GITHUB_BASE_REF is empty for pull_request event" >&2
    exit 1
  fi
  PR_BASE="origin/${GITHUB_BASE_REF}"
  PR_HEAD="HEAD"
  if [ "$(git rev-parse --is-shallow-repository 2>/dev/null || echo false)" = "true" ]; then
    git fetch --no-tags --unshallow origin
  fi
  git fetch --no-tags origin "+refs/heads/${GITHUB_BASE_REF}:refs/remotes/origin/${GITHUB_BASE_REF}"
fi
if [ -n "$PR_BASE" ]; then
  if [ -n "$PR_HEAD" ]; then
    python3 -I scripts/check-pr-bloat.py --base "$PR_BASE" --head "$PR_HEAD"
  else
    python3 -I scripts/check-pr-bloat.py --base "$PR_BASE"
  fi
fi

echo "==> [G2] ADT / zero-unsafe / CP-zero-DP compile-time architecture guard"
python3 -I scripts/check-adt.py
if command -v cairnc >/dev/null 2>&1; then
  echo "==> [G2a] Cairn formal proof verification (reconcile_and_gates)"
  CAIRN_VERIFY_DIR="$(mktemp -d "${TMPDIR:-/tmp}/graft-cairn-verify.XXXXXX")"
  trap 'python3 -I -c "import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)" "$CAIRN_VERIFY_DIR"' EXIT
  cairnc build spec/cairn/reconcile_and_gates.ca --out "$CAIRN_VERIFY_DIR" --emit-rust --json >/dev/null
  cairnc proof verify spec/cairn/reconcile_and_gates.proof.json \
    --out "$CAIRN_VERIFY_DIR" \
    --source-root spec/cairn \
    --require-real-externs
  python3 -I -c "import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)" "$CAIRN_VERIFY_DIR"
  trap - EXIT
else
  echo "INFO: cairnc not on PATH; skipping optional Cairn proof verify"
fi
if cargo tree -p graft-cp -e normal | grep -q 'graft-dp'; then
  echo "ARCHITECTURE VIOLATION: graft-cp must never depend on graft-dp" >&2
  exit 1
fi
if grep -rn 'Command::new("git")' crates/graft-cp/src/; then
  echo "ARCHITECTURE VIOLATION: graft-cp must never spawn git subprocesses" >&2
  exit 1
fi

echo "==> [G2b] Web UI JS syntax & Watchdog unit verification"
if command -v node >/dev/null 2>&1; then
  python3 -I - <<'PY'
import re, subprocess, sys, tempfile
from pathlib import Path
html = Path("crates/graft-cp/src/web_ui.html").read_text(encoding="utf-8")
scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html, flags=re.S | re.I)
assert scripts, "web_ui.html has no <script> block"
for idx, body in enumerate(scripts):
    with tempfile.NamedTemporaryFile("w", suffix=f"-ui-{idx}.js", delete=True) as f:
        f.write(body)
        f.flush()
        subprocess.run(["node", "--check", f.name], check=True)
PY
fi
python3 -I -m py_compile scripts/graft-watchdog.py
python3 -I scripts/test_graft_watchdog.py

echo "==> [G3] workspace unit + V2 E2E tests + native release build"
# The real-binary E2E suites locate sibling workspace bins (`graft`,
# `graft-git`) next to `graftd` by filesystem path. `cargo test` only emits
# per-crate test harnesses, so build the plain debug bins first; otherwise a
# cold CARGO_TARGET_DIR makes those suites panic with "workspace binary not
# found" even though every source is correct.
cargo build --workspace
cargo test --workspace

echo "==> [G3b] Web UI Chromium L1 browser gate"
if [ "${GRAFT_SKIP_UI_L1:-0}" != "1" ]; then
  NODE_WS_FLAG=""
  if command -v node >/dev/null 2>&1 && ! node -e 'process.exit(typeof WebSocket === "function" ? 0 : 1)' 2>/dev/null; then
    NODE_WS_FLAG="--experimental-websocket"
  fi
  if command -v node >/dev/null 2>&1 && (
    [ -n "${CHROMIUM_BIN:-}" ] || [ -x "$HOME/.local/bin/chromium" ] ||
    command -v chromium >/dev/null 2>&1 || command -v chromium-browser >/dev/null 2>&1 || command -v google-chrome >/dev/null 2>&1
  ); then
    GRAFTD_BIN="$CARGO_TARGET_DIR/debug/graftd" node ${NODE_WS_FLAG:+$NODE_WS_FLAG} scripts/ui-l1-check.mjs
  elif [ "${CI:-}" = "true" ]; then
    echo "UI L1 GATE ERROR: node or Chromium/Chrome binary missing in CI" >&2
    exit 1
  else
    echo "WARN: skipping UI L1 browser gate locally (node or Chromium not found)"
  fi
fi

cargo build --release --workspace

echo "==> [G4] hygiene & zero-trailer guard"
if git rev-parse --verify HEAD >/dev/null 2>&1; then
  if git log -n 20 --format='%B' | grep -Eiq 'Co-Authored-By:|Generated with'; then
    echo "forbidden AI attribution trailer detected in git history" >&2
    exit 1
  fi
fi

echo "ALL CHECKS PASSED"
