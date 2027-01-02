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
echo "==> [G2a] Cairn manifest SHA-256 verification & formal proof/lint"
python3 -I - <<'PY'
import hashlib, json, os, shutil, subprocess, sys
from pathlib import Path

root = Path.cwd().resolve()
manifest_path = root / "cairn.manifest.json"
if not manifest_path.is_file():
    print("FAIL: missing cairn.manifest.json at repo root", file=sys.stderr)
    sys.exit(1)

manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
if manifest.get("schema") != "cairn.manifest.v1":
    print(f"FAIL: unexpected cairn.manifest.json schema {manifest.get('schema')!r}", file=sys.stderr)
    sys.exit(1)
entries = manifest.get("entries")
if not isinstance(entries, list) or not entries:
    print("FAIL: cairn.manifest.json must contain a non-empty entries list", file=sys.stderr)
    sys.exit(1)

ca_files: list[Path] = []
total_cases = 0
for entry in entries:
    name = entry.get("name", "<unnamed>")
    proof_rel = entry.get("proof")
    rust_rel = entry.get("rust")
    src_root = root / entry.get("source_root", ".")
    if not proof_rel or not rust_rel:
        print(f"FAIL: manifest entry {name!r} missing proof or rust path", file=sys.stderr)
        sys.exit(1)
    proof = json.loads((root / proof_rel).read_text(encoding="utf-8"))
    sources = proof.get("sources") or []
    if not sources:
        print(f"FAIL: {proof_rel} lists no sources", file=sys.stderr)
        sys.exit(1)
    for src in sources:
        ca_path = src_root / src["path"]
        ca_sha = hashlib.sha256(ca_path.read_bytes()).hexdigest()
        if src.get("sha256") != ca_sha:
            print(f"FAIL: {ca_path.relative_to(root)} SHA-256 drift vs {proof_rel}", file=sys.stderr)
            sys.exit(1)
        if ca_path not in ca_files:
            ca_files.append(ca_path)
    rs_sha = hashlib.sha256((root / rust_rel).read_bytes()).hexdigest()
    if proof.get("rust_sha256") != rs_sha:
        print(f"FAIL: {rust_rel} SHA-256 drift vs {proof_rel}", file=sys.stderr)
        sys.exit(1)
    if entry.get("strict_targets"):
        expected_targets = sorted(k for k in ("rust", "go", "ts", "py") if entry.get(k))
        if sorted(proof.get("emitted_targets") or []) != expected_targets:
            print(
                f"FAIL: {proof_rel} emitted_targets {proof.get('emitted_targets')!r} != {expected_targets!r}",
                file=sys.stderr,
            )
            sys.exit(1)
    if entry.get("require_real_externs"):
        if proof.get("extern_policy") != "require_real" or proof.get("extern_stubbed"):
            print(f"FAIL: {proof_rel} violates require_real_externs", file=sys.stderr)
            sys.exit(1)
    total_cases += int(proof.get("verified_cases", 0))

cairnc = shutil.which("cairnc")
if not cairnc:
    for cand in (
        Path("/data00/spawn-toolchain/bin/cairnc"),
        Path.home() / ".local/bin/cairnc",
        Path("/data01/cairn-bin/cairnc"),
    ):
        if cand.is_file() and os.access(cand, os.X_OK):
            cairnc = str(cand)
            break

if cairnc:
    r = subprocess.run(
        [cairnc, "proof", "verify", "--manifest", str(manifest_path), "--strict-targets", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    if r.returncode != 0:
        print(f"FAIL: cairnc proof verify --manifest: {r.stdout} {r.stderr}", file=sys.stderr)
        sys.exit(1)
    report = json.loads(r.stdout)
    if not report.get("ok") or report.get("verified") != len(entries):
        print(f"FAIL: cairnc proof verify report mismatch: {r.stdout}", file=sys.stderr)
        sys.exit(1)
    for ca_path in ca_files:
        lr = subprocess.run(
            [cairnc, "lint", str(ca_path), "--check-total-rules", "--check-contract-strength", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        if lr.returncode != 0:
            print(f"FAIL: cairnc lint {ca_path.relative_to(root)}: {lr.stdout} {lr.stderr}", file=sys.stderr)
            sys.exit(1)

print(
    f"cairn: OK ({len(entries)} manifest kernels, {total_cases} verified cases, "
    f"cairnc={'verify+lint ok' if cairnc else 'sha256-only'})"
)
PY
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
