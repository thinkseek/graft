#!/usr/bin/env bash
#
# verify-and-tag.sh — N252 zero-billing local verification + immutable tag gate.
#
# Owner decision 3B (issues #43 + Epic #8): hosted GitHub Actions CI is
# permanently replaced by this deterministic local formula:
#
#   V0  bash scripts/check.sh
#       fmt + clippy -D warnings + check-adt 0/0/0/0/0/0 + workspace tests
#       (including the permanent test_issue* / v2_* V2 E2E proofs) + release build
#   V1  bash scripts/run-git-suite.sh --mode <httpd|all|reftable>
#       upstream git conformance (default httpd: 30/30 suites, 1718/1718)
#   V2  python3 -m json.tool docs/chain-ledger.json
#       plus evidence that V0 executed the permanent V2 E2E suites
#
# On full success the script creates an annotated, immutable Git tag
# (default verified/<UTC-date>-<short12-of-HEAD>) whose annotation records the
# exact proof. No tag is created unless every gate exits zero. The tag is never
# overwritten on a different commit. No AI attribution trailers are emitted.
#
# Sandbox hooks (deterministic, sub-second temp-repo testing):
#   --check-cmd <cmd>   override the V0 command (e.g. "true")
#   --suite-cmd <cmd>   override the V1 command (e.g. "echo 'Files=...'")
#   --skip-run          do not execute V0/V1; sandbox-only, requires overrides
#   --repo-dir <dir>    operate on another Git repository (default: this repo)
#   --allow-dirty       skip the clean-tree fail-closed check (sandbox only)
#
# The script never performs recursive forced deletion and never embeds secrets.

set -euo pipefail

# ---------------------------------------------------------------------------
# Paths and defaults
# ---------------------------------------------------------------------------

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

REPO_DIR="$SCRIPT_ROOT"
TAG_NAME=""
PUSH_TAG=0
SUITE_MODE="httpd"
TARGET_DIR=""
DRY_RUN=0
SKIP_RUN=0
ALLOW_DIRTY=0
CHECK_CMD=""
SUITE_CMD=""

usage() {
  cat <<'EOF'
Usage: scripts/verify-and-tag.sh [options]

Verifies HEAD with the N252 local V0/V1/V2 formula and creates an annotated
immutable verified/<date>-<sha> tag on success.

Options:
  --tag <name>          Tag name (default: verified/<UTC-YYYYMMDD>-<short12>)
  --push                Push the created/confirmed tag to origin after success
  --suite-mode <m>      V1 profile: httpd (default) | all | reftable
  --target-dir <dir>    Override CARGO_TARGET_DIR for V0/V1
  --dry-run             Validate tree/ledger and print the plan; run nothing
  --skip-run            Skip V0/V1 execution (sandbox only; requires overrides)
  --check-cmd <cmd>     Override V0 command (sandbox/testing)
  --suite-cmd <cmd>     Override V1 command (sandbox/testing)
  --repo-dir <dir>      Git repository to verify (default: script repo root)
  --allow-dirty         Allow a non-clean working tree (sandbox/testing)
  -h, --help            Show this help
EOF
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

need_value() {
  if [ -z "${2:-}" ]; then
    echo "error: $1 requires a value" >&2
    exit 2
  fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --tag)
      need_value "$1" "${2:-}"
      TAG_NAME="$2"
      shift 2
      ;;
    --tag=*)
      TAG_NAME="${1#--tag=}"
      shift
      ;;
    --push)
      PUSH_TAG=1
      shift
      ;;
    --suite-mode)
      need_value "$1" "${2:-}"
      SUITE_MODE="$2"
      shift 2
      ;;
    --suite-mode=*)
      SUITE_MODE="${1#--suite-mode=}"
      shift
      ;;
    --target-dir)
      need_value "$1" "${2:-}"
      TARGET_DIR="$2"
      shift 2
      ;;
    --target-dir=*)
      TARGET_DIR="${1#--target-dir=}"
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --skip-run)
      SKIP_RUN=1
      shift
      ;;
    --check-cmd)
      need_value "$1" "${2:-}"
      CHECK_CMD="$2"
      shift 2
      ;;
    --check-cmd=*)
      CHECK_CMD="${1#--check-cmd=}"
      shift
      ;;
    --suite-cmd)
      need_value "$1" "${2:-}"
      SUITE_CMD="$2"
      shift 2
      ;;
    --suite-cmd=*)
      SUITE_CMD="${1#--suite-cmd=}"
      shift
      ;;
    --repo-dir)
      need_value "$1" "${2:-}"
      REPO_DIR="$2"
      shift 2
      ;;
    --repo-dir=*)
      REPO_DIR="${1#--repo-dir=}"
      shift
      ;;
    --allow-dirty)
      ALLOW_DIRTY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

# ---------------------------------------------------------------------------
# Toolchain PATH resolution.
#
# The caller's PATH (e.g. the mandated rust-1.95.0 + git-2.52 prefix) is
# authoritative and must never be degraded. In particular, a rustup proxy
# directory such as /data00/spawn-toolchain/cargo/bin can shadow a direct
# toolchain ELF and fail with "no default toolchain configured", so we only
# augment PATH when the currently resolved cargo is not actually runnable.
# ---------------------------------------------------------------------------

if [ -x /data00/spawn-toolchain/opt/git-2.52.0/bin/git ]; then
  case ":$PATH:" in
    *":/data00/spawn-toolchain/opt/git-2.52.0/bin:"*) ;;
    *) PATH="/data00/spawn-toolchain/opt/git-2.52.0/bin:$PATH" ;;
  esac
fi

cargo_usable() {
  command -v cargo >/dev/null 2>&1 && cargo --version >/dev/null 2>&1
}

if ! cargo_usable; then
  for candidate in \
    "$HOME/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin" \
    /home/tiger/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin \
    /data00/spawn-toolchain/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin \
    /data00/spawn-toolchain/cargo/bin \
    /data00/spawn-toolchain/bin \
    "$HOME/.cargo/bin"; do
    if [ -x "$candidate/cargo" ]; then
      PATH="$candidate:$PATH"
      if cargo_usable; then
        break
      fi
    fi
  done
fi
export PATH

# ---------------------------------------------------------------------------
# Resolve repository and commit identity
# ---------------------------------------------------------------------------

if [ ! -d "$REPO_DIR" ]; then
  echo "error: --repo-dir does not exist: $REPO_DIR" >&2
  exit 2
fi
REPO_DIR="$(cd "$REPO_DIR" && pwd)"

if ! git -C "$REPO_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "error: not a Git work tree: $REPO_DIR" >&2
  exit 2
fi

HEAD_FULL="$(git -C "$REPO_DIR" rev-parse HEAD)"
HEAD_SHORT="$(git -C "$REPO_DIR" rev-parse --short=12 HEAD)"
HOST_NAME="$(hostname)"
VERIFIED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
TAG_DATE="$(date -u +%Y%m%d)"

if [ -z "$TAG_NAME" ]; then
  TAG_NAME="verified/${TAG_DATE}-${HEAD_SHORT}"
fi

case "$SUITE_MODE" in
  httpd|all|reftable) ;;
  *)
    echo "error: --suite-mode must be one of httpd|all|reftable (got: $SUITE_MODE)" >&2
    exit 2
    ;;
esac

if ! git -C "$REPO_DIR" check-ref-format "refs/tags/$TAG_NAME" >/dev/null 2>&1; then
  echo "error: invalid tag name: $TAG_NAME" >&2
  exit 2
fi

# --skip-run is a deterministic sandbox hook: it must not be used for a real
# proof unless the caller explicitly supplies command overrides.
if [ "$SKIP_RUN" -eq 1 ] && [ -z "$CHECK_CMD" ] && [ -z "$SUITE_CMD" ]; then
  echo "error: --skip-run is sandbox-only and requires --check-cmd and/or --suite-cmd" >&2
  exit 2
fi

# ---------------------------------------------------------------------------
# CARGO_TARGET_DIR precedence: --target-dir > env > N252 verify default
# ---------------------------------------------------------------------------

if [ -n "$TARGET_DIR" ]; then
  export CARGO_TARGET_DIR="$TARGET_DIR"
elif [ -z "${CARGO_TARGET_DIR:-}" ]; then
  export CARGO_TARGET_DIR="/data01/cargo-target-graft-verify"
fi

# ---------------------------------------------------------------------------
# Pre-flight: clean tree (fail closed) + V2 ledger validity
# ---------------------------------------------------------------------------

DIRTY_LIST=""
if [ "$ALLOW_DIRTY" -eq 0 ]; then
  DIRTY_LIST="$(git -C "$REPO_DIR" status --porcelain)"
  if [ -n "$DIRTY_LIST" ]; then
    echo "error: working tree is not clean; refusing to certify a dirty state." >&2
    echo "       Commit/stash the changes, or pass --allow-dirty for sandbox tests." >&2
    echo "$DIRTY_LIST" | sed 's/^/  /' >&2
    exit 1
  fi
fi

LEDGER_REL="docs/chain-ledger.json"
LEDGER_PATH="$REPO_DIR/$LEDGER_REL"
if [ ! -f "$LEDGER_PATH" ]; then
  echo "error: missing $LEDGER_REL in $REPO_DIR" >&2
  exit 1
fi
if ! python3 -m json.tool "$LEDGER_PATH" >/dev/null 2>&1; then
  echo "error: $LEDGER_REL is not valid JSON" >&2
  exit 1
fi

EXISTING_TAG_PEEL=""
if git -C "$REPO_DIR" show-ref --verify --quiet "refs/tags/$TAG_NAME"; then
  EXISTING_TAG_PEEL="$(git -C "$REPO_DIR" rev-parse "$TAG_NAME^{commit}" 2>/dev/null || true)"
fi

# ---------------------------------------------------------------------------
# Plan / dry run
# ---------------------------------------------------------------------------

V0_DISPLAY="${CHECK_CMD:-bash scripts/check.sh}"
V1_DISPLAY="${SUITE_CMD:-bash scripts/run-git-suite.sh --mode $SUITE_MODE}"

echo "==> N252 local verify-and-tag gate (Owner 3B)"
echo "    repo:          $REPO_DIR"
echo "    HEAD:          $HEAD_FULL"
echo "    host:          $HOST_NAME"
echo "    verified_at:   $VERIFIED_AT"
echo "    tag:           $TAG_NAME"
echo "    cargo target:  $CARGO_TARGET_DIR"
echo "    V0:            $V0_DISPLAY"
echo "    V1:            $V1_DISPLAY"
echo "    V2:            python3 -m json.tool $LEDGER_REL + permanent suite evidence"
echo "    push:          $([ "$PUSH_TAG" -eq 1 ] && echo yes || echo no)"
if [ -n "$EXISTING_TAG_PEEL" ]; then
  if [ "$EXISTING_TAG_PEEL" = "$HEAD_FULL" ]; then
    echo "    existing tag:  present on HEAD (idempotent re-verification)"
  else
    echo "    existing tag:  present on $EXISTING_TAG_PEEL (CONFLICT with HEAD)"
  fi
fi

if [ -n "$EXISTING_TAG_PEEL" ] && [ "$EXISTING_TAG_PEEL" != "$HEAD_FULL" ]; then
  echo "error: tag $TAG_NAME already exists on $EXISTING_TAG_PEEL and HEAD is $HEAD_FULL;" >&2
  echo "       refusing to overwrite an immutable tag on a different commit." >&2
  exit 1
fi

if [ "$DRY_RUN" -eq 1 ]; then
  echo "==> --dry-run: pre-flight checks passed; no commands run, no tag created."
  exit 0
fi

# ---------------------------------------------------------------------------
# Transcript directory (logs are kept for evidence; nothing is recursively
# deleted by this script).
# ---------------------------------------------------------------------------

LOG_DIR="$(mktemp -d "${TMPDIR:-/tmp}/graft-verify-tag.XXXXXX")"
V0_LOG="$LOG_DIR/V0-check.log"
V1_LOG="$LOG_DIR/V1-suite.log"
MSG_FILE="$LOG_DIR/tag-message.txt"
echo "==> transcripts: $LOG_DIR"

# ---------------------------------------------------------------------------
# Gate runner
# ---------------------------------------------------------------------------

run_gate() {
  local label="$1" cmd="$2" log="$3" rc
  echo "==> [$label] $cmd"
  set +e
  (
    cd "$REPO_DIR"
    eval "$cmd"
  ) 2>&1 | tee "$log"
  rc=${PIPESTATUS[0]}
  set -e
  if [ "$rc" -ne 0 ]; then
    echo "error: $label failed with exit $rc; transcript: $log" >&2
    echo "error: no tag was created." >&2
    exit "$rc"
  fi
}

# ---------------------------------------------------------------------------
# V0 — check.sh (or sandbox override)
# ---------------------------------------------------------------------------

ADT_SUMMARY="sandbox-override"
V0_EVIDENCE="sandbox-override"

if [ "$SKIP_RUN" -eq 0 ]; then
  run_gate "V0" "$V0_DISPLAY" "$V0_LOG"

  if [ -s "$V0_LOG" ]; then
    ADT_LINE="$(grep -E '^check-adt:' "$V0_LOG" | tail -n 1 || true)"
    if [ -n "$ADT_LINE" ]; then
      ADT_TUV="$(printf '%s' "$ADT_LINE" | sed -n 's/.*tagged_unit_variant=\([0-9][0-9]*\).*/\1/p')"
      ADT_BCS="$(printf '%s' "$ADT_LINE" | sed -n 's/.*bool_cartesian_struct=\([0-9][0-9]*\).*/\1/p')"
      ADT_DOU="$(printf '%s' "$ADT_LINE" | sed -n 's/.*dead_or_unused=\([0-9][0-9]*\).*/\1/p')"
      ADT_TML="$(printf '%s' "$ADT_LINE" | sed -n 's/.*too_many_lines=\([0-9][0-9]*\).*/\1/p')"
      ADT_TTA="$(printf '%s' "$ADT_LINE" | sed -n 's/.*too_many_arguments=\([0-9][0-9]*\).*/\1/p')"
      ADT_UNSAFE="$(printf '%s' "$ADT_LINE" | sed -n 's/.*unsafe=\([0-9][0-9]*\).*/\1/p')"
      ADT_SUMMARY="${ADT_TUV}/${ADT_BCS}/${ADT_DOU}/${ADT_TML}/${ADT_TTA}/${ADT_UNSAFE}"
      if [ "$ADT_SUMMARY" != "0/0/0/0/0/0" ]; then
        echo "error: check-adt is not 0/0/0/0/0/0: $ADT_SUMMARY" >&2
        exit 1
      fi
    elif [ -z "$CHECK_CMD" ]; then
      echo "error: V0 transcript missing the check-adt summary line" >&2
      exit 1
    fi
  elif [ -z "$CHECK_CMD" ]; then
    echo "error: V0 transcript is empty" >&2
    exit 1
  fi

  # The default V0 formula must really have executed the permanent V2 E2E
  # proofs (test_issue* and v2_*) with zero ignored tests and all critical
  # safety/observability suites present.
  if [ -z "$CHECK_CMD" ]; then
    if grep -Eq '[1-9][0-9]* ignored' "$V0_LOG"; then
      echo "error: V0 transcript reported ignored tests; zero ignored tests allowed" >&2
      exit 1
    fi
    if ! grep -Eq '^test test_issue[0-9]+_[A-Za-z0-9_]+ \.\.\. ok' "$V0_LOG"; then
      echo "error: V0 did not report passing permanent test_issue* suites" >&2
      exit 1
    fi
    if ! grep -Eq '^test v2_[A-Za-z0-9_]+ \.\.\. ok' "$V0_LOG"; then
      echo "error: V0 did not report passing permanent v2_* suites" >&2
      exit 1
    fi
    for suite in \
      ops_ci_link4_e2e \
      peer_reconcile_e2e \
      web_ui_and_browse_e2e \
      metrics_and_obs_e2e \
      security_hardening_e2e \
      scale_hardening_e2e; do
      if ! grep -q "$suite" "$V0_LOG"; then
        echo "error: V0 did not execute required suite $suite" >&2
        exit 1
      fi
    done
    V0_EVIDENCE="permanent test_issue*/v2_* + 6 critical E2E suites observed PASS (0 ignored)"
  fi
else
  echo "==> [V0] skipped (--skip-run sandbox mode)"
fi

# ---------------------------------------------------------------------------
# V1 — git conformance suite (or sandbox override)
# ---------------------------------------------------------------------------

V1_SUMMARY="skipped (--skip-run)"
V1_RESULT="SKIPPED"

if [ "$SKIP_RUN" -eq 0 ]; then
  run_gate "V1" "$V1_DISPLAY" "$V1_LOG"

  FT_LINE="$(grep -E 'Files=[0-9]+[[:space:]]*,[[:space:]]*Tests=[0-9]+' "$V1_LOG" | tail -n 1 || true)"
  if [ -z "$FT_LINE" ]; then
    echo "error: V1 transcript is missing the Files=/Tests= summary line" >&2
    echo "       transcript: $V1_LOG" >&2
    exit 1
  fi
  V1_FILES="$(printf '%s' "$FT_LINE" | sed -n 's/.*Files=\([0-9][0-9]*\).*/\1/p')"
  V1_TESTS="$(printf '%s' "$FT_LINE" | sed -n 's/.*Tests=\([0-9][0-9]*\).*/\1/p')"
  RESULT_LINE="$(grep -E 'Result:[[:space:]]*(PASS|FAIL)' "$V1_LOG" | tail -n 1 || true)"
  if [ -n "$RESULT_LINE" ]; then
    V1_RESULT="$(printf '%s' "$RESULT_LINE" | sed -n 's/.*Result:[[:space:]]*\([A-Za-z0-9_]*\).*/\1/p')"
  else
    V1_RESULT="PASS"
  fi
  if [ "$V1_RESULT" != "PASS" ]; then
    echo "error: V1 suite reported Result: $V1_RESULT" >&2
    exit 1
  fi
  V1_SUMMARY="Files=${V1_FILES}, Tests=${V1_TESTS}, Result: ${V1_RESULT}"
else
  echo "==> [V1] skipped (--skip-run sandbox mode)"
fi

# ---------------------------------------------------------------------------
# V2 — ledger JSON is already validated above; record evidence state.
# ---------------------------------------------------------------------------

if [ "$SKIP_RUN" -eq 1 ] || [ -n "$CHECK_CMD" ]; then
  V2_LINE="V2: chain-ledger.json valid (sandbox gate; permanent-suite evidence not executed)"
else
  V2_LINE="V2: chain-ledger.json valid + permanent V2 E2E suites PASS"
fi

# ---------------------------------------------------------------------------
# Build the structured proof annotation (no AI / attribution trailers).
# ---------------------------------------------------------------------------

if [ "$SKIP_RUN" -eq 1 ]; then
  V0_LINE="V0: ${V0_DISPLAY} SKIPPED (--skip-run sandbox mode; check-adt ${ADT_SUMMARY})"
  V1_LINE="V1: ${V1_DISPLAY} SKIPPED (--skip-run sandbox mode)"
elif [ -n "$CHECK_CMD" ]; then
  V0_LINE="V0: ${V0_DISPLAY} PASS (sandbox override; check-adt ${ADT_SUMMARY})"
else
  V0_LINE="V0: scripts/check.sh PASS (check-adt ${ADT_SUMMARY})"
fi

if [ "$SKIP_RUN" -eq 1 ]; then
  : # V1_LINE already set above
elif [ -n "$SUITE_CMD" ]; then
  V1_LINE="V1: ${V1_DISPLAY} PASS (${V1_SUMMARY} [sandbox override])"
else
  V1_LINE="V1: scripts/run-git-suite.sh --mode ${SUITE_MODE} PASS (${V1_SUMMARY})"
fi

{
  printf 'graft verified gate %s via N252 local V0/V1/V2 (Owner decision 3B)\n' "$HEAD_SHORT"
  printf '\n'
  printf 'commit: %s\n' "$HEAD_FULL"
  printf 'host: %s\n' "$HOST_NAME"
  printf 'verified_at: %s\n' "$VERIFIED_AT"
  printf '%s\n' "$V0_LINE"
  printf '%s\n' "$V1_LINE"
  printf '%s\n' "$V2_LINE"
  printf 'gate: scripts/verify-and-tag.sh (zero-billing local verification; immutable tag gate)\n'
  printf 'v0_transcript: %s\n' "$V0_LOG"
  printf 'v1_transcript: %s\n' "$V1_LOG"
} > "$MSG_FILE"

# ---------------------------------------------------------------------------
# Create the immutable annotated tag (or confirm an identical existing one).
# ---------------------------------------------------------------------------

if [ -n "$EXISTING_TAG_PEEL" ]; then
  if [ "$EXISTING_TAG_PEEL" = "$HEAD_FULL" ]; then
    echo "==> tag $TAG_NAME already exists on HEAD $HEAD_FULL; idempotent confirmation."
  else
    echo "error: tag $TAG_NAME exists on $EXISTING_TAG_PEEL but HEAD is $HEAD_FULL" >&2
    exit 1
  fi
else
  git -C "$REPO_DIR" -c tag.gpgsign=false tag -a "$TAG_NAME" -F "$MSG_FILE"
  echo "==> created annotated tag $TAG_NAME -> $HEAD_FULL"
fi

if [ "$PUSH_TAG" -eq 1 ]; then
  echo "==> pushing tag $TAG_NAME to origin"
  git -C "$REPO_DIR" push origin "refs/tags/$TAG_NAME"
fi

echo "==> VERIFIED: $TAG_NAME points at $HEAD_FULL"
echo "==> annotation:"
git -C "$REPO_DIR" cat-file -p "$TAG_NAME" | sed 's/^/    /'
exit 0
