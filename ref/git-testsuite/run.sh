#!/usr/bin/env bash
set -euo pipefail

# Official Graft <-> upstream git/git conformance runner.
# Runs upstream Git's test suites against Graft's ServeSmartGit engine (via `graftd httpd-compat`)
# and drop-in CLI wrapper (`cmd/graft-git` installed as `GIT_TEST_INSTALLED/git`).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source=UPSTREAM.lock
source "$SCRIPT_DIR/UPSTREAM.lock"

MODE="httpd"
GIT_SRC_DIR="${GRAFT_GIT_SRC_DIR:-/data01/ref/git-2.52}"
WORK_DIR="${GRAFT_SUITE_WORK_DIR:-/data01/graft-suite}"
REAL_GIT="${GRAFT_REAL_GIT:-}"
JOBS=""
REF_FORMAT=""
REPORT_FILE=""
CUSTOM_TESTS=()

usage() {
  cat <<'EOF'
Usage: ref/git-testsuite/run.sh [options] [-- <test-scripts...>]

Options:
  --mode <httpd|all|unit|reftable|custom>  Test profile (default: httpd)
  --git-src-dir <dir>                      Upstream git/git checkout dir (default: /data01/ref/git-2.52)
  --work-dir <dir>                         Build & overlay scratch dir (default: /data01/graft-suite)
  --real-git <path>                        Underlying real git binary (auto-detected if omitted)
  --jobs <N>                               Parallelism for prove (default: 16 for httpd, 64 for all)
  --ref-format <files|reftable>            Set GIT_TEST_DEFAULT_REF_FORMAT (auto-set by --mode reftable)
  --report <path>                          Write prove output transcript to file
  -h, --help                               Show help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE="$2"; shift 2 ;;
    --git-src-dir) GIT_SRC_DIR="$2"; shift 2 ;;
    --work-dir) WORK_DIR="$2"; shift 2 ;;
    --real-git) REAL_GIT="$2"; shift 2 ;;
    --jobs) JOBS="$2"; shift 2 ;;
    --ref-format) REF_FORMAT="$2"; shift 2 ;;
    --report) REPORT_FILE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    --) shift; CUSTOM_TESTS=("$@"); break ;;
    *) echo "unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [ -z "$JOBS" ]; then
  if [ "$MODE" = "all" ] || [ "$MODE" = "reftable" ]; then
    JOBS=64
  else
    JOBS=16
  fi
fi

if [ "$MODE" = "reftable" ] && [ -z "$REF_FORMAT" ]; then
  REF_FORMAT="reftable"
fi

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

if [ -z "$REAL_GIT" ]; then
  if [ -x /data00/spawn-toolchain/opt/git-2.52.0/bin/git ]; then
    REAL_GIT="/data00/spawn-toolchain/opt/git-2.52.0/bin/git"
  else
    REAL_GIT="$(command -v git)"
  fi
fi

REAL_GIT_DIR="$(cd "$(dirname "$REAL_GIT")" && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/data01/cargo-target-graft-suite}"

cleanup() {
  pkill -f "[g]raftd httpd-compat" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> [1/4] Building Rust Graft binaries (graftd, graft, graft-git)"
mkdir -p "$WORK_DIR/bin" "$WORK_DIR/empty-mods"
if [ -z "${GRAFT_BUILD_SHA:-}" ]; then
  GRAFT_BUILD_SHA="$(git -C "$REPO_ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
fi
export GRAFT_BUILD_SHA
(
  cd "$REPO_ROOT"
  cargo build --release --workspace
  cp "$CARGO_TARGET_DIR/release/graftd" "$WORK_DIR/bin/graftd"
  cp "$CARGO_TARGET_DIR/release/graft" "$WORK_DIR/bin/graft"
  cp "$CARGO_TARGET_DIR/release/graft-git" "$WORK_DIR/bin/graft-git"
)
chmod +x "$SCRIPT_DIR/graft-httpd"

echo "==> [2/4] Preparing GIT_TEST_INSTALLED overlay with graft-git"
python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$WORK_DIR/git-overlay"
mkdir -p "$WORK_DIR/git-overlay"
for entry in "$REAL_GIT_DIR"/*; do
  base="$(basename "$entry")"
  if [ "$base" = "git" ]; then
    ln -sf "$WORK_DIR/bin/graft-git" "$WORK_DIR/git-overlay/git"
  else
    ln -sf "$entry" "$WORK_DIR/git-overlay/$base"
  fi
done

echo "==> [3/4] Ensuring pinned upstream git/git ($UPSTREAM_TAG @ ${UPSTREAM_COMMIT:0:12}) test helpers"
if [ ! -d "$GIT_SRC_DIR/.git" ]; then
  mkdir -p "$(dirname "$GIT_SRC_DIR")"
  "$REAL_GIT" clone --depth=1 --branch "$UPSTREAM_TAG" "$UPSTREAM_REPO" "$GIT_SRC_DIR"
fi
actual_commit="$("$REAL_GIT" -C "$GIT_SRC_DIR" rev-parse HEAD)"
if [ "$actual_commit" != "$UPSTREAM_COMMIT" ]; then
  echo "warning: $GIT_SRC_DIR is at $actual_commit (lock expects $UPSTREAM_COMMIT)" >&2
fi

if [ ! -x "$GIT_SRC_DIR/t/helper/test-tool" ] || [ ! -x "$GIT_SRC_DIR/t/helper/test-fake-ssh" ] || [ ! -d "$GIT_SRC_DIR/templates/blt" ] || [ ! -x "$GIT_SRC_DIR/t/unit-tests/bin/unit-tests" ]; then
  echo "    building upstream test-tool, test-fake-ssh, templates/blt, and unit-tests..."
  make -C "$GIT_SRC_DIR" -j"$(nproc)" NO_CURL=YesPlease NO_EXPAT=YesPlease NO_TCLTK=YesPlease \
    t/helper/test-tool t/helper/test-fake-ssh t/unit-tests/bin/unit-tests GIT-BUILD-OPTIONS
  make -C "$GIT_SRC_DIR/templates" -j"$(nproc)" NO_TCLTK=YesPlease
fi

# Enable LIBCURL/EXPAT prereqs in GIT-BUILD-OPTIONS when the underlying installed git supports HTTP/WebDAV.
exec_path="$("$REAL_GIT" --exec-path)"
if [ -x "$exec_path/git-remote-https" ] && grep -q "^NO_CURL='YesPlease'" "$GIT_SRC_DIR/GIT-BUILD-OPTIONS" 2>/dev/null; then
  python3 - "$GIT_SRC_DIR/GIT-BUILD-OPTIONS" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
txt = p.read_text()
txt = txt.replace("NO_CURL='YesPlease'", "NO_CURL=''")
txt = txt.replace("NO_EXPAT='YesPlease'", "NO_EXPAT=''")
p.write_text(txt)
PY
fi

echo "==> [4/4] Running upstream Git conformance suite (mode=$MODE, jobs=$JOBS, ref_format=${REF_FORMAT:-default})"
mkdir -p "$WORK_DIR/test-out"
cat > "$WORK_DIR/prove-exec.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
test_script="$1"
shift
base="$(basename "$test_script")"
if [ -z "${LIB_HTTPD_PORT:-}" ] && [[ "$base" =~ ^t0*([0-9]+)-.*\.sh$ ]]; then
  num="${BASH_REMATCH[1]}"
  default_port="$num"
  if [ "$default_port" -lt 1024 ]; then
    default_port=$((default_port + 10000))
  fi
  port_free() {
    python3 -c "import socket,sys; s=socket.socket(); s.bind(('127.0.0.1',int(sys.argv[1]))); s.close()" "$1" 2>/dev/null
  }
  if ! port_free "$default_port"; then
    for off in 20000 30000 40000; do
      cand=$((default_port + off))
      if port_free "$cand"; then
        export LIB_HTTPD_PORT="$cand"
        break
      fi
    done
  fi
fi
case "$test_script" in
  */*) exec "$test_script" "$@" ;;
  *)   exec "./$test_script" "$@" ;;
esac
EOF
chmod 0755 "$WORK_DIR/prove-exec.sh"
run_in_clean_env() {
  local extra_env=()
  if [ -n "$REF_FORMAT" ]; then
    extra_env+=("GIT_TEST_DEFAULT_REF_FORMAT=$REF_FORMAT")
  fi
  env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u all_proxy -u ALL_PROXY -u no_proxy -u NO_PROXY \
    PATH="$WORK_DIR/git-overlay:$REAL_GIT_DIR:/usr/local/bin:/usr/bin:/bin" \
    GIT_TEST_INSTALLED="$WORK_DIR/git-overlay" \
    GRAFT_REAL_GIT="$REAL_GIT" \
    GRAFT_BIN="$WORK_DIR/bin/graft" \
    GRAFTD_BIN="$WORK_DIR/bin/graftd" \
    LIB_HTTPD_PATH="$SCRIPT_DIR/graft-httpd" \
    LIB_HTTPD_MODULE_PATH="$WORK_DIR/empty-mods" \
    TEST_OUTPUT_DIRECTORY="$WORK_DIR/test-out" \
    GIT_TEST_HTTPD=yes \
    GIT_TEST_EXT_CHAIN_LINT=0 \
    "${extra_env[@]}" \
    "$@"
}

cd "$GIT_SRC_DIR/t"
rc=0
run_suite() {
  case "$MODE" in
    httpd)
      mapfile -t tests < <(grep -l 'lib-httpd.sh' t[0-9]*.sh | sort)
      echo "    executing ${#tests[@]} HTTPD suites against graftd httpd-compat..."
      run_in_clean_env prove -j"$JOBS" --exec "$WORK_DIR/prove-exec.sh" "${tests[@]}"
      ;;
    unit)
      echo "    executing upstream C unit-tests..."
      run_in_clean_env ./unit-tests/bin/unit-tests
      ;;
    all|reftable)
      mapfile -t tests < <(ls t[0-9][0-9][0-9][0-9]-*.sh | sort)
      echo "    executing ${#tests[@]} shell suites + unit-tests..."
      run_in_clean_env prove -j"$JOBS" --exec "$WORK_DIR/prove-exec.sh" "${tests[@]}" ./unit-tests/bin/unit-tests
      ;;
    custom)
      if [ ${#CUSTOM_TESTS[@]} -eq 0 ]; then
        echo "error: --mode custom requires test scripts after --" >&2
        exit 2
      fi
      run_in_clean_env prove -j"$JOBS" --exec "$WORK_DIR/prove-exec.sh" "${CUSTOM_TESTS[@]}"
      ;;
    *)
      echo "error: unknown mode '$MODE'" >&2
      exit 2
      ;;
  esac
}

if [ -n "$REPORT_FILE" ]; then
  mkdir -p "$(dirname "$REPORT_FILE")"
  set +e
  run_suite 2>&1 | tee "$REPORT_FILE"
  rc=${PIPESTATUS[0]}
  set -e
else
  set +e
  run_suite
  rc=$?
  set -e
fi

exit "$rc"
