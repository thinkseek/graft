#!/usr/bin/env bash
# Drop-in `git` shim installer for Graft.
#
# Creates atomic symlinks in <bin-dir>:
#   git    -> <graft-bin-dir>/graft-git
#   graft  -> <graft-bin-dir>/graft
#   graftd -> <graft-bin-dir>/graftd
#
# Then verifies byte-for-byte that `git --version` passes through to the real
# Git binary and that `git --graft-version` prints the Graft banner. The real
# Git is auto-detected and never resolved to graft-git itself.
#
# No recursive forced-delete command is used.
set -euo pipefail

BIN_DIR="$HOME/.local/bin"
GRAFT_BIN_DIR="/data01/graft/bin"
REAL_GIT_ARG=""
CHECK_ONLY=0

usage() {
  cat <<'EOF'
Usage: scripts/install-git-shim.sh [options]

Options:
  --bin-dir <dir>        Directory for the git/graft/graftd symlinks
                         (default $HOME/.local/bin)
  --graft-bin-dir <dir>  Directory containing graft-git/graft/graftd
                         (default /data01/graft/bin)
  --real-git <path>      Real git binary (auto-detected; never graft-git)
  --check                Verify existing shims only; do not create links
  -h, --help             Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    --graft-bin-dir) GRAFT_BIN_DIR="$2"; shift 2 ;;
    --real-git) REAL_GIT_ARG="$2"; shift 2 ;;
    --check) CHECK_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "install-git-shim.sh: unknown option '$1'" >&2; usage; exit 2 ;;
  esac
done

log() { printf '[shim] %s\n' "$*"; }

detect_real_git() {
  if [ -n "$REAL_GIT_ARG" ]; then
    printf '%s\n' "$REAL_GIT_ARG"
    return
  fi
  if [ -n "${GRAFT_REAL_GIT:-}" ] && [ -x "$GRAFT_REAL_GIT" ]; then
    printf '%s\n' "$GRAFT_REAL_GIT"
    return
  fi
  local graft_git_real=""
  if [ -e "$GRAFT_BIN_DIR/graft-git" ]; then
    graft_git_real="$(readlink -f "$GRAFT_BIN_DIR/graft-git" 2>/dev/null || true)"
  fi
  local dir c rp
  IFS=':' read -ra PATH_DIRS <<< "${PATH:-}"
  for dir in "${PATH_DIRS[@]}"; do
    [ -n "$dir" ] || continue
    c="$dir/git"
    [ -x "$c" ] || continue
    rp="$(readlink -f "$c" 2>/dev/null || printf '%s' "$c")"
    case "$rp" in
      *graft-git*) continue ;;
    esac
    if [ -n "$graft_git_real" ] && [ "$rp" = "$graft_git_real" ]; then
      continue
    fi
    printf '%s\n' "$c"
    return
  done
  for c in /usr/bin/git /usr/local/bin/git /data00/spawn-toolchain/opt/git-2.52.0/bin/git; do
    if [ -x "$c" ]; then
      printf '%s\n' "$c"
      return
    fi
  done
  return 1
}

REAL_GIT="$(detect_real_git || true)"
if [ -z "$REAL_GIT" ] || [ ! -x "$REAL_GIT" ]; then
  echo "install-git-shim.sh: could not detect a real git binary (pass --real-git)" >&2
  exit 2
fi
case "$(readlink -f "$REAL_GIT" 2>/dev/null || echo "$REAL_GIT")" in
  *graft-git*)
    echo "install-git-shim.sh: refusing to use graft-git as the real git: $REAL_GIT" >&2
    exit 2
    ;;
esac
log "real git: $REAL_GIT"

for name in graft-git graft graftd; do
  if [ ! -x "$GRAFT_BIN_DIR/$name" ]; then
    echo "install-git-shim.sh: missing executable $GRAFT_BIN_DIR/$name" >&2
    exit 2
  fi
done

atomic_link() {
  local name="$1" target="$2"
  mkdir -p "$BIN_DIR"
  ln -sfn "$target" "$BIN_DIR/.$name.new"
  mv -Tf "$BIN_DIR/.$name.new" "$BIN_DIR/$name"
}

if [ "$CHECK_ONLY" -eq 0 ]; then
  atomic_link git "$GRAFT_BIN_DIR/graft-git"
  atomic_link graft "$GRAFT_BIN_DIR/graft"
  atomic_link graftd "$GRAFT_BIN_DIR/graftd"
  log "installed shims in $BIN_DIR"
fi

# --- Self-verification -----------------------------------------------------
if [ ! -x "$BIN_DIR/git" ] && [ ! -L "$BIN_DIR/git" ]; then
  echo "install-git-shim.sh: $BIN_DIR/git does not exist (run without --check to install)" >&2
  exit 1
fi

shim_version="$(GRAFT_REAL_GIT="$REAL_GIT" "$BIN_DIR/git" --version 2>&1)" || {
  echo "install-git-shim.sh: shim git --version failed: $shim_version" >&2
  exit 1
}
real_version="$("$REAL_GIT" --version 2>&1)"
if [ "$shim_version" != "$real_version" ]; then
  echo "install-git-shim.sh: version mismatch" >&2
  echo "  shim: $shim_version" >&2
  echo "  real: $real_version" >&2
  exit 1
fi
log "passthrough OK: $shim_version"

banner="$(GRAFT_REAL_GIT="$REAL_GIT" "$BIN_DIR/git" --graft-version 2>&1)" || {
  echo "install-git-shim.sh: git --graft-version failed: $banner" >&2
  exit 1
}
case "$banner" in
  *graft-git*) ;;
  *) echo "install-git-shim.sh: --graft-version did not print a Graft banner: $banner" >&2; exit 1 ;;
esac
log "banner OK: $banner"

if [ "$CHECK_ONLY" -eq 1 ]; then
  log "check passed"
fi
echo "install-git-shim.sh: OK"
