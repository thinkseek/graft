#!/usr/bin/env bash
# Drop-in `git` shim installer for Graft.
#
# Creates atomic symlinks in <bin-dir>:
#   git             -> <graft-bin-dir>/graft-git
#   graft-real-git  -> <real-git>
#   graft           -> <graft-bin-dir>/graft
#   graftd          -> <graft-bin-dir>/graftd
#
# `graft-real-git` pins the originally detected Git binary next to the shim.
# graft-git resolves that sibling before scanning $PATH, so replacing
# ~/.local/bin/git with the shim can never silently downgrade Git to an
# ancient /usr/bin/git (e.g. 2.20.1 on hosts whose 2.52.0 lives outside the
# default $PATH).
#
# Then verifies byte-for-byte that `git --version` passes through to the real
# Git binary both with GRAFT_REAL_GIT pinned and with it unset (exercising
# sibling discovery), and that `git --graft-version` prints the Graft banner.
# The real Git is auto-detected and never resolved to graft-git itself.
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
  # Re-running on an already-shimmed host: keep the previously pinned
  # graft-real-git target. Without this, the $PATH scan skips the
  # graft-git-backed `git` entry and can fall through to an ancient system
  # git. Never accept a sibling that points back at graft-git itself.
  if [ -n "$BIN_DIR" ] && [ -x "$BIN_DIR/graft-real-git" ]; then
    local sibling_rp
    sibling_rp="$(readlink -f "$BIN_DIR/graft-real-git" 2>/dev/null || true)"
    case "$sibling_rp" in
      *graft-git*) ;;
      *) printf '%s\n' "$BIN_DIR/graft-real-git"; return ;;
    esac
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
# Resolve a bare command name through $PATH, then canonicalize. The
# graft-real-git symlink must point at the concrete Git binary: pointing it at
# "$BIN_DIR/git" would follow the atomic replacement below straight into the
# graft-git shim (a self-loop).
case "$REAL_GIT" in
  */*) ;;
  *)
    resolved="$(command -v -- "$REAL_GIT" 2>/dev/null || true)"
    if [ -n "$resolved" ]; then
      REAL_GIT="$resolved"
    fi
    ;;
esac
REAL_GIT="$(readlink -f "$REAL_GIT" 2>/dev/null || printf '%s' "$REAL_GIT")"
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
  # Pin the concrete real Git next to the shim. Created after the `git` link
  # above but targeting the canonical binary, so it never aliases the shim.
  atomic_link graft-real-git "$REAL_GIT"
  log "installed shims in $BIN_DIR"
fi

# --- Self-verification -----------------------------------------------------
if [ ! -x "$BIN_DIR/git" ] && [ ! -L "$BIN_DIR/git" ]; then
  echo "install-git-shim.sh: $BIN_DIR/git does not exist (run without --check to install)" >&2
  exit 1
fi

real_version="$("$REAL_GIT" --version 2>&1)"

shim_version="$(GRAFT_REAL_GIT="$REAL_GIT" "$BIN_DIR/git" --version 2>&1)" || {
  echo "install-git-shim.sh: shim git --version failed: $shim_version" >&2
  exit 1
}
if [ "$shim_version" != "$real_version" ]; then
  echo "install-git-shim.sh: version mismatch" >&2
  echo "  shim: $shim_version" >&2
  echo "  real: $real_version" >&2
  exit 1
fi
log "passthrough OK (GRAFT_REAL_GIT pinned): $shim_version"

# Unpinned resolution must discover the sibling graft-real-git (the N252
# downgrade regression): run with GRAFT_REAL_GIT explicitly removed.
noenv_version="$(env -u GRAFT_REAL_GIT "$BIN_DIR/git" --version 2>&1)" || {
  echo "install-git-shim.sh: $BIN_DIR/git --version without GRAFT_REAL_GIT failed: $noenv_version" >&2
  exit 1
}
if [ "$noenv_version" != "$real_version" ]; then
  echo "install-git-shim.sh: unpinned version mismatch (sibling resolution broken)" >&2
  echo "  shim (no GRAFT_REAL_GIT): $noenv_version" >&2
  echo "  real: $real_version" >&2
  exit 1
fi
log "passthrough OK (sibling resolution): $noenv_version"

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
