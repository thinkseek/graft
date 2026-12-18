#!/usr/bin/env bash
# Atomic, rollback-capable systemd upgrade for the Graft binaries.
#
#   1. Validates the three new binaries (version introspection).
#   2. Copies them into <home>/releases/<timestamp-sha>/.
#   3. Snapshots the current <home>/bin entries (regular files OR symlinks)
#      into <home>/releases/backup-<id>/ so rollback always works, including
#      the first migration from legacy regular files.
#   4. Atomically swaps <home>/bin/{graftd,graft,graft-git} symlinks via
#      temp-symlink + mv -Tf (the bin directory itself is never removed).
#   5. Restarts the unit and polls /healthz every 100ms.
#   6. On probe failure, atomically restores the backup symlinks, restarts,
#      and exits 1.
#
# The `--systemctl` override is a sandbox wrapper used by the Link4 E2E; the
# default is `systemctl --user`. No recursive forced-delete command is used.
set -euo pipefail

HOME_DIR="/data01/graft"
BIN_DIR_ARG=""
SERVICE="graftd.service"
HEALTH_URL="http://127.0.0.1:8420/healthz"
TIMEOUT=5
SYSTEMCTL_OVERRIDE=""
DRY_RUN=0

NAMES=(graftd graft graft-git)

usage() {
  cat <<'EOF'
Usage: scripts/upgrade-systemd.sh --bin-dir <dir> [options]

Required:
  --bin-dir <dir>        Directory containing the new graftd/graft/graft-git

Options:
  --home <dir>           Graft home (default /data01/graft)
  --service <unit>       systemd unit name (default graftd.service)
  --health-url <url>     Health endpoint (default http://127.0.0.1:8420/healthz)
  --timeout <secs>      Health probe budget (default 5)
  --systemctl <cmd>     Override systemctl command (sandbox E2E wrapper)
  --dry-run              Validate and print actions without changing anything
  -h, --help            Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --home) HOME_DIR="$2"; shift 2 ;;
    --bin-dir) BIN_DIR_ARG="$2"; shift 2 ;;
    --service) SERVICE="$2"; shift 2 ;;
    --health-url) HEALTH_URL="$2"; shift 2 ;;
    --timeout) TIMEOUT="$2"; shift 2 ;;
    --systemctl) SYSTEMCTL_OVERRIDE="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "upgrade-systemd.sh: unknown option '$1'" >&2; usage; exit 2 ;;
  esac
done

if [ -z "$BIN_DIR_ARG" ]; then
  echo "upgrade-systemd.sh: --bin-dir is required" >&2
  usage >&2
  exit 2
fi

NEW_BIN="$BIN_DIR_ARG"
BIN_LINK_DIR="$HOME_DIR/bin"
RELEASE_ROOT="$HOME_DIR/releases"

log() { printf '[upgrade] %s\n' "$*"; }

# --- 1. Validate the candidate binaries -----------------------------------
for name in "${NAMES[@]}"; do
  candidate="$NEW_BIN/$name"
  if [ ! -x "$candidate" ]; then
    echo "upgrade-systemd.sh: $candidate is missing or not executable" >&2
    exit 2
  fi
done

"$NEW_BIN/graftd" --version >/dev/null
"$NEW_BIN/graft" --version >/dev/null
# --graft-version always exits 0 even if the underlying git is unresolved.
"$NEW_BIN/graft-git" --graft-version >/dev/null
log "candidate binaries pass version checks"

if [ "$DRY_RUN" -eq 1 ]; then
  log "dry-run: would install from $NEW_BIN into $HOME_DIR (service=$SERVICE)"
  exit 0
fi

# --- 2. Release id + copy -------------------------------------------------
TS="$(date -u +%Y%m%dT%H%M%SZ)"
SHA="$(sha256sum "$NEW_BIN/graftd" | cut -c1-12)"
RELEASE_ID="${TS}-${SHA}-$$"
RELEASE_DIR="$RELEASE_ROOT/$RELEASE_ID"
BACKUP_DIR="$RELEASE_ROOT/backup-${RELEASE_ID}"

mkdir -p "$RELEASE_DIR" "$BIN_LINK_DIR"
for name in "${NAMES[@]}"; do
  cp -p "$NEW_BIN/$name" "$RELEASE_DIR/$name"
  chmod 0755 "$RELEASE_DIR/$name"
done
log "staged release $RELEASE_ID at $RELEASE_DIR"

# --- 3. Snapshot current bin entries --------------------------------------
mkdir -p "$BACKUP_DIR"
for name in "${NAMES[@]}"; do
  current="$BIN_LINK_DIR/$name"
  if [ -e "$current" ] || [ -L "$current" ]; then
    # Dereference symlinks so the backup is a self-contained executable file
    # (relative symlink targets would otherwise break inside backup/).
    cp -Lp "$current" "$BACKUP_DIR/$name" 2>/dev/null || cp -a "$current" "$BACKUP_DIR/$name"
    chmod 0755 "$BACKUP_DIR/$name" 2>/dev/null || true
    log "snapshotted $name (was $( [ -L "$current" ] && readlink "$current" || echo regular-file))"
  else
    : > "$BACKUP_DIR/$name.absent"
    log "no existing $name; recorded absence for rollback"
  fi
done

# --- systemctl invocation (override wrapper or real systemctl --user) ------
if [ -n "$SYSTEMCTL_OVERRIDE" ]; then
  # shellcheck disable=SC2206
  SC_ARR=( $SYSTEMCTL_OVERRIDE )
else
  SC_ARR=(systemctl --user)
fi

restart_service() {
  "${SC_ARR[@]}" restart "$SERVICE"
}

# Atomically point $BIN_LINK_DIR/$name at $1 via a temp symlink + rename.
atomic_link() {
  local name="$1" target="$2"
  ln -sfn "$target" "$BIN_LINK_DIR/.$name.new"
  mv -Tf "$BIN_LINK_DIR/.$name.new" "$BIN_LINK_DIR/$name"
}

rollback() {
  log "ROLLBACK: restoring previous binaries from $BACKUP_DIR"
  for name in "${NAMES[@]}"; do
    if [ -e "$BACKUP_DIR/$name.absent" ]; then
      rm -f "$BIN_LINK_DIR/$name"
    else
      atomic_link "$name" "$BACKUP_DIR/$name"
    fi
  done
  log "rollback symlinks point at $BACKUP_DIR"
  restart_service || true
  log "rollback restart issued for $SERVICE"
}

# --- 4. Atomic symlink swap ------------------------------------------------
for name in "${NAMES[@]}"; do
  atomic_link "$name" "$RELEASE_DIR/$name"
done
log "atomically swapped bin symlinks to $RELEASE_DIR"

# --- 5. Restart ------------------------------------------------------------
restart_service
log "restarted $SERVICE; probing $HEALTH_URL for ${TIMEOUT}s"

# --- 6. Health probe every 100ms ------------------------------------------
probe_once() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsS -o /dev/null --max-time 1 "$HEALTH_URL" 2>/dev/null
  else
    python3 -I - "$HEALTH_URL" <<'PY'
import sys, urllib.request
try:
    with urllib.request.urlopen(sys.argv[1], timeout=1) as r:
        raise SystemExit(0 if r.status == 200 else 1)
except Exception:
    raise SystemExit(1)
PY
  fi
}

HEALTHY=0
ATTEMPTS=$(( TIMEOUT * 10 ))
[ "$ATTEMPTS" -lt 1 ] && ATTEMPTS=1
for _ in $(seq 1 "$ATTEMPTS"); do
  if probe_once; then
    HEALTHY=1
    break
  fi
  sleep 0.1
done

if [ "$HEALTHY" -ne 1 ]; then
  log "health probe failed after ${TIMEOUT}s"
  rollback
  exit 1
fi

log "upgrade OK: $RELEASE_ID healthy at $HEALTH_URL"
exit 0
