#!/usr/bin/env bash
set -euo pipefail

# Safe hot backup for Anbo Alert SQLite WAL database.
# Always uses `sqlite3 "VACUUM INTO ..."` so WAL frames are captured atomically
# into a standalone snapshot without risking corruption.
#
# Usage:
#   ./backup.sh
#   CONTAINER_NAME=anbo-alert BACKUP_DIR=./backups KEEP=14 INCLUDE_MASTER_KEY=1 ./backup.sh
#   LOCAL_DB=/data/anbo.db ./backup.sh   # direct mode (no docker exec)

CONTAINER_NAME="${CONTAINER_NAME:-anbo-alert}"
BACKUP_DIR="${BACKUP_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/backups}"
KEEP="${KEEP:-14}"
INCLUDE_MASTER_KEY="${INCLUDE_MASTER_KEY:-0}"
LOCAL_DB="${LOCAL_DB:-}"

mkdir -p "$BACKUP_DIR"
TIMESTAMP="$(date -u +%Y%m%d-%H%M%SZ)"
OUT_FILE="${BACKUP_DIR}/anbo-${TIMESTAMP}.db"

if [[ -n "$LOCAL_DB" ]]; then
  echo "[1/3] Creating local SQLite snapshot via VACUUM INTO..."
  sqlite3 "$LOCAL_DB" "VACUUM INTO '${OUT_FILE}';"
  echo "[2/3] Verifying snapshot integrity..."
  CHECK="$(sqlite3 "$OUT_FILE" "PRAGMA integrity_check;")"
  if [[ "$CHECK" != "ok" ]]; then
    rm -f "$OUT_FILE"
    echo "ERROR: integrity_check failed: $CHECK" >&2
    exit 1
  fi
  echo "[3/3] Pruning old backups (keeping newest ${KEEP})..."
else
  TMP_IN_CONTAINER="/data/.backup-tmp-${TIMESTAMP}.db"
  cleanup() {
    docker exec "$CONTAINER_NAME" rm -f "$TMP_IN_CONTAINER" >/dev/null 2>&1 || true
  }
  trap cleanup EXIT

  echo "[1/4] Creating container SQLite snapshot via VACUUM INTO..."
  docker exec "$CONTAINER_NAME" sqlite3 /data/anbo.db "VACUUM INTO '${TMP_IN_CONTAINER}';"

  echo "[2/4] Verifying snapshot integrity..."
  CHECK="$(docker exec "$CONTAINER_NAME" sqlite3 "$TMP_IN_CONTAINER" "PRAGMA integrity_check;")"
  if [[ "$CHECK" != "ok" ]]; then
    echo "ERROR: integrity_check failed: $CHECK" >&2
    exit 1
  fi

  echo "[3/4] Copying snapshot to ${OUT_FILE}..."
  docker cp "${CONTAINER_NAME}:${TMP_IN_CONTAINER}" "$OUT_FILE"

  if [[ "$INCLUDE_MASTER_KEY" == "1" ]]; then
    KEY_OUT="${BACKUP_DIR}/master-key-${TIMESTAMP}.key"
    if docker cp "${CONTAINER_NAME}:/data/.master.key" "$KEY_OUT" >/dev/null 2>&1; then
      chmod 600 "$KEY_OUT"
      echo "      Saved .master.key to ${KEY_OUT} (STORE SECURELY!)"
    else
      echo "WARN: /data/.master.key not found (you may be using ANBO_MASTER_KEY in .env)." >&2
    fi
  else
    echo "WARN: Remember to back up ANBO_MASTER_KEY (or /data/.master.key) separately!" >&2
  fi

  echo "[4/4] Pruning old backups (keeping newest ${KEEP})..."
fi

# Keep newest $KEEP backups.
mapfile -t OLD_FILES < <(ls -1t "${BACKUP_DIR}"/anbo-*.db 2>/dev/null | tail -n +"$((KEEP + 1))" || true)
for f in "${OLD_FILES[@]}"; do
  rm -f "$f"
  echo "      Removed old backup: $(basename "$f")"
done

SIZE="$(du -h "$OUT_FILE" | cut -f1)"
echo "Backup complete: ${OUT_FILE} (${SIZE})"
