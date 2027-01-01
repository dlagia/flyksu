#!/system/bin/sh
# Runs at late_start service; single-instance periodic AVC & boot-ok guard.
MODDIR="${0%/*}"
BIN="$MODDIR/bin/flyksu"
STATE_DIR="/data/adb/flyksu"
CONF="$STATE_DIR/flyksu.conf"
PID_FILE="$STATE_DIR/service.pid"

[ -x "$BIN" ] || exit 0
mkdir -p "$STATE_DIR"
chmod 0700 "$STATE_DIR"

# Prevent duplicate background service loops
if [ -f "$PID_FILE" ]; then
  OLD_PID="$(cat "$PID_FILE" 2>/dev/null)"
  if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
    exit 0
  fi
fi

(
  echo $$ > "$PID_FILE"
  chmod 0600 "$PID_FILE"

  i=0
  while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$i" -lt 120 ]; do
    sleep 2
    i=$((i + 1))
  done
  if [ "$(getprop sys.boot_completed)" = "1" ]; then
    "$BIN" --state-dir "$STATE_DIR" guard boot-ok >/dev/null 2>&1
  fi

  while [ -x "$BIN" ] && [ ! -f "$MODDIR/disable" ]; do
    INTERVAL=120
    if [ -f "$CONF" ]; then
      VAL="$(grep -E '^[[:space:]]*service_avc_interval[[:space:]]*=' "$CONF" | tail -n 1 | cut -d= -f2 | tr -dc '0-9')"
      if [ -n "$VAL" ] && [ "$VAL" -ge 30 ]; then
        INTERVAL="$VAL"
      fi
    fi
    "$BIN" --state-dir "$STATE_DIR" guard avc-check >/dev/null 2>&1
    sleep "$INTERVAL"
  done

  rm -f "$PID_FILE"
) &
