#!/system/bin/sh
# Runs early at post-fs-data; must stay fast and never block boot.
MODDIR="${0%/*}"
BIN="$MODDIR/bin/flyksu"
STATE_DIR="/data/adb/flyksu"
CONF="$STATE_DIR/flyksu.conf"

[ -x "$BIN" ] || exit 0
mkdir -p "$STATE_DIR"
chmod 0700 "$STATE_DIR"

# 1. Bootloop guard counter & smart rescue trigger
"$BIN" --state-dir "$STATE_DIR" guard boot-start >/dev/null 2>&1

# 2. Optional automatic prop alignment (opt-in via flyksu.conf)
if [ -f "$CONF" ] && grep -Eq '^[[:space:]]*auto_props_sync[[:space:]]*=[[:space:]]*(true|1)[[:space:]]*$' "$CONF"; then
  "$BIN" --state-dir "$STATE_DIR" props sync --apply >/dev/null 2>&1
fi

# 3. Optional safe kernel hardening (opt-in via flyksu.conf)
if [ -f "$CONF" ] && grep -Eq '^[[:space:]]*auto_kernel_harden[[:space:]]*=[[:space:]]*(true|1)[[:space:]]*$' "$CONF"; then
  "$BIN" --state-dir "$STATE_DIR" harden --apply >/dev/null 2>&1
fi

exit 0
