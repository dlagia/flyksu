#!/system/bin/sh
# KernelSU boot-completed hook: reset boot failure counter, snapshot healthy modules,
# and run idempotent late-boot prop sync / kernel hardening if enabled.
MODDIR="${0%/*}"
BIN="$MODDIR/bin/flyksu"
STATE_DIR="/data/adb/flyksu"
CONF="$STATE_DIR/flyksu.conf"

[ -x "$BIN" ] || exit 0
"$BIN" --state-dir "$STATE_DIR" guard boot-ok >/dev/null 2>&1

if [ -f "$CONF" ] && grep -Eq '^[[:space:]]*auto_props_sync[[:space:]]*=[[:space:]]*(true|1)[[:space:]]*$' "$CONF"; then
  "$BIN" --state-dir "$STATE_DIR" props sync --apply >/dev/null 2>&1
fi

if [ -f "$CONF" ] && grep -Eq '^[[:space:]]*auto_kernel_harden[[:space:]]*=[[:space:]]*(true|1)[[:space:]]*$' "$CONF"; then
  "$BIN" --state-dir "$STATE_DIR" harden --apply >/dev/null 2>&1
fi

exit 0
