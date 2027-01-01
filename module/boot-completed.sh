#!/system/bin/sh
# KernelSU boot-completed hook: reset boot failure counter and snapshot healthy modules.
MODDIR="${0%/*}"
BIN="$MODDIR/bin/flyksu"
STATE_DIR="/data/adb/flyksu"

[ -x "$BIN" ] || exit 0
"$BIN" --state-dir "$STATE_DIR" guard boot-ok >/dev/null 2>&1
exit 0
