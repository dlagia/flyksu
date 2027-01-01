#!/system/bin/sh
# Triggered by KernelSU Manager's Action button
MODDIR="${0%/*}"
BIN="$MODDIR/bin/flyksu"
STATE_DIR="/data/adb/flyksu"

if [ ! -x "$BIN" ]; then
  echo "! flyksu binary missing or not executable: $BIN"
  exit 1
fi

echo "=== FlyKSU Quick Status ==="
"$BIN" --state-dir "$STATE_DIR" status
echo ""
echo "=== FlyKSU Stealth Audit ==="
"$BIN" --state-dir "$STATE_DIR" audit
