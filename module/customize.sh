#!/system/bin/sh
# FlyKSU installer hook (KernelSU / APatch / Magisk compatible)

STATE_DIR="/data/adb/flyksu"

ui_print "***************************************"
ui_print "  FlyKSU Stealth & Guard (Rust Suite)  "
ui_print "***************************************"

case "$ARCH" in
  arm64|aarch64)
    ui_print "- Architecture: $ARCH (supported)"
    ;;
  *)
    abort "! Unsupported architecture: $ARCH (requires arm64/aarch64)"
    ;;
esac

if [ -n "$KSU" ]; then
  ui_print "- KernelSU detected (ver: ${KSU_VER:-unknown}, code: ${KSU_VER_CODE:-0})"
else
  ui_print "! Non-KernelSU environment detected; continuing in compatibility mode"
fi

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/bin/flyksu" 0 0 0755
for s in post-fs-data.sh service.sh boot-completed.sh action.sh uninstall.sh; do
  [ -f "$MODPATH/$s" ] && set_perm "$MODPATH/$s" 0 0 0755
done

umask 077
mkdir -p "$STATE_DIR"
chmod 0700 "$STATE_DIR"

if [ ! -f "$STATE_DIR/guard.conf" ]; then
  cat <<'EOF' > "$STATE_DIR/guard.conf"
# FlyKSU Bootloop & AVC Guard config
max_boot_failures=3
avc_threshold=60
rescue_mode=smart
auto_disable_on_avc=false
protected_modules=flyksu
EOF
  chmod 0600 "$STATE_DIR/guard.conf"
fi

if [ ! -f "$STATE_DIR/flyksu.conf" ]; then
  cat <<'EOF' > "$STATE_DIR/flyksu.conf"
# FlyKSU runtime toggles
auto_props_sync=false
auto_kernel_harden=false
service_avc_interval=120
EOF
  chmod 0600 "$STATE_DIR/flyksu.conf"
fi

if [ ! -f "$STATE_DIR/props.conf" ]; then
  cat <<'EOF' > "$STATE_DIR/props.conf"
# Optional custom property overrides for `flyksu props sync --apply`
# Example:
# ro.boot.verifiedbootstate=green
EOF
  chmod 0600 "$STATE_DIR/props.conf"
fi

ui_print "- Installed binary: $MODPATH/bin/flyksu"
ui_print "- Persistent state: $STATE_DIR"
ui_print "- Open KernelSU WebUI or run Action button after reboot."
