(() => {
  const BIN = "/data/adb/modules/flyksu/bin/flyksu";
  const SAFE_ID = /^[A-Za-z0-9_.-]{1,64}$/;
  const SAFE_PROP_KEY = /^[A-Za-z][A-Za-z0-9_.-]{0,95}$/;
  const SAFE_TARGET = /^[A-Za-z0-9_.:-]{1,128}$/;
  const SAFE_CSV = /^[A-Za-z0-9_., -]{0,512}$/;
  const LANG_KEY = "flyksu_lang";

  const I18N = {
    en: {
      loading: "Loading status...",
      refresh: "Refresh",
      refreshing: "Refreshing...",
      kernel_label: "Kernel",
      tab_audit: "Audit",
      tab_inspect: "Inspect",
      tab_props: "Props",
      tab_watch: "Watch",
      tab_guard: "Guard",
      tab_overlay: "Overlay",
      tab_settings: "Settings",
      diag_score: "Diagnostics Score",
      quick_fix: "Quick Fix",
      harden_now: "Harden",
      copy_json: "Copy JSON",
      save_baseline: "Save Baseline",
      diff_title: "Regression Check (vs Baseline)",
      diff_no_baseline: "No baseline saved yet. Tap Save Baseline when your device is clean to catch future leaks automatically.",
      diff_no_change: "No regressions vs saved baseline.",
      diff_baseline_label: "Baseline",
      diff_delta_label: "Change",
      diff_new_label: "+NEW",
      diff_fixed_label: "-FIXED",
      props_title: "Property Consistency",
      custom_props_title: "Custom Rules (props.conf)",
      optional_badge: "OPTIONAL",
      custom_props_note: "Optional/advanced. Leave empty if you already use Brene, SUSFS, PIF, or KeyMint modules to avoid conflicting property overrides.",
      custom_prop_key: "Property Key",
      custom_prop_val: "Value",
      add_rule: "Add / Update Rule",
      delete_rule: "Delete",
      no_custom_rules: "No custom property rules saved.",
      inspect_title: "Per-App Stealth Inspector",
      inspect_hint: "Select a running app to inspect its own mounts, maps, env, TracerPid, and SELinux domain.",
      inspect_select_label: "Running App",
      inspect_manual_label: "Or Package / PID",
      inspect_placeholder: "e.g. com.android.chrome or PID",
      inspect_run: "Inspect App",
      inspect_all: "Scan All Apps",
      inspect_scanning: "Scanning...",
      inspect_reload: "Reload Apps",
      inspect_none: "No running user apps found",
      inspect_leaked_label: "Leaked",
      inspect_clean_label: "Clean",
      inspect_batch_all_clean: "All running user apps passed 100/100.",
      inspect_detail_btn: "Detail",
      inspect_close_btn: "Close",
      integrity_title: "Module Integrity Watcher",
      integrity_hint: "Verify scripts and binaries in /data/adb/modules against saved baseline.",
      verify_modules: "Verify Modules",
      update_baseline: "Update Baseline",
      integrity_clean: "All tracked module files match the saved baseline.",
      integrity_changed: "Changes detected against baseline:",
      integrity_added: "ADDED",
      integrity_modified: "MODIFIED",
      integrity_removed: "REMOVED",
      tracked_files_label: "Tracked files",
      dry_run: "Dry-Run",
      sync_now: "Sync Now",
      watch_title: "Kernel 4.14 Mount / AVC / Tracefs",
      snapshot: "Snapshot",
      guard_title: "Bootloop & AVC Guard",
      reset_counter: "Reset Counter",
      recover_modules: "Recover Modules",
      overlay_title: "Selective Overlay & Conflicts",
      minimal_profile: "Minimal Profile",
      full_profile: "Full Profile",
      config_title: "Configuration",
      save: "Save",
      backup_card_title: "Backup & Restore",
      backup_local: "Backup Local",
      restore_local: "Restore Local",
      copy_backup: "Copy Backup",
      import_file: "Import File",
      apply_backup_text: "Restore from Text",
      backup_placeholder: "Paste backup text here to restore...",
      cfg_auto_props: "Auto Props Sync on boot",
      cfg_auto_harden: "Auto Kernel Hardening on boot",
      cfg_interval: "Service AVC Interval (sec, 30-86400)",
      cfg_max_boot: "Max Boot Failures (1-10)",
      cfg_rescue_mode: "Rescue Mode",
      cfg_avc_threshold: "AVC Spike Threshold (5-10000)",
      cfg_auto_disable_avc: "Auto-Disable on AVC Spike",
      cfg_protected: "Protected Modules (comma-separated)",
      opt_off: "Off",
      opt_on: "On",
      opt_smart: "smart (new/changed first)",
      opt_all: "all (non-protected)",
      logs_title: "Recent Logs",
      guard_log: "Guard Log",
      watch_log: "Watch Log",
      select_log: "Select a log source...",
      hint_label: "Hint",
      current_label: "current",
      expected_label: "expected",
      props_all_ok: "All checked partition & security properties are consistent.",
      tracepoints_title: "4.14 Tracepoints",
      no_avc: "No recent AVC denials detected in kernel log buffer.",
      protection_state: "Protection State",
      guard_boot_label: "boot",
      guard_wave_label: "wave",
      guard_mode_label: "mode",
      guard_rescues_label: "rescues",
      last_avc_label: "Last AVC",
      delta_label: "delta",
      total_label: "total",
      threshold_label: "threshold",
      protected_label: "Protected modules",
      rescue_disabled_label: "Rescue-disabled",
      none: "none",
      mount_conflict: "Mount Conflict",
      overlap: "OVERLAP",
      enable_mount: "Enable Mount",
      skip_mount: "Skip Mount",
      files_unit: "file(s)",
      modules_unit: "module(s)",
      conflicts_unit: "conflict(s)",
      issues_unit: "issue(s)",
      mismatches_unit: "mismatch(es)",
      scanned_label: "Scanned",
      high_label: "HIGH",
      missing: "missing",
      mounts_label: "Mounts",
      no_log_entries: "No entries yet in",
      webui_hint: "Run inside KernelSU Manager WebUI",
      bridge_missing: "KernelSU WebUI bridge (window.ksu.exec) not available",
      toast_copied: "Audit JSON copied",
      toast_clipboard_err: "Clipboard unavailable in this WebView",
      toast_synced: "Synced",
      toast_updated_mod: "Updated. Reboot to apply mounts.",
      toast_invalid_protected: "Invalid characters in protected modules",
      toast_saved: "Settings saved",
      toast_reset_ok: "Boot counter reset",
      toast_recovered: "Recovered",
      toast_minimal_applied: "Minimal profile applied (reboot required)",
      toast_full_applied: "Full profile applied (reboot required)",
      toast_refreshed: "Refreshed",
      toast_snapshot_ok: "Snapshot updated",
      toast_preview_ok: "Dry-run updated",
      toast_hardened: "Hardening applied",
      toast_harden_ok: "Already hardened",
      toast_quick_fix_applied: "Quick Fix applied",
      toast_quick_fix_clean: "Already optimal (nothing to fix)",
      toast_backup_ok: "Backup saved to /data/adb/flyksu/backup.conf (0600)",
      toast_backup_copied: "Backup copied to clipboard",
      toast_restore_ok: "Config restored",
      toast_backup_empty: "Paste backup text first",
      toast_backup_too_large: "Backup file exceeds 64 KB limit",
      toast_rule_saved: "Custom rule saved",
      toast_rule_deleted: "Custom rule deleted",
      toast_invalid_prop_key: "Invalid property key format",
      toast_inspect_need_target: "Select or enter a running app/PID",
      toast_batch_done: "Batch scan finished",
      toast_audit_baseline_saved: "Audit baseline saved",
      toast_inspect_baseline_saved: "App scan baseline saved",
      toast_baseline_updated: "Module integrity baseline updated",
      toast_verify_done: "Integrity check finished",
      // Severity & state badges
      sev_PASS: "PASS",
      sev_LOW: "LOW",
      sev_MEDIUM: "MEDIUM",
      sev_HIGH: "HIGH",
      sev_CRITICAL: "CRITICAL",
      sev_INFO: "INFO",
      state_active: "ACTIVE",
      state_skip_mount: "SKIP MOUNT",
      state_no_mount: "NO MOUNT",
      state_disabled: "DISABLED",
      // Categories & prop groups
      cat_kernel: "kernel",
      cat_mounts: "mounts",
      cat_selinux: "selinux",
      cat_filesystem: "filesystem",
      cat_environment: "environment",
      cat_props: "props",
      grp_fingerprint: "fingerprint",
      grp_model: "model",
      grp_brand: "brand",
      grp_device: "device",
      grp_manufacturer: "manufacturer",
      grp_security_patch: "security patch",
      grp_security: "security",
      grp_custom: "custom",
      // Audit finding titles & hints
      audit_title_susfs_detected: "SUSFS kernel layer detected",
      audit_hint_susfs_detected: "Kernel-level SUSFS assists hiding mounts/maps from non-root apps.",
      audit_title_mounts_clean: "Mount table looks clean",
      audit_hint_mounts_clean: "Keep KSU umount-by-default enabled for non-root apps.",
      audit_title_mounts_exposed_susfs: "{n} mount overlay entries observed",
      audit_hint_mounts_exposed_susfs: "Visible in root namespace; verify SUSFS mount-hide covers non-root apps and minimize overlays in the Overlay tab.",
      audit_title_mounts_exposed: "{n} mount overlay entries observed",
      audit_hint_mounts_exposed: "Inspect active modules in the Overlay tab and enable skip_mount where unneeded.",
      audit_title_mounts_unreadable: "Unable to inspect /proc/mounts",
      audit_hint_mounts_unreadable: "Run as root via KernelSU WebUI or root shell.",
      audit_title_selinux_enforcing: "SELinux is Enforcing",
      audit_hint_selinux_enforcing: "Maintain Enforcing mode; avoid global setenforce 0.",
      audit_title_selinux_permissive: "SELinux is Permissive",
      audit_hint_selinux_permissive: "Switch SELinux back to Enforcing and fix module sepolicy rules instead.",
      audit_title_selinux_hidden: "SELinux enforce node restricted",
      audit_hint_selinux_hidden: "Expected for unprivileged processes; run as root for full check.",
      audit_title_fs_su_clean: "No standard su/root path traces found",
      audit_hint_fs_su_clean: "Keep KSU allowlist minimal.",
      audit_title_fs_su_ksu_virtual: "Only KernelSU virtual /system/bin/su visible in root context",
      audit_hint_fs_su_ksu_virtual: "Keep KSU allowlist minimal so only trusted apps receive root.",
      audit_title_fs_su_exposed: "{n} visible root path trace(s)",
      audit_hint_fs_su_exposed: "Remove stray binaries in /data/local/tmp and avoid legacy su symlinks.",
      audit_title_data_adb_world: "/data/adb is world-accessible",
      audit_hint_data_adb_world: "Restrict /data/adb permissions to chmod 0700.",
      audit_title_data_adb_perms: "/data/adb permissions restricted",
      audit_hint_data_adb_perms: "Mode 0700 prevents unprivileged traversal.",
      audit_title_env_clean: "Environment variables clean",
      audit_hint_env_clean: "Avoid exporting LD_PRELOAD or /data/adb in global init scripts.",
      audit_title_env_ksu_root: "Root shell environment markers normal for KSU shell",
      audit_hint_env_ksu_root: "Expected inside root shell; no LD_PRELOAD detected.",
      audit_title_env_leaked: "{n} environment marker(s) present",
      audit_hint_env_leaked: "Avoid exporting LD_PRELOAD or /data/adb in global init scripts.",
      audit_title_props_security_ok: "Core security/boot properties look consistent",
      audit_hint_props_security_ok: "Check the Props tab for full cross-partition details.",
      audit_title_props_security_mismatch: "{n} boot/security prop anomaly(ies)",
      audit_hint_props_security_mismatch: "Open the Props tab and tap Sync Now to align security properties.",
      audit_title_props_fp_clean: "Partition fingerprints free of recovery/debug tags",
      audit_hint_props_fp_clean: "Keep bootimage and system fingerprints aligned to release-keys.",
      audit_title_props_fp_leaked: "{n} partition fingerprint(s) expose recovery/debug tags",
      audit_hint_props_fp_leaked: "Open the Props tab and tap Sync Now (safe mode) to align leaked fingerprints without touching stock OEM props.",
      audit_title_adb_active: "USB Debugging (adbd) is active",
      audit_hint_adb_active: "Disable USB Debugging in Developer Options when not actively debugging.",
      audit_title_adb_inactive: "USB Debugging (adbd) is off",
      audit_hint_adb_inactive: "Keep USB Debugging disabled during daily use.",
      audit_title_cmdline_restricted: "/proc/cmdline is restricted from non-root apps",
      audit_hint_cmdline_restricted: "Non-root apps cannot read /proc/cmdline directly.",
      audit_title_cmdline_unlocked_susfs: "Bootloader state visible to root in /proc/cmdline",
      audit_hint_cmdline_unlocked_susfs: "Verify SUSFS cmdline spoof masks verifiedbootstate for non-root apps.",
      audit_title_cmdline_unlocked: "Bootloader/verifiedboot state visible in /proc/cmdline",
      audit_hint_cmdline_unlocked: "Restrict /proc/cmdline permissions or spoof via SUSFS/KSU patch.",
      audit_title_bootconfig_restricted: "/proc/bootconfig is restricted from non-root apps",
      audit_hint_bootconfig_restricted: "Non-root apps cannot read /proc/bootconfig directly.",
      audit_title_bootconfig_unlocked_susfs: "Bootloader state visible to root in /proc/bootconfig",
      audit_hint_bootconfig_unlocked_susfs: "Verify SUSFS bootconfig spoof masks verifiedbootstate for non-root apps.",
      audit_title_bootconfig_unlocked: "Bootloader/verifiedboot state visible in /proc/bootconfig",
      audit_hint_bootconfig_unlocked: "Restrict /proc/bootconfig permissions or spoof via SUSFS/KSU patch.",
      audit_title_kptr_exposed: "kernel.kptr_restrict is 0",
      audit_hint_kptr_exposed: "Set kernel.kptr_restrict=2 for stronger kernel surface hygiene.",
      audit_title_dmesg_restricted: "kernel.dmesg_restrict is enabled",
      audit_hint_dmesg_restricted: "Unprivileged apps cannot read kernel ring buffer logs.",
      audit_title_dmesg_unrestricted: "kernel.dmesg_restrict is 0",
      audit_hint_dmesg_unrestricted: "Set kernel.dmesg_restrict=1 to block unprivileged dmesg reads.",
      audit_title_tracefs_active: "Kernel tracefs recording is active",
      audit_hint_tracefs_active: "Disable tracing_on=0 when not debugging to avoid trace leaks and battery drain.",
      audit_title_tmp_artifacts_clean: "/data/local/tmp free of stray root/debug binaries",
      audit_hint_tmp_artifacts_clean: "Keep /data/local/tmp clean after debugging.",
      audit_title_tmp_artifacts_found: "{n} stray root/debug artifact(s) in /data/local/tmp",
      audit_hint_tmp_artifacts_found: "Remove leftover binaries from /data/local/tmp when no longer needed.",
      audit_title_zygisk_single: "Single Zygisk implementation active",
      audit_hint_zygisk_single: "Keep only one Zygisk implementation enabled and restrict LSPosed scope.",
      audit_title_zygisk_conflict: "{n} Zygisk implementations active simultaneously",
      audit_hint_zygisk_conflict: "Disable duplicate Zygisk modules so only one implementation runs at a time.",
      audit_title_pif_single: "Single Play Integrity module active",
      audit_hint_pif_single: "Keep only one Play Integrity module active to avoid conflicting hooks/props.",
      audit_title_pif_conflict: "{n} Play Integrity modules active simultaneously",
      audit_hint_pif_conflict: "Disable duplicate Play Integrity modules so only one implementation runs at a time.",
      audit_title_unpriv_probe_clean: "Empirical non-root probe (uid=65534) verified clean",
      audit_hint_unpriv_probe_clean: "Confirmed directly from an unprivileged process with capabilities dropped.",
      audit_title_unpriv_probe_leaked: "{n} leak(s) visible to unprivileged probe (uid=65534)",
      audit_hint_unpriv_probe_leaked: "Tap Harden and verify KernelSU/SUSFS hiding for unprivileged UIDs.",
      // Per-app inspect findings
      audit_title_app_mounts_clean: "App mount namespace is clean",
      audit_hint_app_mounts_clean: "KSU umount / SUSFS mount hiding is effective for this process.",
      audit_title_app_mounts_leaked: "{n} root/module mount(s) visible to app",
      audit_hint_app_mounts_leaked: "Enable KSU Unmount by default for this app and verify SUSFS mount-hide.",
      audit_title_app_mounts_unreadable: "Unable to read app mountinfo",
      audit_hint_app_mounts_unreadable: "Run as root via KernelSU or ensure the target app is still running.",
      audit_title_app_maps_clean: "App memory maps free of root/hook traces",
      audit_hint_app_maps_clean: "Keep module scopes restricted away from sensitive apps.",
      audit_title_app_maps_leaked: "{n} suspicious memory map entry(ies) visible",
      audit_hint_app_maps_leaked: "Inspect the listed path(s), remove unintended module/hook injection, and check denylist/SUSFS.",
      audit_title_app_maps_lsposed: "{n} LSPosed/Xposed map entry(ies) visible",
      audit_hint_app_maps_lsposed: "Uncheck this app in LSPosed module scope unless you intentionally hook it.",
      audit_title_app_maps_zygisk_mod: "{n} Zygisk module library(ies) loaded in process",
      audit_hint_app_maps_zygisk_mod: "Loaded by a Zygisk module (not LSPosed). Normal if intentional (e.g. Play Integrity/KeyMint); otherwise add app to denylist/umount or disable that module.",
      audit_title_app_maps_frida: "{n} Frida/instrumentation map entry(ies) visible",
      audit_hint_app_maps_frida: "Stop active Frida server/gadget sessions attached to this app.",
      audit_title_app_env_clean: "App environment variables clean",
      audit_hint_app_env_clean: "Environment isolation is clean.",
      audit_title_app_env_leaked: "{n} root/injection env marker(s) in app",
      audit_hint_app_env_leaked: "Remove global LD_PRELOAD or /data/adb PATH exports.",
      audit_title_app_tracer_clean: "No ptrace debugger attached to app",
      audit_hint_app_tracer_clean: "Process is not being traced.",
      audit_title_app_tracer_attached: "Debugger/ptrace attached to app",
      audit_hint_app_tracer_attached: "Stop active debugging/strace/frida sessions on this app.",
      audit_title_app_ctx_ok: "App running in normal non-root SELinux context",
      audit_hint_app_ctx_ok: "Expected non-root app domain.",
      audit_title_app_ctx_root: "App is running in a root SELinux domain",
      audit_hint_app_ctx_root: "Revoke root access for this app in KernelSU Manager if not required.",
      // Props mismatch reasons
      prop_reason_fp_leaked: "Partition fingerprint exposes custom recovery/debug tags (safe to sync).",
      prop_reason_fp_oem_diff: "OEM partition fingerprint differs from ro.build.fingerprint (optional; kept untouched in safe sync).",
      prop_reason_oem_identity_diff: "OEM partition identity differs from primary ro.product.* (optional; kept untouched in safe sync).",
      prop_reason_vendor_patch_diff: "Vendor security patch differs from system security patch.",
      prop_reason_sec_build_type: "Build type should be user.",
      prop_reason_sec_build_tags: "Build tags should be release-keys.",
      prop_reason_sec_debuggable: "Debuggable flag should be 0.",
      prop_reason_sec_secure: "Secure flag should be 1.",
      prop_reason_sec_verifiedboot: "Verified boot state should be green.",
      prop_reason_sec_flash_locked: "Bootloader flash lock state should be 1.",
      prop_reason_sec_vbmeta_state: "vbmeta device_state should be locked.",
      prop_reason_sec_warranty_bit: "Warranty bit should be 0.",
      prop_reason_sec_oem_unlock: "OEM unlock flag should be 0.",
      prop_reason_custom_rule: "Custom rule from props.conf.",
    },
    id: {
      loading: "Memuat status...",
      refresh: "Muat Ulang",
      refreshing: "Memuat...",
      kernel_label: "Kernel",
      tab_audit: "Audit",
      tab_inspect: "Inspeksi",
      tab_props: "Properti",
      tab_watch: "Pantau",
      tab_guard: "Guard",
      tab_overlay: "Overlay",
      tab_settings: "Pengaturan",
      diag_score: "Skor Diagnostik",
      quick_fix: "Perbaiki Cepat",
      harden_now: "Hardening",
      copy_json: "Salin JSON",
      save_baseline: "Simpan Baseline",
      diff_title: "Perbandingan Baseline (Sebelum vs Sesudah)",
      diff_no_baseline: "Belum ada baseline. Tekan Simpan Baseline saat kondisi bersih agar perubahan atau kebocoran baru langsung terdeteksi otomatis.",
      diff_no_change: "Tidak ada penurunan dibanding baseline tersimpan.",
      diff_baseline_label: "Baseline",
      diff_delta_label: "Selisih",
      diff_new_label: "+BARU",
      diff_fixed_label: "-BERES",
      props_title: "Konsistensi Properti",
      custom_props_title: "Aturan Kustom (props.conf)",
      optional_badge: "OPSIONAL",
      custom_props_note: "Opsional/lanjutan. Biarkan kosong jika sudah memakai modul Brene, SUSFS, PIF, atau KeyMint agar tidak saling timpa.",
      custom_prop_key: "Kunci Properti",
      custom_prop_val: "Nilai",
      add_rule: "Tambah / Simpan Aturan",
      delete_rule: "Hapus",
      no_custom_rules: "Belum ada aturan properti kustom.",
      inspect_title: "Inspeksi Stealth per Aplikasi",
      inspect_hint: "Pilih aplikasi yang berjalan untuk cek mount, maps, env, TracerPid, dan konteks SELinux dari sudut pandang app tersebut.",
      inspect_select_label: "Aplikasi Berjalan",
      inspect_manual_label: "Atau Nama Paket / PID",
      inspect_placeholder: "misal com.android.chrome atau PID",
      inspect_run: "Inspeksi App",
      inspect_all: "Pindai Semua",
      inspect_scanning: "Memindai...",
      inspect_reload: "Muat Daftar App",
      inspect_none: "Tidak ada aplikasi user yang sedang berjalan",
      inspect_leaked_label: "Bocor",
      inspect_clean_label: "Bersih",
      inspect_batch_all_clean: "Semua aplikasi user yang berjalan lolos 100/100.",
      inspect_detail_btn: "Detail",
      inspect_close_btn: "Tutup",
      integrity_title: "Pemantau Integritas Modul",
      integrity_hint: "Bandingkan skrip & binary di /data/adb/modules terhadap baseline tersimpan.",
      verify_modules: "Cek Integritas",
      update_baseline: "Perbarui Baseline",
      integrity_clean: "Seluruh berkas modul sesuai dengan baseline tersimpan.",
      integrity_changed: "Terdeteksi perubahan dibanding baseline:",
      integrity_added: "BARU",
      integrity_modified: "BERUBAH",
      integrity_removed: "DIHAPUS",
      tracked_files_label: "Berkas dipantau",
      dry_run: "Simulasi",
      sync_now: "Sinkronkan",
      watch_title: "Monitor Mount / AVC / Tracefs 4.14",
      snapshot: "Ambil Snapshot",
      guard_title: "Proteksi Bootloop & AVC",
      reset_counter: "Reset Counter",
      recover_modules: "Pulihkan Modul",
      overlay_title: "Overlay Selektif & Konflik",
      minimal_profile: "Profil Minimal",
      full_profile: "Profil Penuh",
      config_title: "Konfigurasi",
      save: "Simpan",
      backup_card_title: "Backup & Pemulihan",
      backup_local: "Backup Lokal",
      restore_local: "Pulihkan Lokal",
      copy_backup: "Salin Backup",
      import_file: "Import File",
      apply_backup_text: "Pulihkan dari Teks",
      backup_placeholder: "Tempel teks backup di sini untuk memulihkan...",
      cfg_auto_props: "Sinkron Properti Otomatis saat Boot",
      cfg_auto_harden: "Hardening Kernel Otomatis saat Boot",
      cfg_interval: "Interval Cek AVC Servis (dtk, 30-86400)",
      cfg_max_boot: "Batas Gagal Boot (1-10)",
      cfg_rescue_mode: "Mode Penyelamatan",
      cfg_avc_threshold: "Ambang Lonjakan AVC (5-10000)",
      cfg_auto_disable_avc: "Nonaktifkan Otomatis saat Lonjakan AVC",
      cfg_protected: "Modul Terlindungi (pisah koma)",
      opt_off: "Nonaktif",
      opt_on: "Aktif",
      opt_smart: "smart (modul baru/berubah dulu)",
      opt_all: "all (semua modul non-terlindungi)",
      logs_title: "Log Terbaru",
      guard_log: "Log Guard",
      watch_log: "Log Pantau",
      select_log: "Pilih sumber log...",
      hint_label: "Saran",
      current_label: "saat ini",
      expected_label: "diharapkan",
      props_all_ok: "Semua properti partisi & keamanan yang diperiksa sudah konsisten.",
      tracepoints_title: "Tracepoint 4.14",
      no_avc: "Tidak ada AVC denied terbaru pada buffer log kernel.",
      protection_state: "Status Proteksi",
      guard_boot_label: "boot",
      guard_wave_label: "tahap",
      guard_mode_label: "mode",
      guard_rescues_label: "penyelamatan",
      last_avc_label: "AVC terakhir",
      delta_label: "delta",
      total_label: "total",
      threshold_label: "ambang",
      protected_label: "Modul terlindungi",
      rescue_disabled_label: "Dinonaktifkan oleh Rescue",
      none: "tidak ada",
      mount_conflict: "Konflik Mount",
      overlap: "BENTROK",
      enable_mount: "Aktifkan Mount",
      skip_mount: "Lewati Mount",
      files_unit: "berkas",
      modules_unit: "modul",
      conflicts_unit: "konflik",
      issues_unit: "temuan",
      mismatches_unit: "perbedaan",
      scanned_label: "Dipindai",
      high_label: "TINGGI",
      missing: "tidak ditemukan",
      mounts_label: "Mount",
      no_log_entries: "Belum ada catatan pada",
      webui_hint: "Jalankan di dalam KernelSU Manager WebUI",
      bridge_missing: "Bridge KernelSU WebUI (window.ksu.exec) tidak tersedia",
      toast_copied: "JSON Audit disalin",
      toast_clipboard_err: "Clipboard tidak tersedia di WebView ini",
      toast_synced: "Tersinkron",
      toast_updated_mod: "Diperbarui. Reboot untuk menerapkan mount.",
      toast_invalid_protected: "Karakter tidak valid pada daftar modul terlindungi",
      toast_saved: "Pengaturan tersimpan",
      toast_reset_ok: "Counter boot direset",
      toast_recovered: "Dipulihkan",
      toast_minimal_applied: "Profil minimal diterapkan (perlu reboot)",
      toast_full_applied: "Profil penuh diterapkan (perlu reboot)",
      toast_refreshed: "Data diperbarui",
      toast_snapshot_ok: "Snapshot diperbarui",
      toast_preview_ok: "Simulasi diperbarui",
      toast_hardened: "Hardening diterapkan",
      toast_harden_ok: "Sudah ter-hardening",
      toast_quick_fix_applied: "Perbaikan cepat diterapkan",
      toast_quick_fix_clean: "Sudah optimal (tidak ada yang perlu diperbaiki)",
      toast_backup_ok: "Backup disimpan privat di /data/adb/flyksu/backup.conf (0600)",
      toast_backup_copied: "Teks backup disalin ke clipboard",
      toast_restore_ok: "Konfigurasi dipulihkan",
      toast_backup_empty: "Tempel teks backup terlebih dahulu",
      toast_backup_too_large: "Ukuran file backup melebihi batas 64 KB",
      toast_rule_saved: "Aturan kustom tersimpan",
      toast_rule_deleted: "Aturan kustom dihapus",
      toast_invalid_prop_key: "Format kunci properti tidak valid",
      toast_inspect_need_target: "Pilih atau isi paket/PID aplikasi",
      toast_batch_done: "Pemindaian massal selesai",
      toast_audit_baseline_saved: "Baseline audit tersimpan",
      toast_inspect_baseline_saved: "Baseline pindai aplikasi tersimpan",
      toast_baseline_updated: "Baseline integritas modul diperbarui",
      toast_verify_done: "Pemeriksaan integritas selesai",
      // Severity & state badges
      sev_PASS: "AMAN",
      sev_LOW: "RENDAH",
      sev_MEDIUM: "SEDANG",
      sev_HIGH: "TINGGI",
      sev_CRITICAL: "KRITIS",
      sev_INFO: "INFO",
      state_active: "AKTIF",
      state_skip_mount: "LEWATI MOUNT",
      state_no_mount: "TANPA MOUNT",
      state_disabled: "NONAKTIF",
      // Categories & prop groups
      cat_kernel: "kernel",
      cat_mounts: "mount",
      cat_selinux: "selinux",
      cat_filesystem: "sistem berkas",
      cat_environment: "environment",
      cat_props: "properti",
      grp_fingerprint: "fingerprint",
      grp_model: "model",
      grp_brand: "merek",
      grp_device: "perangkat",
      grp_manufacturer: "pabrikan",
      grp_security_patch: "patch keamanan",
      grp_security: "keamanan",
      grp_custom: "kustom",
      // Audit finding titles & hints
      audit_title_susfs_detected: "Layer kernel SUSFS terdeteksi",
      audit_hint_susfs_detected: "SUSFS di level kernel membantu menyembunyikan mount dan maps dari aplikasi non-root.",
      audit_title_mounts_clean: "Tabel mount terlihat bersih",
      audit_hint_mounts_clean: "Pertahankan umount default KernelSU tetap aktif untuk aplikasi non-root.",
      audit_title_mounts_exposed_susfs: "{n} entri mount overlay teramati",
      audit_hint_mounts_exposed_susfs: "Terlihat di namespace root; pastikan SUSFS mount-hide mencakup aplikasi non-root dan kurangi overlay di tab Overlay.",
      audit_title_mounts_exposed: "{n} entri mount overlay teramati",
      audit_hint_mounts_exposed: "Periksa modul aktif di tab Overlay dan aktifkan skip_mount bila tidak diperlukan.",
      audit_title_mounts_unreadable: "Gagal memeriksa /proc/mounts",
      audit_hint_mounts_unreadable: "Jalankan sebagai root melalui KernelSU WebUI atau root shell.",
      audit_title_selinux_enforcing: "SELinux dalam mode Enforcing",
      audit_hint_selinux_enforcing: "Pertahankan mode Enforcing; hindari setenforce 0 secara global.",
      audit_title_selinux_permissive: "SELinux dalam mode Permissive",
      audit_hint_selinux_permissive: "Kembalikan SELinux ke Enforcing dan perbaiki aturan sepolicy modul terkait.",
      audit_title_selinux_hidden: "Node status SELinux dibatasi",
      audit_hint_selinux_hidden: "Wajar untuk proses non-root; jalankan sebagai root untuk pemeriksaan penuh.",
      audit_title_fs_su_clean: "Tidak ada jejak path su/root standar ditemukan",
      audit_hint_fs_su_clean: "Jaga daftar izin root KernelSU tetap minimal.",
      audit_title_fs_su_ksu_virtual: "Hanya /system/bin/su virtual KSU di konteks root",
      audit_hint_fs_su_ksu_virtual: "Jaga daftar izin root KernelSU tetap minimal agar hanya aplikasi tepercaya yang mendapat akses root.",
      audit_title_fs_su_exposed: "{n} jejak path root terlihat",
      audit_hint_fs_su_exposed: "Hapus binary sisa di /data/local/tmp dan hindari symlink su lama.",
      audit_title_data_adb_world: "Izin /data/adb terbuka untuk semua pengguna",
      audit_hint_data_adb_world: "Batasi izin /data/adb menjadi chmod 0700.",
      audit_title_data_adb_perms: "Izin /data/adb sudah terbatas",
      audit_hint_data_adb_perms: "Mode 0700 mencegah aplikasi tanpa hak akses membaca direktori ini.",
      audit_title_env_clean: "Variabel environment bersih",
      audit_hint_env_clean: "Hindari mengekspor LD_PRELOAD atau /data/adb pada skrip init global.",
      audit_title_env_ksu_root: "Environment root shell KernelSU normal",
      audit_hint_env_ksu_root: "Normal di dalam root shell; tidak ada LD_PRELOAD terdeteksi.",
      audit_title_env_leaked: "{n} penanda environment terdeteksi",
      audit_hint_env_leaked: "Hindari mengekspor LD_PRELOAD atau /data/adb pada skrip init global.",
      audit_title_props_security_ok: "Properti keamanan/boot inti sudah konsisten",
      audit_hint_props_security_ok: "Buka tab Properti untuk melihat rincian lintas partisi.",
      audit_title_props_security_mismatch: "{n} anomali properti boot/keamanan",
      audit_hint_props_security_mismatch: "Buka tab Properti lalu tekan Sinkronkan untuk menyelaraskan properti keamanan.",
      audit_title_props_fp_clean: "Fingerprint partisi bebas dari tag recovery/debug",
      audit_hint_props_fp_clean: "Pertahankan fingerprint bootimage dan sistem tetap bertipe release-keys.",
      audit_title_props_fp_leaked: "{n} fingerprint partisi mengekspos tag recovery/debug",
      audit_hint_props_fp_leaked: "Buka tab Properti lalu tekan Sinkronkan (mode aman) untuk memperbaiki fingerprint yang bocor tanpa mengubah properti bawaan OEM.",
      audit_title_adb_active: "USB Debugging (adbd) sedang aktif",
      audit_hint_adb_active: "Nonaktifkan USB Debugging di Opsi Pengembang jika sedang tidak dipakai debugging.",
      audit_title_adb_inactive: "USB Debugging (adbd) nonaktif",
      audit_hint_adb_inactive: "Pertahankan USB Debugging nonaktif saat pemakaian harian.",
      audit_title_cmdline_restricted: "/proc/cmdline dibatasi dari aplikasi non-root",
      audit_hint_cmdline_restricted: "Aplikasi non-root tidak dapat membaca /proc/cmdline secara langsung.",
      audit_title_cmdline_unlocked_susfs: "Status bootloader terlihat oleh root di /proc/cmdline",
      audit_hint_cmdline_unlocked_susfs: "Pastikan spoof cmdline SUSFS menyamarkan verifiedbootstate untuk aplikasi non-root.",
      audit_title_cmdline_unlocked: "Status bootloader/verifiedboot terlihat di /proc/cmdline",
      audit_hint_cmdline_unlocked: "Batasi izin /proc/cmdline atau samarkan dengan patch SUSFS/KernelSU.",
      audit_title_bootconfig_restricted: "/proc/bootconfig dibatasi dari aplikasi non-root",
      audit_hint_bootconfig_restricted: "Aplikasi non-root tidak dapat membaca /proc/bootconfig secara langsung.",
      audit_title_bootconfig_unlocked_susfs: "Status bootloader terlihat oleh root di /proc/bootconfig",
      audit_hint_bootconfig_unlocked_susfs: "Pastikan spoof bootconfig SUSFS menyamarkan verifiedbootstate untuk aplikasi non-root.",
      audit_title_bootconfig_unlocked: "Status bootloader/verifiedboot terlihat di /proc/bootconfig",
      audit_hint_bootconfig_unlocked: "Batasi izin /proc/bootconfig atau samarkan dengan patch SUSFS/KernelSU.",
      audit_title_kptr_exposed: "kernel.kptr_restrict bernilai 0",
      audit_hint_kptr_exposed: "Atur kernel.kptr_restrict=2 untuk keamanan alamat simbol kernel yang lebih baik.",
      audit_title_dmesg_restricted: "kernel.dmesg_restrict aktif",
      audit_hint_dmesg_restricted: "Aplikasi non-root tidak dapat membaca log ring buffer kernel.",
      audit_title_dmesg_unrestricted: "kernel.dmesg_restrict bernilai 0",
      audit_hint_dmesg_unrestricted: "Atur kernel.dmesg_restrict=1 untuk mencegah aplikasi non-root membaca dmesg.",
      audit_title_tracefs_active: "Perekaman tracefs kernel sedang aktif",
      audit_hint_tracefs_active: "Nonaktifkan tracing_on=0 saat tidak debugging agar tidak bocor dan hemat baterai.",
      audit_title_tmp_artifacts_clean: "/data/local/tmp bersih dari sisa binary root/debug",
      audit_hint_tmp_artifacts_clean: "Jaga /data/local/tmp tetap bersih setelah debugging.",
      audit_title_tmp_artifacts_found: "{n} sisa artefak root/debug di /data/local/tmp",
      audit_hint_tmp_artifacts_found: "Hapus sisa binary di /data/local/tmp jika sudah tidak digunakan.",
      audit_title_zygisk_single: "Hanya 1 implementasi Zygisk aktif",
      audit_hint_zygisk_single: "Pertahankan hanya 1 modul Zygisk aktif dan batasi scope LSPosed.",
      audit_title_zygisk_conflict: "{n} implementasi Zygisk aktif bersamaan",
      audit_hint_zygisk_conflict: "Nonaktifkan modul Zygisk ganda agar hanya 1 implementasi yang berjalan.",
      audit_title_pif_single: "Hanya 1 modul Play Integrity aktif",
      audit_hint_pif_single: "Pertahankan hanya 1 modul Play Integrity aktif agar hook/properti tidak bentrok.",
      audit_title_pif_conflict: "{n} modul Play Integrity aktif bersamaan",
      audit_hint_pif_conflict: "Nonaktifkan modul Play Integrity ganda agar hanya 1 implementasi yang berjalan.",
      audit_title_unpriv_probe_clean: "Uji empiris non-root (uid=65534) terbukti bersih",
      audit_hint_unpriv_probe_clean: "Dikonfirmasi langsung dari proses non-root tanpa hak akses khusus.",
      audit_title_unpriv_probe_leaked: "{n} kebocoran terlihat oleh uji non-root (uid=65534)",
      audit_hint_unpriv_probe_leaked: "Tekan Hardening dan pastikan penyembunyian KernelSU/SUSFS aktif untuk UID non-root.",
      // Per-app inspect findings
      audit_title_app_mounts_clean: "Mount namespace aplikasi bersih",
      audit_hint_app_mounts_clean: "KSU umount / SUSFS mount-hide bekerja efektif pada proses ini.",
      audit_title_app_mounts_leaked: "{n} mount root/modul terlihat oleh aplikasi",
      audit_hint_app_mounts_leaked: "Aktifkan Unmount default KSU untuk app ini dan cek SUSFS mount-hide.",
      audit_title_app_mounts_unreadable: "Gagal membaca mountinfo aplikasi",
      audit_hint_app_mounts_unreadable: "Pastikan dijalankan sebagai root lewat KernelSU dan aplikasi target masih berjalan.",
      audit_title_app_maps_clean: "Memory maps aplikasi bebas jejak root/hook",
      audit_hint_app_maps_clean: "Pertahankan scope modul tetap dibatasi dari aplikasi sensitif.",
      audit_title_app_maps_leaked: "{n} entri memory maps mencurigakan terlihat",
      audit_hint_app_maps_leaked: "Periksa jalur berkas yang tampil, hentikan injeksi modul yang tidak diinginkan, dan cek denylist/SUSFS.",
      audit_title_app_maps_lsposed: "{n} entri memory maps LSPosed/Xposed terlihat",
      audit_hint_app_maps_lsposed: "Hapus centang aplikasi ini di scope modul LSPosed jika memang tidak sengaja di-hook.",
      audit_title_app_maps_zygisk_mod: "{n} library modul Zygisk termuat di proses",
      audit_hint_app_maps_zygisk_mod: "Dimuat oleh modul Zygisk (bukan LSPosed). Wajar jika disengaja (misal Play Integrity/KeyMint); jika tidak, masukkan app ke denylist/umount atau nonaktifkan modul terkait.",
      audit_title_app_maps_frida: "{n} entri memory maps Frida/instrumentasi terlihat",
      audit_hint_app_maps_frida: "Hentikan sesi Frida server/gadget yang sedang menempel pada aplikasi ini.",
      audit_title_app_env_clean: "Variabel environment aplikasi bersih",
      audit_hint_app_env_clean: "Isolasi environment sudah bersih.",
      audit_title_app_env_leaked: "{n} penanda env root/injeksi di aplikasi",
      audit_hint_app_env_leaked: "Hapus ekspor global LD_PRELOAD atau PATH /data/adb.",
      audit_title_app_tracer_clean: "Tidak ada debugger ptrace terpasang",
      audit_hint_app_tracer_clean: "Proses tidak sedang ditelusuri.",
      audit_title_app_tracer_attached: "Debugger/ptrace terpasang pada aplikasi",
      audit_hint_app_tracer_attached: "Hentikan sesi debugging/strace/frida yang aktif pada aplikasi ini.",
      audit_title_app_ctx_ok: "Aplikasi berjalan di konteks SELinux non-root normal",
      audit_hint_app_ctx_ok: "Domain SELinux aplikasi sesuai standar.",
      audit_title_app_ctx_root: "Aplikasi berjalan di domain SELinux root",
      audit_hint_app_ctx_root: "Cabut izin root aplikasi ini di KernelSU Manager jika tidak diperlukan.",
      // Props mismatch reasons
      prop_reason_fp_leaked: "Fingerprint partisi mengekspos tag recovery/debug (aman untuk disinkronkan).",
      prop_reason_fp_oem_diff: "Fingerprint partisi bawaan OEM berbeda dari ro.build.fingerprint (opsional; tidak diubah pada sinkronisasi aman).",
      prop_reason_oem_identity_diff: "Identitas partisi bawaan OEM berbeda dari ro.product.* utama (opsional; tidak diubah pada sinkronisasi aman).",
      prop_reason_vendor_patch_diff: "Tanggal patch keamanan vendor berbeda dari patch keamanan sistem.",
      prop_reason_sec_build_type: "Tipe build seharusnya user.",
      prop_reason_sec_build_tags: "Tag build seharusnya release-keys.",
      prop_reason_sec_debuggable: "Flag debuggable seharusnya 0.",
      prop_reason_sec_secure: "Flag secure seharusnya 1.",
      prop_reason_sec_verifiedboot: "Status verified boot seharusnya green.",
      prop_reason_sec_flash_locked: "Status kunci bootloader seharusnya 1.",
      prop_reason_sec_vbmeta_state: "Status vbmeta device_state seharusnya locked.",
      prop_reason_sec_warranty_bit: "Warranty bit seharusnya 0.",
      prop_reason_sec_oem_unlock: "Flag OEM unlock seharusnya 0.",
      prop_reason_custom_rule: "Aturan kustom dari props.conf.",
    },
    zh: {
      loading: "正在加载状态...",
      refresh: "刷新",
      refreshing: "刷新中...",
      kernel_label: "内核",
      tab_audit: "检测",
      tab_inspect: "应用检测",
      tab_props: "属性",
      tab_watch: "监控",
      tab_guard: "防护",
      tab_overlay: "挂载",
      tab_settings: "设置",
      diag_score: "诊断评分",
      quick_fix: "一键修复",
      harden_now: "一键加固",
      copy_json: "复制 JSON",
      save_baseline: "保存基线",
      diff_title: "回归对比（相对基线）",
      diff_no_baseline: "尚未保存基线。请在设备状态干净时点击“保存基线”，后续更新即可自动识别新增泄漏。",
      diff_no_change: "相对已保存基线无新增异常。",
      diff_baseline_label: "基线",
      diff_delta_label: "变化",
      diff_new_label: "+新增",
      diff_fixed_label: "-已修复",
      props_title: "属性一致性",
      custom_props_title: "自定义规则 (props.conf)",
      optional_badge: "可选",
      custom_props_note: "可选/进阶。若已使用 Brene、SUSFS、PIF 或 KeyMint 模块，请保持为空以避免属性冲突。",
      custom_prop_key: "属性键",
      custom_prop_val: "属性值",
      add_rule: "添加 / 更新规则",
      delete_rule: "删除",
      no_custom_rules: "暂无自定义属性规则。",
      inspect_title: "单应用隐身视角检测",
      inspect_hint: "选择正在运行的应用，直接检测其自身挂载、内存映射、环境变量、TracerPid 与 SELinux 域。",
      inspect_select_label: "运行中的应用",
      inspect_manual_label: "或手动输入包名 / PID",
      inspect_placeholder: "例如 com.android.chrome 或 PID",
      inspect_run: "检测应用",
      inspect_all: "扫描全部应用",
      inspect_scanning: "扫描中...",
      inspect_reload: "刷新列表",
      inspect_none: "未发现正在运行的用户应用",
      inspect_leaked_label: "异常",
      inspect_clean_label: "干净",
      inspect_batch_all_clean: "所有运行中的用户应用均通过 100/100 检测。",
      inspect_detail_btn: "详情",
      inspect_close_btn: "收起",
      integrity_title: "模块完整性监控",
      integrity_hint: "对比 /data/adb/modules 中的脚本与二进制文件是否相对基线发生变更。",
      verify_modules: "校验模块",
      update_baseline: "更新基线",
      integrity_clean: "所有受监控模块文件均与基线一致。",
      integrity_changed: "检测到相对基线的变更：",
      integrity_added: "新增",
      integrity_modified: "修改",
      integrity_removed: "移除",
      tracked_files_label: "监控文件数",
      dry_run: "预览",
      sync_now: "立即同步",
      watch_title: "内核 4.14 挂载 / AVC / Tracefs 监控",
      snapshot: "立即快照",
      guard_title: "防卡米与 AVC 防护",
      reset_counter: "重置计数",
      recover_modules: "恢复模块",
      overlay_title: "选择性挂载与冲突检测",
      minimal_profile: "极简配置",
      full_profile: "完整配置",
      config_title: "参数配置",
      save: "保存",
      backup_card_title: "备份与恢复",
      backup_local: "本地备份",
      restore_local: "本地恢复",
      copy_backup: "复制备份",
      import_file: "导入文件",
      apply_backup_text: "从文本恢复",
      backup_placeholder: "在此粘贴备份文本即可恢复...",
      cfg_auto_props: "开机自动同步属性",
      cfg_auto_harden: "开机自动内核加固",
      cfg_interval: "后台 AVC 检测间隔 (秒, 30-86400)",
      cfg_max_boot: "最大开机失败次数 (1-10)",
      cfg_rescue_mode: "救砖模式",
      cfg_avc_threshold: "AVC 激增阈值 (5-10000)",
      cfg_auto_disable_avc: "AVC 激增时自动禁用模块",
      cfg_protected: "受保护模块 (逗号分隔)",
      opt_off: "关闭",
      opt_on: "开启",
      opt_smart: "smart (优先禁用新增/变更模块)",
      opt_all: "all (禁用所有非保护模块)",
      logs_title: "最近日志",
      guard_log: "防护日志",
      watch_log: "监控日志",
      select_log: "请选择日志来源...",
      hint_label: "建议",
      current_label: "当前值",
      expected_label: "期望值",
      props_all_ok: "所有已检查的分区与安全属性均一致。",
      tracepoints_title: "4.14 跟踪点",
      no_avc: "内核日志缓冲区中未发现近期 AVC 拒绝记录。",
      protection_state: "防护状态",
      guard_boot_label: "启动计数",
      guard_wave_label: "阶段",
      guard_mode_label: "模式",
      guard_rescues_label: "已触发救砖",
      last_avc_label: "上次 AVC",
      delta_label: "增量",
      total_label: "累计",
      threshold_label: "阈值",
      protected_label: "受保护模块",
      rescue_disabled_label: "救砖已禁用",
      none: "无",
      mount_conflict: "挂载冲突",
      overlap: "重叠",
      enable_mount: "启用挂载",
      skip_mount: "跳过挂载",
      files_unit: "个文件",
      modules_unit: "个模块",
      conflicts_unit: "处冲突",
      issues_unit: "项问题",
      mismatches_unit: "项差异",
      scanned_label: "已扫描",
      high_label: "高危",
      missing: "未找到",
      mounts_label: "挂载数",
      no_log_entries: "暂无日志记录：",
      webui_hint: "请在 KernelSU Manager WebUI 中运行",
      bridge_missing: "KernelSU WebUI 接口 (window.ksu.exec) 不可用",
      toast_copied: "已复制检测 JSON",
      toast_clipboard_err: "当前 WebView 不支持剪贴板",
      toast_synced: "已同步",
      toast_updated_mod: "已更新，重启后生效。",
      toast_invalid_protected: "受保护模块列表包含非法字符",
      toast_saved: "设置已保存",
      toast_reset_ok: "启动计数已重置",
      toast_recovered: "已恢复",
      toast_minimal_applied: "已应用极简配置（需重启）",
      toast_full_applied: "已应用完整配置（需重启）",
      toast_refreshed: "数据已刷新",
      toast_snapshot_ok: "快照已更新",
      toast_preview_ok: "预览已更新",
      toast_hardened: "已应用内核加固",
      toast_harden_ok: "已处于加固状态",
      toast_quick_fix_applied: "一键修复已应用",
      toast_quick_fix_clean: "已处于最佳状态（无需修复）",
      toast_backup_ok: "已私密备份至 /data/adb/flyksu/backup.conf (0600)",
      toast_backup_copied: "备份文本已复制到剪贴板",
      toast_restore_ok: "配置已恢复",
      toast_backup_empty: "请先粘贴备份文本",
      toast_backup_too_large: "备份文件超过 64 KB 限制",
      toast_rule_saved: "自定义规则已保存",
      toast_rule_deleted: "自定义规则已删除",
      toast_invalid_prop_key: "属性键格式无效",
      toast_inspect_need_target: "请选择或输入运行中的应用/PID",
      toast_batch_done: "批量扫描完成",
      toast_audit_baseline_saved: "检测基线已保存",
      toast_inspect_baseline_saved: "应用批量扫描基线已保存",
      toast_baseline_updated: "模块完整性基线已更新",
      toast_verify_done: "完整性校验完成",
      // Severity & state badges
      sev_PASS: "通过",
      sev_LOW: "低",
      sev_MEDIUM: "中",
      sev_HIGH: "高",
      sev_CRITICAL: "严重",
      sev_INFO: "提示",
      state_active: "已挂载",
      state_skip_mount: "跳过挂载",
      state_no_mount: "无挂载",
      state_disabled: "已禁用",
      // Categories & prop groups
      cat_kernel: "内核",
      cat_mounts: "挂载",
      cat_selinux: "SELinux",
      cat_filesystem: "文件系统",
      cat_environment: "环境变量",
      cat_props: "属性",
      grp_fingerprint: "指纹",
      grp_model: "型号",
      grp_brand: "品牌",
      grp_device: "设备名",
      grp_manufacturer: "厂商",
      grp_security_patch: "安全补丁",
      grp_security: "安全",
      grp_custom: "自定义",
      // Audit finding titles & hints
      audit_title_susfs_detected: "已检测到 SUSFS 内核层",
      audit_hint_susfs_detected: "内核级 SUSFS 可协助对非 root 应用隐藏挂载与 maps。",
      audit_title_mounts_clean: "挂载表状态良好",
      audit_hint_mounts_clean: "保持 KernelSU 默认对非 root 应用启用 umount。",
      audit_title_mounts_exposed_susfs: "检测到 {n} 条挂载覆盖项",
      audit_hint_mounts_exposed_susfs: "在 root 命名空间可见；请确认 SUSFS 隐藏挂载覆盖非 root 应用，并在挂载页精简无用模块。",
      audit_title_mounts_exposed: "检测到 {n} 条挂载覆盖项",
      audit_hint_mounts_exposed: "请在挂载页检查活跃模块，并对无需挂载的模块启用跳过挂载。",
      audit_title_mounts_unreadable: "无法读取 /proc/mounts",
      audit_hint_mounts_unreadable: "请通过 KernelSU WebUI 或 root 终端以 root 权限运行。",
      audit_title_selinux_enforcing: "SELinux 处于强制模式 (Enforcing)",
      audit_hint_selinux_enforcing: "请保持强制模式，避免全局关闭 SELinux。",
      audit_title_selinux_permissive: "SELinux 处于宽容模式 (Permissive)",
      audit_hint_selinux_permissive: "建议切回 Enforcing 模式，并修复对应模块的 sepolicy 规则。",
      audit_title_selinux_hidden: "SELinux 状态节点受限",
      audit_hint_selinux_hidden: "普通进程无权访问属正常现象，请使用 root 权限进行完整检测。",
      audit_title_fs_su_clean: "未发现常见 su/root 路径痕迹",
      audit_hint_fs_su_clean: "请保持 KernelSU 授权列表精简。",
      audit_title_fs_su_ksu_virtual: "仅在 root 上下文可见 KernelSU 虚拟 /system/bin/su",
      audit_hint_fs_su_ksu_virtual: "请保持 KernelSU 授权列表精简，仅授予可信应用 root 权限。",
      audit_title_fs_su_exposed: "检测到 {n} 处可见的 root 路径痕迹",
      audit_hint_fs_su_exposed: "请清理 /data/local/tmp 残留文件并避免旧式 su 软链接。",
      audit_title_data_adb_world: "/data/adb 权限过于宽松",
      audit_hint_data_adb_world: "请将 /data/adb 权限收紧为 chmod 0700。",
      audit_title_data_adb_perms: "/data/adb 权限已收紧",
      audit_hint_data_adb_perms: "0700 权限可防止非授权应用遍历访问。",
      audit_title_env_clean: "环境变量干净",
      audit_hint_env_clean: "避免在全局 init 脚本中导出 LD_PRELOAD 或 /data/adb。",
      audit_title_env_ksu_root: "KernelSU root 终端环境变量正常",
      audit_hint_env_ksu_root: "在 root 终端中属正常现象，未发现 LD_PRELOAD。",
      audit_title_env_leaked: "检测到 {n} 项环境变量标记",
      audit_hint_env_leaked: "避免在全局 init 脚本中导出 LD_PRELOAD 或 /data/adb。",
      audit_title_props_security_ok: "核心安全与启动属性一致",
      audit_hint_props_security_ok: "可前往属性页查看完整的跨分区详情。",
      audit_title_props_security_mismatch: "检测到 {n} 项启动/安全属性异常",
      audit_hint_props_security_mismatch: "请前往属性页点击“立即同步”以对齐安全属性。",
      audit_title_props_fp_clean: "分区指纹未包含 Recovery/调试标记",
      audit_hint_props_fp_clean: "请保持 bootimage 与系统指纹为 release-keys。",
      audit_title_props_fp_leaked: "检测到 {n} 项分区指纹暴露了 Recovery/调试标记",
      audit_hint_props_fp_leaked: "请前往属性页点击“立即同步”（安全模式），在不改动原厂 OEM 属性的前提下修复泄漏指纹。",
      audit_title_adb_active: "USB 调试 (adbd) 已开启",
      audit_hint_adb_active: "非调试使用时建议在开发者选项中关闭 USB 调试。",
      audit_title_adb_inactive: "USB 调试 (adbd) 已关闭",
      audit_hint_adb_inactive: "日常使用建议保持 USB 调试关闭。",
      audit_title_cmdline_restricted: "/proc/cmdline 已限制非 root 应用读取",
      audit_hint_cmdline_restricted: "非 root 应用无法直接读取 /proc/cmdline。",
      audit_title_cmdline_unlocked_susfs: "root 上下文可见 /proc/cmdline 中的 Bootloader 状态",
      audit_hint_cmdline_unlocked_susfs: "请确认 SUSFS cmdline 伪装已对非 root 应用生效。",
      audit_title_cmdline_unlocked: "/proc/cmdline 暴露了 Bootloader/校验启动状态",
      audit_hint_cmdline_unlocked: "请收紧 /proc/cmdline 权限或通过 SUSFS/KernelSU 补丁伪装。",
      audit_title_bootconfig_restricted: "/proc/bootconfig 已限制非 root 应用读取",
      audit_hint_bootconfig_restricted: "非 root 应用无法直接读取 /proc/bootconfig。",
      audit_title_bootconfig_unlocked_susfs: "root 上下文可见 /proc/bootconfig 中的 Bootloader 状态",
      audit_hint_bootconfig_unlocked_susfs: "请确认 SUSFS bootconfig 伪装已对非 root 应用生效。",
      audit_title_bootconfig_unlocked: "/proc/bootconfig 暴露了 Bootloader/校验启动状态",
      audit_hint_bootconfig_unlocked: "请收紧 /proc/bootconfig 权限或通过 SUSFS/KernelSU 补丁伪装。",
      audit_title_kptr_exposed: "kernel.kptr_restrict 为 0",
      audit_hint_kptr_exposed: "建议设置 kernel.kptr_restrict=2 以增强内核符号地址防护。",
      audit_title_dmesg_restricted: "kernel.dmesg_restrict 已开启",
      audit_hint_dmesg_restricted: "普通应用无法读取内核环形缓冲区日志。",
      audit_title_dmesg_unrestricted: "kernel.dmesg_restrict 为 0",
      audit_hint_dmesg_unrestricted: "建议设置 kernel.dmesg_restrict=1 以阻止普通应用读取 dmesg。",
      audit_title_tracefs_active: "内核 tracefs 正在记录中",
      audit_hint_tracefs_active: "非调试时请关闭 tracing_on=0，避免轨迹泄漏与耗电。",
      audit_title_tmp_artifacts_clean: "/data/local/tmp 无残留 root/调试二进制文件",
      audit_hint_tmp_artifacts_clean: "调试结束后请保持 /data/local/tmp 整洁。",
      audit_title_tmp_artifacts_found: "/data/local/tmp 发现 {n} 个残留 root/调试文件",
      audit_hint_tmp_artifacts_found: "不再需要时请及时清理 /data/local/tmp 中的残留文件。",
      audit_title_zygisk_single: "仅启用 1 个 Zygisk 实现",
      audit_hint_zygisk_single: "保持仅启用单个 Zygisk 实现并精简 LSPosed 作用域。",
      audit_title_zygisk_conflict: "同时启用了 {n} 个 Zygisk 实现",
      audit_hint_zygisk_conflict: "请禁用重复的 Zygisk 模块，避免冲突与重复内存痕迹。",
      audit_title_pif_single: "仅启用 1 个 Play Integrity 模块",
      audit_hint_pif_single: "保持仅启用单个 Play Integrity 模块，避免钩子或属性冲突。",
      audit_title_pif_conflict: "同时启用了 {n} 个 Play Integrity 模块",
      audit_hint_pif_conflict: "请禁用重复的 Play Integrity 模块，避免冲突。",
      audit_title_unpriv_probe_clean: "非 root 实测探针 (uid=65534) 验证干净",
      audit_hint_unpriv_probe_clean: "已通过已降权的非特权进程直接验证。",
      audit_title_unpriv_probe_leaked: "非 root 探针 (uid=65534) 检测到 {n} 项可见泄漏",
      audit_hint_unpriv_probe_leaked: "请点击“一键加固”并确认 KernelSU/SUSFS 对普通 UID 的隐藏规则已生效。",
      // Per-app inspect findings
      audit_title_app_mounts_clean: "应用挂载命名空间干净",
      audit_hint_app_mounts_clean: "KSU 卸载 / SUSFS 挂载隐藏已对该进程生效。",
      audit_title_app_mounts_leaked: "应用可见 {n} 项 root/模块挂载",
      audit_hint_app_mounts_leaked: "请为该应用开启 KSU 默认卸载并检查 SUSFS 隐藏挂载。",
      audit_title_app_mounts_unreadable: "无法读取应用 mountinfo",
      audit_hint_app_mounts_unreadable: "请确认以 KernelSU root 运行且目标应用仍在运行中。",
      audit_title_app_maps_clean: "应用内存映射无 root/Hook 痕迹",
      audit_hint_app_maps_clean: "请继续限制模块作用域，避免注入敏感应用。",
      audit_title_app_maps_leaked: "应用内存映射可见 {n} 项可疑记录",
      audit_hint_app_maps_leaked: "请检查列出的路径，移除非预期的模块/注入，并检查排除列表与 SUSFS。",
      audit_title_app_maps_lsposed: "应用内存映射可见 {n} 项 LSPosed/Xposed 记录",
      audit_hint_app_maps_lsposed: "如非刻意 Hook 该应用，请在 LSPosed 模块作用域中取消勾选。",
      audit_title_app_maps_zygisk_mod: "进程中已加载 {n} 个 Zygisk 模块库",
      audit_hint_app_maps_zygisk_mod: "由 Zygisk 模块加载（并非 LSPosed）。若属有意配置（如 Play Integrity/KeyMint）则属正常；否则请将该应用加入排除列表/卸载或禁用对应模块。",
      audit_title_app_maps_frida: "应用内存映射可见 {n} 项 Frida 调试/注入记录",
      audit_hint_app_maps_frida: "请停止附加在该应用上的 Frida server/gadget 会话。",
      audit_title_app_env_clean: "应用环境变量干净",
      audit_hint_app_env_clean: "环境变量隔离状态良好。",
      audit_title_app_env_leaked: "应用存在 {n} 项 root/注入环境变量标记",
      audit_hint_app_env_leaked: "请清理全局 LD_PRELOAD 或 /data/adb PATH 导出。",
      audit_title_app_tracer_clean: "未发现附加的 ptrace 调试器",
      audit_hint_app_tracer_clean: "当前进程未被跟踪。",
      audit_title_app_tracer_attached: "检测到调试器/ptrace 已附加",
      audit_hint_app_tracer_attached: "请停止针对该应用的调试、strace 或 frida 会话。",
      audit_title_app_ctx_ok: "应用运行在正常非 root SELinux 上下文",
      audit_hint_app_ctx_ok: "符合常规应用安全域。",
      audit_title_app_ctx_root: "应用正运行在 root SELinux 域中",
      audit_hint_app_ctx_root: "如非必需，请在 KernelSU Manager 中撤销该应用的 root 权限。",
      // Props mismatch reasons
      prop_reason_fp_leaked: "分区指纹暴露了自定义 Recovery 或调试标记（可安全同步修复）。",
      prop_reason_fp_oem_diff: "原厂 OEM 分区指纹与 ro.build.fingerprint 不同（可选，安全同步默认保留原值）。",
      prop_reason_oem_identity_diff: "原厂 OEM 分区标识与主 ro.product.* 不同（可选，安全同步默认保留原值）。",
      prop_reason_vendor_patch_diff: "Vendor 安全补丁日期与系统安全补丁日期不一致。",
      prop_reason_sec_build_type: "构建类型应为 user。",
      prop_reason_sec_build_tags: "构建标签应为 release-keys。",
      prop_reason_sec_debuggable: "debuggable 标志应为 0。",
      prop_reason_sec_secure: "secure 标志应为 1。",
      prop_reason_sec_verifiedboot: "校验启动状态应为 green。",
      prop_reason_sec_flash_locked: "Bootloader 锁定状态应为 1。",
      prop_reason_sec_vbmeta_state: "vbmeta device_state 应为 locked。",
      prop_reason_sec_warranty_bit: "warranty_bit 应为 0。",
      prop_reason_sec_oem_unlock: "OEM 解锁标志应为 0。",
      prop_reason_custom_rule: "来自 props.conf 的自定义规则。",
    },
  };

  let cbSeq = 0;
  let lastAuditJson = "";
  let lastInspectData = null;
  let lastInspectBatch = null;
  let batchDetailCache = {};
  let batchOpenPids = new Set();
  let lastIntegrityData = null;
  let currentLang = detectInitialLang();
  let currentLogSource = "guard";
  let isRefreshing = false;

  function formatNowTime() {
    const d = new Date();
    return [d.getHours(), d.getMinutes(), d.getSeconds()]
      .map((n) => String(n).padStart(2, "0"))
      .join(":");
  }

  function detectInitialLang() {
    try {
      const saved = localStorage.getItem(LANG_KEY);
      if (saved && I18N[saved]) return saved;
    } catch (_) {}
    const nav = String(navigator.language || "en").toLowerCase();
    if (nav.startsWith("id") || nav.startsWith("in")) return "id";
    if (nav.startsWith("zh")) return "zh";
    return "en";
  }

  function t(key) {
    return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || key;
  }

  function tOpt(key, fallback) {
    return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || fallback;
  }

  function localizeFindingTitle(f) {
    const tmpl = tOpt(`audit_title_${f.id}`, f.title);
    const m = String(f.title || "").match(/^(\d+)/);
    return m ? tmpl.replace("{n}", m[1]) : tmpl;
  }

  function localizeFindingHint(f) {
    return tOpt(`audit_hint_${f.id}`, f.hint);
  }

  function localizeState(state) {
    const norm = String(state || "").replace(/-/g, "_");
    return tOpt(`state_${norm}`, state);
  }

  function applyI18n() {
    document.documentElement.lang = currentLang === "zh" ? "zh-CN" : currentLang;
    document.getElementById("langSelect").value = currentLang;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (key) el.textContent = t(key);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      const key = el.getAttribute("data-i18n-placeholder");
      if (key) el.setAttribute("placeholder", t(key));
    });
  }

  function toBase64Utf8(str) {
    const bytes = new TextEncoder().encode(str);
    if (bytes.length > 65536) {
      throw new Error(t("toast_backup_too_large"));
    }
    let bin = "";
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    const b64 = btoa(bin);
    if (!/^[A-Za-z0-9+/=]+$/.test(b64)) {
      throw new Error("Invalid base64 encoding");
    }
    return b64;
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function shellQuote(val) {
    return `'${String(val).replace(/'/g, `'\\''`)}'`;
  }

  function toast(msg) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.add("hidden"), 2800);
  }

  function ksuExec(cmd) {
    return new Promise((resolve, reject) => {
      if (typeof window.ksu === "undefined" || typeof window.ksu.exec !== "function") {
        reject(new Error(t("bridge_missing")));
        return;
      }
      const cb = `__flyksu_cb_${Date.now()}_${++cbSeq}`;
      window[cb] = (errno, stdout, stderr) => {
        delete window[cb];
        if (errno === 0) resolve(stdout);
        else reject(new Error(stderr || stdout || `exit ${errno}`));
      };
      try {
        window.ksu.exec(cmd, "{}", cb);
      } catch (err) {
        delete window[cb];
        reject(err);
      }
    });
  }

  async function runFlyJson(args) {
    const out = await ksuExec(`${BIN} --json ${args}`);
    return JSON.parse(out.trim());
  }

  function renderFindingsHtml(findings) {
    return findings.map((f) => {
      const title = localizeFindingTitle(f);
      const hint = localizeFindingHint(f);
      const cat = tOpt(`cat_${f.category}`, f.category);
      const sevLabel = tOpt(`sev_${f.severity}`, f.severity);
      return `
        <div class="card">
          <div class="card-head">
            <div class="card-title">${esc(title)}</div>
            <span class="badge ${esc(f.severity)}">${esc(sevLabel)}</span>
          </div>
          <div class="detail-box"><span class="cat-pill">${esc(cat)}</span> <code>${esc(f.detail)}</code></div>
          ${f.severity !== "PASS" ? `<div class="hint-box"><strong>${esc(t("hint_label"))}:</strong> ${esc(hint)}</div>` : ""}
        </div>
      `;
    }).join("");
  }

  function renderAuditDiff(baseline) {
    const box = document.getElementById("auditDiffBox");
    if (!box) return;
    if (!baseline || !baseline.has_baseline) {
      box.innerHTML = `
        <div class="card">
          <div class="title">${esc(t("diff_title"))}</div>
          <div class="muted">${esc(t("diff_no_baseline"))}</div>
        </div>
      `;
      return;
    }
    const newList = baseline.new_issues || [];
    const fixedList = baseline.resolved_issues || [];
    const delta = Number(baseline.score_delta || 0);
    const deltaStr = delta >= 0 ? `+${delta}` : String(delta);
    const regressed = newList.length > 0 || delta < 0;
    const badgeClass = regressed ? "HIGH" : "PASS";
    const badgeText = regressed ? t("diff_new_label") : t("sev_PASS");
    const lines = [];
    lines.push(`<div class="kv-line">${esc(t("diff_baseline_label"))}: <code>${esc(baseline.score)}/100 (${esc(baseline.grade)})</code> &middot; ${esc(t("diff_delta_label"))}: <code>${esc(deltaStr)}</code></div>`);
    if (newList.length) {
      lines.push(`<div class="kv-line"><span class="badge HIGH">${esc(t("diff_new_label"))}</span> <code>${esc(newList.join(", "))}</code></div>`);
    }
    if (fixedList.length) {
      lines.push(`<div class="kv-line"><span class="badge PASS">${esc(t("diff_fixed_label"))}</span> <code>${esc(fixedList.join(", "))}</code></div>`);
    }
    if (!newList.length && !fixedList.length && delta === 0) {
      lines.push(`<div class="muted">${esc(t("diff_no_change"))}</div>`);
    }
    box.innerHTML = `
      <div class="card">
        <div class="card-head">
          <div class="card-title">${esc(t("diff_title"))}</div>
          <span class="badge ${badgeClass}">${esc(badgeText)}</span>
        </div>
        <div class="detail-box">${lines.join("")}</div>
      </div>
    `;
  }

  async function loadAudit(saveBaseline = false) {
    const data = await runFlyJson(saveBaseline ? "audit --save-baseline" : "audit");
    lastAuditJson = JSON.stringify(data, null, 2);
    document.getElementById("subtitle").textContent =
      `${t("kernel_label")} ${data.kernel} | ${data.issues} ${t("issues_unit")} · ${formatNowTime()}`;
    document.getElementById("auditScore").textContent = `${data.score}/100`;
    const gradeEl = document.getElementById("auditGrade");
    gradeEl.textContent = data.grade;
    gradeEl.className = `grade-badge grade-${/^[A-F]$/.test(data.grade) ? data.grade : "C"}`;
    renderAuditDiff(data.baseline);
    document.getElementById("auditList").innerHTML = renderFindingsHtml(data.findings || []);
    if (saveBaseline) toast(t("toast_audit_baseline_saved"));
  }

  async function loadInspectApps() {
    const data = await runFlyJson("inspect --list");
    const sel = document.getElementById("inspectAppSelect");
    const apps = data.apps || [];
    if (!apps.length) {
      sel.innerHTML = `<option value="">${esc(t("inspect_none"))}</option>`;
      return;
    }
    const prev = sel.value;
    sel.innerHTML = apps.map((a) =>
      `<option value="${esc(a.pid)}">${esc(a.package)} (PID ${esc(a.pid)})</option>`
    ).join("");
    if (prev && apps.some((a) => String(a.pid) === prev)) sel.value = prev;
    if (lastInspectData) renderInspectData(lastInspectData);
    if (lastInspectBatch) renderInspectBatch(lastInspectBatch);
  }

  function renderInlineFindingsHtml(findings) {
    return findings.map((f) => {
      const title = localizeFindingTitle(f);
      const hint = localizeFindingHint(f);
      const cat = tOpt(`cat_${f.category}`, f.category);
      const sevLabel = tOpt(`sev_${f.severity}`, f.severity);
      return `
        <div class="inline-item">
          <div class="card-head">
            <div class="card-title">${esc(title)}</div>
            <span class="badge ${esc(f.severity)}">${esc(sevLabel)}</span>
          </div>
          <div class="kv-line"><span class="cat-pill">${esc(cat)}</span> <code>${esc(f.detail)}</code></div>
          ${f.severity !== "PASS" ? `<div class="hint-box"><strong>${esc(t("hint_label"))}:</strong> ${esc(hint)}</div>` : ""}
        </div>
      `;
    }).join("");
  }

  function renderInspectBatch(data) {
    const box = document.getElementById("inspectBatchBox");
    if (!data || !box) return;
    const rows = data.results || [];
    const summaryBadge = (data.leaked || 0) === 0
      ? `<span class="badge PASS">${esc(t("sev_PASS"))}</span>`
      : `<span class="badge HIGH">${esc(data.leaked)} ${esc(t("inspect_leaked_label"))}</span>`;
    const b = data.baseline;
    let diffHtml = "";
    if (!b || !b.has_baseline) {
      diffHtml = `<div class="muted">${esc(t("diff_no_baseline"))}</div>`;
    } else {
      const nl = b.new_leaked || [];
      const fl = b.resolved || [];
      const dl = [];
      dl.push(`<div class="kv-line">${esc(t("diff_baseline_label"))}: <code>${esc(b.leaked_count ?? 0)} ${esc(t("inspect_leaked_label"))}</code></div>`);
      if (nl.length) dl.push(`<div class="kv-line"><span class="badge HIGH">${esc(t("diff_new_label"))}</span> <code>${esc(nl.join(", "))}</code></div>`);
      if (fl.length) dl.push(`<div class="kv-line"><span class="badge PASS">${esc(t("diff_fixed_label"))}</span> <code>${esc(fl.join(", "))}</code></div>`);
      if (!nl.length && !fl.length) dl.push(`<div class="muted">${esc(t("diff_no_change"))}</div>`);
      diffHtml = `<div class="detail-box">${dl.join("")}</div>`;
    }
    let html = `
      <div class="card">
        <div class="card-head">
          <div class="card-title">${esc(t("scanned_label"))}: ${esc(data.scanned ?? rows.length)} | ${esc(t("inspect_leaked_label"))}: ${esc(data.leaked ?? 0)} | ${esc(t("inspect_clean_label"))}: ${esc(data.clean ?? 0)}</div>
          ${summaryBadge}
        </div>
        ${(data.leaked || 0) === 0 ? `<div class="muted">${esc(t("inspect_batch_all_clean"))}</div>` : ""}
        ${diffHtml}
      </div>
    `;
    html += rows.map((r) => {
      const pidStr = String(r.pid);
      const sevClass = r.issues === 0 ? "PASS" : (r.score < 75 ? "HIGH" : "MEDIUM");
      const leakLine = r.issues > 0 && Array.isArray(r.leaks) && r.leaks.length
        ? `<div class="kv-line"><code>${esc(r.leaks.join(", "))}</code></div>`
        : "";
      const isOpen = batchOpenPids.has(pidStr) && batchDetailCache[pidStr];
      const detailHtml = isOpen
        ? renderInlineFindingsHtml(batchDetailCache[pidStr].findings || [])
        : "";
      const btnText = isOpen ? t("inspect_close_btn") : t("inspect_detail_btn");
      return `
        <div class="card" data-batch-pid="${esc(pidStr)}">
          <div class="card-head">
            <div class="card-title">${esc(r.package)}</div>
            <span class="badge ${sevClass}">${esc(r.score)}/100 ${esc(r.grade)}</span>
          </div>
          <div class="batch-meta-row">
            <div class="muted">PID ${esc(r.pid)} &middot; UID ${esc(r.uid)} &middot; ${esc(r.issues)} ${esc(t("issues_unit"))}</div>
            <button class="btn compact inspect-batch-item" data-pid="${esc(pidStr)}">${esc(btnText)}</button>
          </div>
          ${leakLine}
          <div class="inline-detail${isOpen ? "" : " hidden"}">${detailHtml}</div>
        </div>
      `;
    }).join("");
    box.innerHTML = html;
    box.querySelectorAll(".inspect-batch-item").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const pid = String(btn.dataset.pid || "");
        if (!/^\d{1,7}$/.test(pid)) return;
        const card = btn.closest(".card");
        const detailBox = card ? card.querySelector(".inline-detail") : null;
        if (!detailBox) return;

        if (batchOpenPids.has(pid)) {
          batchOpenPids.delete(pid);
          detailBox.classList.add("hidden");
          btn.textContent = t("inspect_detail_btn");
          return;
        }

        btn.disabled = true;
        try {
          let detailData = batchDetailCache[pid];
          if (!detailData) {
            detailData = await runFlyJson(`inspect ${shellQuote(pid)}`);
            batchDetailCache[pid] = detailData;
          }
          batchOpenPids.add(pid);
          detailBox.innerHTML = renderInlineFindingsHtml(detailData.findings || []);
          detailBox.classList.remove("hidden");
          btn.textContent = t("inspect_close_btn");
        } catch (err) {
          toast(err.message);
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  async function runInspectAll(saveBaseline = false) {
    const btn = document.getElementById("inspectAllBtn");
    const bbtn = document.getElementById("inspectBaselineBtn");
    if (btn) {
      btn.disabled = true;
      btn.textContent = t("inspect_scanning");
    }
    if (bbtn) bbtn.disabled = true;
    try {
      const data = await runFlyJson(saveBaseline ? "inspect --all --save-baseline" : "inspect --all");
      lastInspectBatch = data;
      lastInspectData = null;
      batchDetailCache = {};
      batchOpenPids = new Set();
      document.getElementById("inspectScoreCard").classList.add("hidden");
      document.getElementById("inspectList").innerHTML = "";
      renderInspectBatch(data);
      toast(saveBaseline ? t("toast_inspect_baseline_saved") : `${t("toast_batch_done")} (${data.scanned ?? 0})`);
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = t("inspect_all");
      }
      if (bbtn) bbtn.disabled = false;
    }
  }

  function renderInspectData(data) {
    if (!data) return;
    document.getElementById("inspectScoreCard").classList.remove("hidden");
    document.getElementById("inspectPkgLabel").textContent =
      `${data.package} (PID ${data.pid}, UID ${data.uid})`;
    document.getElementById("inspectScore").textContent = `${data.score}/100`;
    const g = document.getElementById("inspectGrade");
    g.textContent = data.grade;
    g.className = `grade-badge grade-${/^[A-F]$/.test(data.grade) ? data.grade : "C"}`;
    document.getElementById("inspectList").innerHTML = renderFindingsHtml(data.findings || []);
  }

  async function runInspectTarget(overrideTarget = "") {
    const manual = document.getElementById("inspectTargetInput").value.trim();
    const selVal = document.getElementById("inspectAppSelect").value;
    const target = overrideTarget || manual || selVal;
    if (!target) {
      toast(t("toast_inspect_need_target"));
      return;
    }
    if (!SAFE_TARGET.test(target) || target.includes("..")) {
      toast(t("toast_inspect_need_target"));
      return;
    }
    const data = await runFlyJson(`inspect ${shellQuote(target)}`);
    lastInspectData = data;
    lastInspectBatch = null;
    batchDetailCache = {};
    batchOpenPids = new Set();
    const batchBox = document.getElementById("inspectBatchBox");
    if (batchBox) batchBox.innerHTML = "";
    renderInspectData(data);
  }

  async function loadCustomProps() {
    const data = await runFlyJson("props custom list");
    const el = document.getElementById("customPropsList");
    const rules = data.rules || [];
    if (!rules.length) {
      el.innerHTML = `<div class="muted">${esc(t("no_custom_rules"))}</div>`;
      return;
    }
    el.innerHTML = rules.map((r) => `
      <div class="detail-box mod-row">
        <div class="mod-info"><code>${esc(r.key)}=${esc(r.value)}</code></div>
        <button class="btn compact del-prop-rule" data-key="${esc(r.key)}">${esc(t("delete_rule"))}</button>
      </div>
    `).join("");
    el.querySelectorAll(".del-prop-rule").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const key = btn.dataset.key;
        if (!SAFE_PROP_KEY.test(key)) return;
        try {
          await runFlyJson(`props custom del ${shellQuote(key)}`);
          toast(t("toast_rule_deleted"));
          await loadProps(false);
        } catch (err) { toast(err.message); }
      });
    });
  }

  async function loadProps(apply = false) {
    const cmd = apply ? "props sync --apply" : "props check";
    const data = await runFlyJson(cmd);
    document.getElementById("propsMeta").textContent =
      `${t("scanned_label")} ${data.total_props} | ${t("high_label")}: ${data.high_mismatch_count ?? 0} | ${data.mismatch_count} ${t("mismatches_unit")} | resetprop: ${data.resetprop || t("missing")}`;
    const list = document.getElementById("propsList");
    if (!data.mismatches.length) {
      list.innerHTML = `<div class="card">${esc(t("props_all_ok"))}</div>`;
    } else {
      list.innerHTML = data.mismatches.map((m) => {
        const sev = m.severity === "HIGH" ? "HIGH" : "INFO";
        const sevLabel = tOpt(`sev_${sev}`, sev);
        const grpLabel = tOpt(`grp_${m.group}`, m.group);
        const reason = m.reason_id ? tOpt(`prop_reason_${m.reason_id}`, m.reason) : m.reason;
        return `
          <div class="card">
            <div class="card-head">
              <div class="card-title"><code>${esc(m.key)}</code></div>
              <span class="badge ${sev === "HIGH" ? "HIGH" : "LOW"}">${esc(sevLabel)} &middot; ${esc(grpLabel)}</span>
            </div>
            <div class="detail-box">
              <div>${esc(t("current_label"))}: <code>${esc(m.current)}</code></div>
              <div>${esc(t("expected_label"))}: <code>${esc(m.expected)}</code></div>
            </div>
            <div class="hint-box">${esc(reason)}</div>
          </div>
        `;
      }).join("");
    }
    if (apply && Array.isArray(data.applied)) {
      const ok = data.applied.filter((x) => x.ok).length;
      toast(`${t("toast_synced")} ${ok}/${data.applied.length}`);
      // Reload post-sync state immediately so resolved items clear from the UI.
      await loadProps(false);
    } else {
      await loadCustomProps();
    }
  }

  async function loadWatch() {
    const data = await runFlyJson("watch --once");
    document.getElementById("watchMeta").textContent =
      `${t("mounts_label")}: ${data.mount_count} | AVC: ${data.avc_total} (${data.log_source}) | Tracefs: ${data.tracefs_root || t("none")}`;
    const list = document.getElementById("watchList");
    const tp = (data.tracefs_events || []).join(", ") || t("none");
    let html = `<div class="card"><div class="title">${esc(t("tracepoints_title"))}</div><div class="muted"><code>${esc(tp)}</code></div></div>`;
    if (data.avc_top && data.avc_top.length) {
      html += data.avc_top.map((item) => `
        <div class="card card-head">
          <div class="card-title"><code>${esc(item.signature)}</code></div>
          <span class="badge HIGH">${esc(item.count)}x</span>
        </div>
      `).join("");
    } else {
      html += `<div class="card muted">${esc(t("no_avc"))}</div>`;
    }
    list.innerHTML = html;
  }

  async function loadGuard() {
    const data = await runFlyJson("guard status");
    document.getElementById("guardMeta").textContent =
      `${t("guard_boot_label")}=${data.boot_count}/${data.max_boot_failures} | ${t("guard_wave_label")}=${data.consecutive_rescues} | ${t("guard_mode_label")}=${data.rescue_mode} | ${t("guard_rescues_label")}=${data.rescue_triggers}`;
    const el = document.getElementById("guardDetails");
    el.innerHTML = `
      <div class="card">
        <div class="title">${esc(t("protection_state"))}</div>
        <div class="detail-box">
          <div class="kv-line">${esc(t("last_avc_label"))}: ${esc(t("delta_label"))}=${esc(data.last_avc_delta ?? 0)} (${esc(t("total_label"))}=${esc(data.last_avc_count)}, ${esc(t("threshold_label"))}=${esc(data.avc_threshold)})</div>
          <div class="kv-line">${esc(t("protected_label"))}: <code>${esc((data.protected_modules || []).join(", "))}</code></div>
          <div class="kv-line">${esc(t("rescue_disabled_label"))}: <code>${esc((data.rescue_disabled || []).join(", ") || t("none"))}</code></div>
        </div>
      </div>
    `;
    if (lastIntegrityData) renderIntegrityData(lastIntegrityData);
  }

  function renderIntegrityData(data) {
    if (!data) return;
    document.getElementById("integrityMeta").textContent =
      `${t("tracked_files_label")}: ${data.tracked_files ?? 0}`;
    const box = document.getElementById("integrityList");
    if (data.clean) {
      box.innerHTML = `<div class="detail-box"><span class="badge PASS">${esc(t("sev_PASS"))}</span> ${esc(t("integrity_clean"))}</div>`;
    } else {
      const rows = [];
      (data.added || []).forEach((f) => rows.push(`<div class="kv-line"><span class="badge LOW">${esc(t("integrity_added"))}</span> <code>${esc(f)}</code></div>`));
      (data.modified || []).forEach((f) => rows.push(`<div class="kv-line"><span class="badge HIGH">${esc(t("integrity_modified"))}</span> <code>${esc(f)}</code></div>`));
      (data.removed || []).forEach((f) => rows.push(`<div class="kv-line"><span class="badge CRITICAL">${esc(t("integrity_removed"))}</span> <code>${esc(f)}</code></div>`));
      box.innerHTML = `<div class="detail-box"><div>${esc(t("integrity_changed"))}</div>${rows.join("")}</div>`;
    }
  }

  async function runGuardVerify(update = false) {
    const cmd = update ? "guard verify --update" : "guard verify";
    const data = await runFlyJson(cmd);
    lastIntegrityData = data;
    renderIntegrityData(data);
    toast(update ? t("toast_baseline_updated") : t("toast_verify_done"));
  }

  async function loadOverlay() {
    const data = await runFlyJson("overlay list");
    document.getElementById("overlayMeta").textContent =
      `${data.module_count} ${t("modules_unit")} | ${data.conflict_count} ${t("conflicts_unit")}`;
    const cbox = document.getElementById("conflictBox");
    cbox.innerHTML = (data.conflicts || []).map((c) => `
      <div class="card">
        <div class="card-head">
          <div class="card-title">${esc(t("mount_conflict"))}</div>
          <span class="badge CRITICAL">${esc(t("overlap"))}</span>
        </div>
        <div class="detail-box"><code>${esc(c.path)}</code> &larr; ${esc(c.modules.join(", "))}</div>
      </div>
    `).join("");

    const list = document.getElementById("overlayList");
    list.innerHTML = (data.modules || []).map((m) => {
      const canToggle = m.id !== "flyksu" && !m.disabled && m.file_count > 0;
      const nextFlag = m.skip_mount ? "--mount" : "--skip-mount";
      const btnLabel = m.skip_mount ? t("enable_mount") : t("skip_mount");
      const stateLabel = localizeState(m.state);
      return `
        <div class="card mod-row">
          <div class="mod-info">
            <div class="mod-title-line">
              <strong>${esc(m.name)}</strong>
              <span class="badge ${esc(m.state)}">${esc(stateLabel)}</span>
            </div>
            <div class="muted"><code>${esc(m.id)}</code> &middot; ${esc(m.file_count)} ${esc(t("files_unit"))} &middot; [${esc((m.partitions || []).join(", "))}]</div>
          </div>
          ${canToggle ? `<button class="btn compact toggle-mod" data-id="${esc(m.id)}" data-flag="${nextFlag}">${esc(btnLabel)}</button>` : ""}
        </div>
      `;
    }).join("");

    list.querySelectorAll(".toggle-mod").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.id;
        const flag = btn.dataset.flag;
        if (!SAFE_ID.test(id)) return;
        try {
          await runFlyJson(`overlay toggle ${shellQuote(id)} ${flag}`);
          toast(`${id}: ${t("toast_updated_mod")}`);
          await loadOverlay();
        } catch (err) {
          toast(`Error: ${err.message}`);
        }
      });
    });
  }

  async function loadSettings() {
    const cfg = await runFlyJson("config get");
    document.getElementById("cfgAutoProps").value = String(cfg.auto_props_sync);
    document.getElementById("cfgAutoHarden").value = String(Boolean(cfg.auto_kernel_harden));
    document.getElementById("cfgInterval").value = cfg.service_avc_interval;
    document.getElementById("cfgMaxBoot").value = cfg.max_boot_failures;
    document.getElementById("cfgRescueMode").value = cfg.rescue_mode;
    document.getElementById("cfgAvcThreshold").value = cfg.avc_threshold;
    document.getElementById("cfgAutoDisableAvc").value = String(cfg.auto_disable_on_avc);
    document.getElementById("cfgProtected").value = (cfg.protected_modules || []).join(",");
    await loadLogs(currentLogSource);
  }

  async function saveSettings() {
    const protectedVal = document.getElementById("cfgProtected").value.trim();
    if (!SAFE_CSV.test(protectedVal)) {
      toast(t("toast_invalid_protected"));
      return;
    }
    const pairs = [
      ["auto_props_sync", document.getElementById("cfgAutoProps").value],
      ["auto_kernel_harden", document.getElementById("cfgAutoHarden").value],
      ["service_avc_interval", document.getElementById("cfgInterval").value],
      ["max_boot_failures", document.getElementById("cfgMaxBoot").value],
      ["rescue_mode", document.getElementById("cfgRescueMode").value],
      ["avc_threshold", document.getElementById("cfgAvcThreshold").value],
      ["auto_disable_on_avc", document.getElementById("cfgAutoDisableAvc").value],
      ["protected_modules", protectedVal || "flyksu"],
    ];
    for (const [k, v] of pairs) {
      await runFlyJson(`config set ${shellQuote(k)} ${shellQuote(v)}`);
    }
    toast(t("toast_saved"));
    await loadSettings();
  }

  async function loadLogs(source) {
    currentLogSource = source === "watch" ? "watch" : "guard";
    const data = await runFlyJson(`logs --source ${currentLogSource} --tail 50`);
    const box = document.getElementById("logView");
    box.textContent = (data.lines && data.lines.length)
      ? data.lines.join("\n")
      : `${t("no_log_entries")} ${data.path}`;
  }

  async function refreshActive(manual = false) {
    if (isRefreshing) return;
    isRefreshing = true;
    const btn = document.getElementById("refreshBtn");
    if (btn) {
      btn.disabled = true;
      btn.textContent = t("refreshing");
    }
    const active = document.querySelector(".tab.active")?.dataset.tab || "audit";
    try {
      if (active === "audit") await loadAudit();
      else if (active === "inspect") await loadInspectApps();
      else if (active === "props") await loadProps(false);
      else if (active === "watch") await loadWatch();
      else if (active === "guard") await loadGuard();
      else if (active === "overlay") await loadOverlay();
      else if (active === "settings") await loadSettings();
      if (manual) toast(t("toast_refreshed"));
    } catch (err) {
      toast(err.message);
      document.getElementById("subtitle").textContent = t("webui_hint");
    } finally {
      isRefreshing = false;
      if (btn) {
        btn.disabled = false;
        btn.textContent = t("refresh");
      }
    }
  }

  document.getElementById("langSelect").addEventListener("change", (e) => {
    const next = e.target.value;
    if (!I18N[next]) return;
    currentLang = next;
    try { localStorage.setItem(LANG_KEY, currentLang); } catch (_) {}
    applyI18n();
    refreshActive();
  });

  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((tEl) => tEl.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById(`panel-${tab.dataset.tab}`).classList.add("active");
      refreshActive();
    });
  });

  document.getElementById("refreshBtn").addEventListener("click", () => refreshActive(true));
  document.getElementById("quickFixBtn").addEventListener("click", async () => {
    const btn = document.getElementById("quickFixBtn");
    if (btn) btn.disabled = true;
    try {
      const res = await runFlyJson("fix --apply");
      if (res.total_applied > 0) {
        toast(`${t("toast_quick_fix_applied")} (${res.total_applied})`);
      } else {
        toast(t("toast_quick_fix_clean"));
      }
      await loadAudit(false);
    } catch (e) {
      toast(e.message);
    } finally {
      if (btn) btn.disabled = false;
    }
  });
  document.getElementById("hardenBtn").addEventListener("click", async () => {
    try {
      const res = await runFlyJson("harden --apply");
      if (res.applied_count > 0) toast(`${t("toast_hardened")} (${res.applied_count})`);
      else toast(t("toast_harden_ok"));
      await loadAudit();
    } catch (e) { toast(e.message); }
  });
  document.getElementById("copyAuditBtn").addEventListener("click", async () => {
    if (!lastAuditJson) return;
    try {
      await navigator.clipboard.writeText(lastAuditJson);
      toast(t("toast_copied"));
    } catch (_) {
      toast(t("toast_clipboard_err"));
    }
  });
  document.getElementById("auditBaselineBtn").addEventListener("click", () =>
    loadAudit(true).catch((e) => toast(e.message))
  );
  document.getElementById("propsPreviewBtn").addEventListener("click", () =>
    loadProps(false).then(() => toast(t("toast_preview_ok"))).catch((e) => toast(e.message))
  );
  document.getElementById("propsSyncBtn").addEventListener("click", () => loadProps(true).catch((e) => toast(e.message)));
  document.getElementById("addCustomPropBtn").addEventListener("click", async () => {
    const key = document.getElementById("customPropKey").value.trim();
    const val = document.getElementById("customPropVal").value.trim();
    if (!SAFE_PROP_KEY.test(key)) {
      toast(t("toast_invalid_prop_key"));
      return;
    }
    try {
      await runFlyJson(`props custom set ${shellQuote(key)} ${shellQuote(val)}`);
      document.getElementById("customPropKey").value = "";
      document.getElementById("customPropVal").value = "";
      toast(t("toast_rule_saved"));
      await loadProps(false);
    } catch (e) { toast(e.message); }
  });
  document.getElementById("inspectRunBtn").addEventListener("click", () => runInspectTarget().catch((e) => toast(e.message)));
  document.getElementById("inspectAllBtn").addEventListener("click", () => runInspectAll(false).catch((e) => toast(e.message)));
  document.getElementById("inspectReloadAppsBtn").addEventListener("click", () =>
    loadInspectApps().then(() => toast(t("toast_refreshed"))).catch((e) => toast(e.message))
  );
  document.getElementById("inspectBaselineBtn").addEventListener("click", () => runInspectAll(true).catch((e) => toast(e.message)));
  document.getElementById("watchSnapBtn").addEventListener("click", () =>
    loadWatch().then(() => toast(t("toast_snapshot_ok"))).catch((e) => toast(e.message))
  );
  document.getElementById("guardResetBtn").addEventListener("click", async () => {
    try { await runFlyJson("guard reset"); toast(t("toast_reset_ok")); await loadGuard(); }
    catch (e) { toast(e.message); }
  });
  document.getElementById("guardRecoverBtn").addEventListener("click", async () => {
    try {
      const res = await runFlyJson("guard recover");
      toast(`${t("toast_recovered")} ${(res.recovered_modules || []).length} ${t("modules_unit")}`);
      await loadGuard();
    } catch (e) { toast(e.message); }
  });
  document.getElementById("guardVerifyBtn").addEventListener("click", () => runGuardVerify(false).catch((e) => toast(e.message)));
  document.getElementById("guardBaselineBtn").addEventListener("click", () => runGuardVerify(true).catch((e) => toast(e.message)));
  document.getElementById("profileStealthBtn").addEventListener("click", async () => {
    try { await runFlyJson("overlay profile apply stealth"); toast(t("toast_minimal_applied")); await loadOverlay(); }
    catch (e) { toast(e.message); }
  });
  document.getElementById("profileFullBtn").addEventListener("click", async () => {
    try { await runFlyJson("overlay profile apply full"); toast(t("toast_full_applied")); await loadOverlay(); }
    catch (e) { toast(e.message); }
  });
  document.getElementById("saveCfgBtn").addEventListener("click", () => saveSettings().catch((e) => toast(e.message)));
  document.getElementById("backupCfgBtn").addEventListener("click", async () => {
    try {
      await runFlyJson("config export");
      toast(t("toast_backup_ok"));
    } catch (e) { toast(e.message); }
  });
  document.getElementById("restoreCfgBtn").addEventListener("click", async () => {
    try {
      const res = await runFlyJson("config import");
      toast(`${t("toast_restore_ok")} (${res.entries ?? 0})`);
      await loadSettings();
    } catch (e) { toast(e.message); }
  });
  document.getElementById("copyBackupBtn").addEventListener("click", async () => {
    try {
      const res = await runFlyJson("config export --stdout");
      const content = String(res.content || "");
      const box = document.getElementById("backupText");
      if (box) box.value = content;
      try {
        await navigator.clipboard.writeText(content);
        toast(t("toast_backup_copied"));
      } catch (_) {
        toast(t("toast_clipboard_err"));
      }
    } catch (e) { toast(e.message); }
  });
  document.getElementById("importFileBtn").addEventListener("click", () => {
    document.getElementById("importFileInput").click();
  });
  document.getElementById("importFileInput").addEventListener("change", async (e) => {
    const input = e.target;
    const file = input.files && input.files[0];
    input.value = "";
    if (!file) return;
    if (file.size > 65536) {
      toast(t("toast_backup_too_large"));
      return;
    }
    try {
      const text = await file.text();
      const b64 = toBase64Utf8(text);
      const res = await runFlyJson(`config import --b64 ${b64}`);
      toast(`${t("toast_restore_ok")} (${res.entries ?? 0})`);
      await loadSettings();
    } catch (err) { toast(err.message); }
  });
  document.getElementById("importTextBtn").addEventListener("click", async () => {
    const box = document.getElementById("backupText");
    const text = (box ? box.value : "").trim();
    if (!text) {
      toast(t("toast_backup_empty"));
      return;
    }
    try {
      const b64 = toBase64Utf8(text);
      const res = await runFlyJson(`config import --b64 ${b64}`);
      if (box) box.value = "";
      toast(`${t("toast_restore_ok")} (${res.entries ?? 0})`);
      await loadSettings();
    } catch (err) { toast(err.message); }
  });
  document.getElementById("logGuardBtn").addEventListener("click", () => loadLogs("guard").catch((e) => toast(e.message)));
  document.getElementById("logWatchBtn").addEventListener("click", () => loadLogs("watch").catch((e) => toast(e.message)));

  applyI18n();
  refreshActive();
})();
