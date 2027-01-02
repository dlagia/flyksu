# Changelog

## v2.0.5
- Moved **Props -> Custom Rules (`props.conf`)** below the property scan list inside a collapsed **OPTIONAL** section (`<details>`) with a conflict-avoidance note for users already running Brene, SUSFS, PIF, or KeyMint modules (localized EN / ID / 中文).

## v2.0.4
- Made **Inspect** `/proc/<pid>/maps` diagnostics source-aware (`app_maps_zygisk_mod`, `app_maps_lsposed`, `app_maps_frida`, `app_maps_leaked`) so non-LSPosed Zygisk modules (such as `oh_my_keymint` or Play Integrity modules) get accurate Zygisk guidance instead of blaming LSPosed.
- Styled `.cat-pill` as a distinct badge with spacing before `<code>` so category labels never visually merge with `/data/adb/...` paths (e.g. `kernel/data/adb/...`).

## v2.0.3
- Fixed text overlapping on narrow mobile screens across **Inspect**, **Overlay**, and **Props** cards (`overflow-wrap: anywhere` on `.card-title`, `.mod-info`, `.mod-title-line strong`, `.score-top`, and bounded `<select>`/`<input>` widths).
- Redesigned **Inspect -> Scan All Apps** **Detail** button into an **inline expandable accordion** (`Detail` / `Close` in EN/ID/ZH) directly inside each app card with zero scroll jump to top, preserving expanded state across language switches.
- Unified `[props.conf]` backup key validation (`crate::props::is_valid_prop_key`) and added tracefs rollback cleanup if enabling `tracing_on` fails.

## v2.0.2
- Fixed `overlay` scanner top-level partition directory check to use `symlink_metadata` instead of `is_dir()`, preventing symlinked partition folders (e.g. `vendor -> /vendor`) from traversing stock partitions.
- Excluded modules queued for removal (`remove` marker) consistently in both `overlay` and `guard` module snapshots.
- Hardened `service.sh` single-instance guard to normalize NUL-delimited `/proc/<pid>/cmdline` and match `flyksu/service.sh` specifically (prevents false collision if a reused PID belongs to another module's `service.sh`), and enforced `umask 077` in `customize.sh`/`service.sh` before creating private files.

## v2.0.1
- Hardened `config export --out <custom_path>`, `atomic_write`, and `append_bounded_log` to create files with `0600` atomically via `OpenOptionsExt::mode(0o600)` (eliminates umask TOCTOU window and prevents world-readable custom backup files).
- Re-translated displayed Guard **Module Integrity Watcher** results automatically when switching WebUI language (`EN / ID / 中文`).
- Upgraded GitHub Actions CI to native Node 24 actions (`checkout@v7`, `upload-artifact@v7`, `action-gh-release@v3`) and expanded beginner reference documentation across EN / ID / 中文 READMEs.

## v2.0.0
- Added **1-Tap Quick Fix (`flyksu fix [--apply|check]`)** + **Quick Fix** button in WebUI **Audit** tab: runs safe `HIGH`-only `props sync`, kernel hardening (`dmesg_restrict=1`, `kptr_restrict=2`, `/data/adb 0700`), and turns off stray active `tracefs` (`tracing_on=0`) in one step with before/after score reporting.
- Added passive **Duplicate Play Integrity / PIF Module Conflict Check** (`pif_single` / `pif_conflict`) to `flyksu audit` to catch conflicting simultaneous PIF modules without touching keybox or secrets.
- Full EN / ID / 中文 WebUI translations and updated Quick Start & Troubleshooting documentation.

## v1.9.0
- Added **Audit & Batch Inspect Regression Diff (Before vs After Baseline)**:
  - `flyksu audit --save-baseline` and WebUI **Save Baseline** store a `0600` reference snapshot (`audit_baseline.state`); every subsequent audit automatically shows score delta, `+NEW` regressions, and `-FIXED` items.
  - `flyksu inspect --all --save-baseline` and WebUI **Inspect -> Save Baseline** store `inspect_baseline.state`; subsequent batch scans flag newly leaked running apps (`+NEW`) and only mark previously leaked apps `-FIXED` when confirmed running and `100/100` clean (no false resolves for closed apps).
- Added beginner-friendly step-by-step Baseline & Regression Diff guide across EN / ID / 中文 READMEs and full WebUI i18n parity.

## v1.8.0
- Added **Batch Multi-App Stealth Scan** (`flyksu inspect --all` + 1-tap **Scan All Apps** button in WebUI **Inspect** tab): scans all running user apps in one pass, ranks leaked apps (`score < 100`) at the top with clickable **Detail** drill-down.
- Added **Empirical Unprivileged (`uid=65534` / `nobody`) Audit Probe** inside `flyksu audit`: spawns a capability- and group-dropped `/system/bin/sh` probe when running as root to empirically verify `/system/bin/su` hidden, `/data/adb` blocked, `/proc/cmdline` & `/proc/bootconfig` blocked or spoofed clean, and `dmesg` blocked (`unpriv_probe_clean` / `unpriv_probe_leaked`).
- Updated EN / ID / 中文 WebUI translations and detailed GitHub documentation for both features.

## v1.7.1
- Fixed `inspect` unreadable `mountinfo` error using a distinct `app_mounts_unreadable` finding ID (prevents mislabeling failed reads as clean in WebUI) and narrowed `riru` maps matching to `libriru` to avoid substring false positives.
- Capped `guard verify` FNV-1a file hashing at 16 MiB (falling back to size+mtime for huge binaries) so integrity scans stay instant.
- Re-translated already-displayed Inspect cards automatically when switching WebUI language (`EN / ID / 中文`).

## v1.7.0
- Added **Per-App Stealth Inspector** (`flyksu inspect --list | <pkg|pid>` + new WebUI **Inspect** tab): reads a running app's own `/proc/<pid>/mountinfo`, bounded `/proc/<pid>/maps` (ignoring stock ART JIT memfd), `/proc/<pid>/environ` (leak keys only, never dumping secrets), `TracerPid`, and SELinux context with 0–100 score.
- Added **Custom Props Editor** (`flyksu props custom list|set|del` + WebUI **Props** tab card) to manage `/data/adb/flyksu/props.conf` rules with strict key/value validation.
- Added **Module Integrity Watcher** (`flyksu guard verify [--update]` + WebUI **Guard** tab controls): pure-Rust FNV-1a streaming digests over `/data/adb/modules/*` scripts & binaries to detect added, modified, or removed files against saved baseline.
- Full **EN / ID / 中文** translations and updated documentation across all 7 WebUI tabs.

## v1.6.0
- Added zero-terminal, zero-`/sdcard` WebUI Backup & Restore workflow: **Copy Backup** (`config export --stdout` to clipboard/textarea), **Import File** (Android system file picker), and **Restore from Text** (inline paste) backed by a pure-Rust RFC 4648 Base64 decoder (`config import --b64`) with strict 2-pass atomic validation.
- Kept private local backup/restore (`/data/adb/flyksu/backup.conf` `0600`) available in 1 tap alongside EN/ID/ZH translations.

## v1.5.1
- Hardened WebUI **Backup Config** / **Restore Config** to store backups exclusively inside root-only `/data/adb/flyksu/backup.conf` (`0600`) instead of shared `/sdcard/Download`, preventing storage-based filename/module-list exposure to non-root apps.
- Made `config import` strictly atomic (two-pass validate-before-write) with a 64 KB size cap so malformed backups never partially modify existing settings.

## v1.5.0
- Added passive duplicate Zygisk implementation conflict check in `audit` (`zygisk_single` / `zygisk_conflict`) to warn when >1 Zygisk implementation (`rezygisk`, `zygisksu`, `zygisk_next`, `neozygisk`) is active simultaneously.
- Added validated config backup & restore (`flyksu config export [--out <path>]` and `flyksu config import [--in <path>]`) plus 1-tap **Backup Config** / **Restore Config** buttons in WebUI Settings (`/sdcard/Download/flyksu-backup.conf`) with full EN/ID/ZH translations.

## v1.4.1
- Redesigned mobile portrait WebUI layout to prevent awkward badge/button wrapping across EN/ID/ZH: non-wrapping `.card-head` pins severity badges to top-right, two-row `.score-card` separates Score/Grade from full-width action buttons, topbar keeps actions on a single line with ellipsis subtitle, and added color-coded Grade badges (`A`–`F`) plus inset detail boxes.

## v1.4.0
- Added 16KB ELF page-size alignment (`-z max-page-size=16384`) for full Android 15/16+ 16KB page-size kernel compatibility.
- Added permission-aware `/proc/bootconfig` audit check for Android 12+ / GKI 5.10–6.6+ kernels with EN/ID/ZH WebUI translations.
- Extended stock read-only GKI partition prefixes (`/system_dlkm/`, `/vendor_dlkm/`, `/odm_dlkm/`, `/apex/`) in the overlay scanner.

## v1.3.1
- Fixed `watch --interval` > 1s polling to honor the requested interval in 1-second interruptible slices.
- Updated `flyksu status` to display `HIGH` vs total prop diffs and `guard status` CLI text to show `avc_delta` alongside total count.

## v1.3.0
- Added `flyksu harden [--apply]` command, 1-tap WebUI Harden button, and opt-in `auto_kernel_harden` boot setting (`dmesg_restrict=1`, `kptr_restrict=2`, `/data/adb` `0700`).
- Added USB Debugging (`adbd`) state check to `audit` (`adb_active` / `adb_inactive`) with EN/ID/ZH localization.
- Updated Guard WebUI tab to display both per-interval `avc_delta` and total AVC count alongside threshold.
- Updated `service.sh` fallback `boot-ok` to run only if `boot_count` is still non-zero after `boot-completed.sh`, eliminating redundant double boot-ok writes.

## v1.2.0
- Restored default `SIGPIPE` handling so piping `flyksu` output (e.g. `| head`) exits cleanly without Rust `Broken pipe` panic/tombstone aborts.
- Switched `guard avc-check` spike detection to per-interval AVC delta (`avc_delta`) with ring-buffer wrap handling instead of cumulative uptime count.
- Auto-reloaded Props tab immediately after `Sync Now` completes so fixed items clear without manual refresh.
- Added idempotent late-boot `auto_props_sync` pass in `boot-completed.sh`.
- Added `kernel.dmesg_restrict`, active `tracefs` (`tracing_on=1`), and `/data/local/tmp` stray root/debug artifact checks to `audit` with full EN/ID/ZH translations.

## v1.1.4
- Made `/proc/mounts` overlay scanner distinguish stock read-only OEM overlays (e.g. Xiaomi `mi_ext`/`pangu`, OnePlus `my_*`, Samsung `prism`/`optics` with strictly read-only stock `lowerdir=`) from root/module/writable overlays.
- Made `/proc/cmdline` audit permission-aware: restricted `0440`/`0400` `/proc/cmdline` (unreadable by non-root apps) reports `PASS` instead of a false `MEDIUM` warning, with localized EN/ID/ZH strings.

## v1.1.3
- Fixed topbar safe-area inset padding (`env(safe-area-inset-top)`) so the Refresh button is never blocked by the status bar in edge-to-edge KernelSU WebViews.
- Added visible loading state, live refresh timestamp, press animation, re-entry guard, and localized toast feedback on Refresh, Dry-Run, and Snapshot buttons.

## v1.1.2
- Localized all dynamic Audit findings (titles, hints, categories, severity badges), Props reasons/groups, Guard metadata, and Overlay state labels consistently across English (`EN`), Bahasa Indonesia (`ID`), and Simplified Chinese (`中文`).
- Added `reason_id` to `props` JSON output and distinct `mounts_exposed_susfs` ID in `audit` JSON output.

## v1.1.1
- Fixed `service.sh` PID tracking (`$!` instead of parent `$$`) and added `/proc/<pid>/cmdline` check to prevent PID reuse collisions after reboot.
- Made `audit` context-aware for `u:r:ksu` root shells (no false penalty on KernelSU virtual `/system/bin/su` or root shell `PATH`) and added partition fingerprint leak detection (`twrp`/`eng`/`userdebug`/`test-keys`).
- Refined `props check` and `props sync --apply` to separate high-priority leaks (`HIGH`) from stock OEM cross-partition differences (`INFO`, e.g. Xiaomi `missi`/vendor); default sync now safely fixes only `HIGH` items (`--all` opts into OEM diffs).

## v1.1.0
- Added full WebUI internationalization with live switcher and auto-detection: English (`EN`), Bahasa Indonesia (`ID`), and Simplified Chinese (`中文`).
- Added trilingual documentation (`README.md`, `README.id.md`, `README.zh-CN.md`).
- Hardened `localStorage` access for restricted WebViews and preserved active log source across language switches.

## v1.0.0
- Initial pure-Rust KernelSU module (`flyksu`, zero external crates).
- Added `audit` diagnostics with SUSFS detection, mount/SELinux/props/cmdline checks, and 0-100 scoring.
- Added `props check` and `props sync [--apply]` for cross-partition property consistency.
- Added Linux 4.14-compatible `watch` monitor (`mountinfo` diffs, `dmesg`/`logcat` AVC parser, optional RAII-guarded `tracefs`).
- Added `guard` bootloop & AVC protection with two-wave rescue escalation (`smart` -> `all`) and `recover`.
- Added `overlay` selective per-module `skip_mount` manager, conflict detector, and profiles.
- Added `config` and `logs` CLI commands plus 6-tab KernelSU WebUI.
