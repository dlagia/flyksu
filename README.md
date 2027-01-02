# FlyKSU Guard & Diagnostics

**English** | [Bahasa Indonesia](README.id.md) | [简体中文](README.zh-CN.md)

An all-in-one KernelSU module written 100% in **Pure Rust (`std`, zero external crates)** for `aarch64` Android devices, including Linux `4.14` kernels without eBPF CO-RE/BTF.

- Zero `/system` overlay footprint (`skip_mount` enabled).
- Single stripped 16KB-page-aligned Android bionic binary (`libc.so` + `libdl.so` only).
- Private `0700` state directory and `0600` config/state/log files in `/data/adb/flyksu`.
- Built-in 7-tab KernelSU WebUI with live **EN / ID / 中文** language switcher.

### What FlyKSU Is (and Is Not) — In Plain Words
- **What FlyKSU IS**: A **health scanner, 1-tap fixer, and safety airbag** for rooted Android phones. It checks whether your system or running apps leak root/debug traces, fixes safe leaks in 1 tap, protects you from bad module bootloops, and detects file conflicts between modules.
- **What FlyKSU IS NOT**: It does **not** replace KernelSU, SUSFS, Zygisk/ReZygisk, or PlayIntegrityFix/TrickyStore. Instead, it **verifies** that those tools are configured cleanly and alerts you if anything conflicts or leaks.

---

## Requirements

- Root manager: **KernelSU** (recommended), KernelSU-Next, APatch, or Magisk v20.4+
- Architecture: **`arm64-v8a` (`aarch64`)**
- Kernel: **Linux 4.14–6.6+ GKI** (Android 9–16+, including 16KB page-size devices)

---

## Installation, Upgrade & Uninstall

### Fresh Install
1. Download `flyksu-v2.0.0-arm64.zip` from [GitHub Releases](https://github.com/dlagia/flyksu/releases/latest).
2. Flash the zip in KernelSU Manager.
3. Reboot once.

### Upgrading
- **Do not uninstall the old version.** Tap **Update** in KernelSU Manager or flash the new zip directly over the existing module, then reboot once.
- Existing settings and state in `/data/adb/flyksu/` are automatically preserved on upgrade.

### Uninstalling
- Removing the module in KernelSU Manager runs `uninstall.sh` and cleans up `/data/adb/flyksu/`.

---

## Quick Start (Recommended Daily Setup)

1. Open **KernelSU Manager -> Modules -> FlyKSU -> WebUI** (or tap the **Action** button for a quick CLI report).
2. Switch language in the top-right dropdown (`EN`, `ID`, `中文`).
3. Open **Settings**:
   - Set **Auto Props Sync on boot** to `On` (fixes `HIGH` fingerprint/security leaks automatically at boot without altering stock OEM props).
   - Set **Auto Kernel Hardening on boot** to `On` (applies `dmesg_restrict=1`, `kptr_restrict=2`, `/data/adb 0700`).
   - Add critical modules to **Protected Modules** if needed (comma-separated, e.g. `flyksu,rezygisk`; `flyksu` is always protected).
   - Tap **Save**.
4. Open **Audit** -> tap **Quick Fix** (applies safe `HIGH` prop sync + kernel hardening + stops stray `tracefs` in 1 tap) -> confirm `100/100 (Grade A)` -> tap **Save Baseline**.

---

## Detailed Feature Breakdown

### 1. Audit (`flyksu audit`)
Evaluates device hygiene with a 0–100 score (Grade A–F) without altering the system:
- **Kernel & Boot**: detects `SUSFS`, checks `/proc/cmdline` and `/proc/bootconfig` (permission-aware for `0440`/`0400`), `kernel.kptr_restrict`, `kernel.dmesg_restrict`, and active `tracefs` (`tracing_on=1`).
- **Mounts**: inspects `/proc/mounts` for root/module/writable overlays while ignoring stock read-only OEM/GKI partitions (`mi_ext`, `pangu`, `my_*`, `*_dlkm`, `apex`), and checks for duplicate active Zygisk implementations (`rezygisk`, `zygisksu`, `zygisk_next`, `neozygisk`).
- **SELinux & Filesystem**: confirms SELinux `Enforcing`, checks `/data/adb` (`0700`), detects stray `su`/Magisk paths (context-aware for KernelSU virtual `/system/bin/su`), and scans `/data/local/tmp` for leftover debug tools (`frida*`, `ksud`, `strace`, etc.).
- **Props & Environment**: verifies core verified-boot flags, catches leaked recovery/debug tags (`twrp`, `eng`, `userdebug`, `test-keys`) in partition fingerprints, checks USB Debugging (`adbd`), flags `LD_PRELOAD` leaks, and detects conflicting simultaneous Play Integrity / PIF modules (`playintegrityfix`, `playintegrityfork`, `playintegritynext`, `pif_inject`, `autopif2`).
- **1-Tap Quick Fix (`flyksu fix`)**: combines safe `HIGH`-only prop sync, kernel hardening (`dmesg_restrict=1`, `kptr_restrict=2`, `/data/adb 0700`), and turning off stray `tracing_on=0` into a single safe action.
- **Empirical Non-Root Probe (`uid=65534`)**: when running as root, spawns an isolated capability- and group-dropped `nobody` (`uid=65534`) shell probe to verify first-hand that `/system/bin/su` is hidden, `/data/adb` is blocked, `/proc/cmdline` & `/proc/bootconfig` are blocked or spoofed clean, and `dmesg` is blocked.
- **Regression Diff (`audit --save-baseline`)**: saves your clean audit state in `/data/adb/flyksu/audit_baseline.state` (`0600`) and automatically compares every future scan against it, flagging score changes, `+NEW` leaks, and `-FIXED` items.

### 1b. Per-App & Batch Stealth Inspector (`flyksu inspect`)
- Inspects a **running user app's own perspective** (`/proc/<pid>/mountinfo`, `/proc/<pid>/maps`, `/proc/<pid>/environ`, `TracerPid`, and SELinux domain) to verify that KSU umount, SUSFS, and Zygisk hiding are truly effective for that app.
- **Batch Scan All Apps (`flyksu inspect --all [--save-baseline]`)**: scans every running user app in a single pass, ranks any leaked apps (`score < 100`) at the top with leak tags, compares against your saved app baseline (`+NEW` newly leaked apps vs `-FIXED` apps verified running and `100/100` clean), and lets you tap **Detail** in the WebUI to drill into any app's full report.
- Never dumps arbitrary app environment values/secrets (checks only known root/injection keys) and ignores standard ART JIT memfd entries.

### 2. Property Consistency & Custom Rules (`flyksu props`)
- Scans `ro.build.fingerprint`, `ro.system.*`, `ro.vendor.*`, `ro.product.*`, `ro.odm.*`, `ro.bootimage.*`, and verified-boot properties.
- Classifies real leaks (`twrp`/`eng`/`test-keys`, insecure boot flags, custom `props.conf` rules) as **`HIGH`** and normal OEM cross-partition strings (e.g. Xiaomi `missi`) as **`INFO`**.
- **Safe Sync (`props sync --apply`)** fixes only `HIGH` items via `resetprop -n` so stock OEM ROM behavior stays intact (`--all` opts into `INFO` diffs).
- **Custom Rules (`props custom list|set|del`)**: add or remove validated overrides in `/data/adb/flyksu/props.conf` directly from the WebUI **Props** tab or CLI.

### 3. Safe Kernel Hardening (`flyksu harden`)
- Applies three low-risk, high-signal hardening settings on demand or at boot (`auto_kernel_harden=true`):
  - `kernel.dmesg_restrict=1` (blocks non-root apps from reading kernel logs).
  - `kernel.kptr_restrict=2` (hides kernel symbol addresses in `/proc/kallsyms`).
  - `chmod 0700 /data/adb` (blocks unprivileged traversal).

### 4. Kernel 4.14–6.6+ Watcher (`flyksu watch`)
- Works across Linux `4.14` through `6.6+` without requiring eBPF CO-RE/BTF.
- Tracks `/proc/<pid>/mountinfo` additions/removals, extracts and groups `avc: denied` lines from `dmesg`/`logcat`, and supports optional PID-filtered `tracefs` capture protected by an RAII + `SIGINT`/`SIGTERM` guard (always restores `tracing_on=0` on exit).
- Stores snapshots in bounded, auto-rotating `/data/adb/flyksu/watch.jsonl` (`0600`).

### 5. Bootloop & AVC Guard (`flyksu guard`)
- **Two-wave Bootloop Rescue**: counts incomplete boots at `post-fs-data` and resets at `boot-completed`. Wave 1 (`smart`) disables only newly added/modified modules; Wave 2 (`all-escalated`) disables all non-protected modules if boot still fails.
- **Protected Modules**: whitelist of module IDs (comma-separated, e.g. `flyksu,rezygisk`) that Rescue will **never** disable (`flyksu` is always protected; leave default `flyksu` if unsure so Rescue can recover from any bad module).
- **One-Tap Recovery (`guard recover`)**: re-enables all modules disabled by Rescue.
- **AVC Delta Monitor**: single-instance background `service.sh` checks **new** AVC denials per interval (`avc_delta`, ring-buffer wrap safe) against `avc_threshold` to avoid uptime false alarms.
- **Module Integrity Watcher (`guard verify [--update]`)**: computes streaming 64-bit FNV-1a digests of scripts and binaries across `/data/adb/modules/*` against a saved `0600` baseline (`module_integrity.state`) to catch added, modified, or removed files.

### 6. Selective Overlay Manager (`flyksu overlay`)
- Lists every KSU module's mountable partitions (`system`, `vendor`, `product`, `system_ext`, `odm`), file count, and active/skipped/disabled status (symlink-loop safe).
- **Conflict Detector**: highlights exact file paths modified by 2 or more active modules at the same time.
- **Toggle & Profiles**: toggles `skip_mount` per module or switches profiles (`stealth` = skip all overlays, `full` = enable all overlays, or custom saved profiles).

### 7. Config & Logs (`flyksu config` / `flyksu logs`)
- Strict allowlist + type/range validation for `flyksu.conf` and `guard.conf` with atomic `0600` writes.
- Validated backup & restore with zero terminal or `/sdcard` trace: **Copy Backup** (clipboard), **Import File** (Android file picker), **Restore from Text** (paste), plus private local backup (`/data/adb/flyksu/backup.conf` `0600`), all using 2-pass atomic validation.
- Bounded tail log reader for `guard.log` and `watch.jsonl` (max 200 lines per query).

---

## WebUI Guide (7 Tabs)

> **Note:** The top-right **Refresh** button re-scans the active tab; it does **not** reboot your device.

| Tab | What it does | Key buttons |
| --- | --- | --- |
| **Audit** | Scores system hygiene (0–100, Grade A–F): SUSFS, `/proc/mounts`, SELinux, virtual `su`, `/data/adb`, env, security props, recovery/debug fingerprint leaks, `adbd`, `/proc/cmdline`, `/proc/bootconfig`, `kptr_restrict`, `dmesg_restrict`, active `tracefs`, `/data/local/tmp`, duplicate Zygisk & Play Integrity modules, empirical `uid=65534` probe, and automatic **Regression Diff** vs saved baseline. | **Quick Fix**, **Harden**, **Save Baseline**, **Copy JSON**. |
| **Inspect** | Evaluates one running app or batch-scans **all running user apps** (`/proc/<pid>/mountinfo`, `maps`, `environ`, `TracerPid`, SELinux domain), ranks leaked apps first, and compares against saved app baseline (`+NEW` / `-FIXED`). | **Inspect App**, **Scan All Apps**, **Reload Apps**, **Save Baseline**, **Detail**. |
| **Props** | Compares partition properties (`system`, `vendor`, `product`, `odm`, `bootimage`), security flags, and manages custom `props.conf` rules. | **Dry-Run**, **Sync Now**, **Add / Update Rule**, **Delete**. |
| **Watch** | Linux 4.14-safe snapshot of `/proc/self/mountinfo`, recent `avc: denied` counts from `dmesg`/`logcat`, and available `tracefs` tracepoints. | **Snapshot** (capture fresh state and append to `watch.jsonl`). |
| **Guard** | Displays boot failure counter, rescue wave, protected modules, rescue-disabled list, and per-interval `avc_delta` vs threshold. | **Reset Counter** (reset boot/wave counter), **Recover Modules** (re-enable modules disabled by Rescue). |
| **Overlay** | Scans all installed KSU modules for mountable partitions, file counts, and overlapping file conflicts between active modules. | **Skip Mount / Enable Mount** (per-module toggle), **Minimal Profile** (`skip_mount` all overlays), **Full Profile** (enable all overlays). Reboot required for mount changes. |
| **Settings** | Edits `flyksu.conf` and `guard.conf` with strict validation and views recent bounded logs. | **Save**, **Guard Log**, **Watch Log**. |

### Menu Optimization & Real-World Benefits

| Menu | Optimal Setup / Action | Real-World Benefit |
| --- | --- | --- |
| **1. Audit** | Tap **Quick Fix** once to resolve safe `HIGH` leaks + hardening + stray `tracefs` together, verify `100/100 (Grade A)`, then tap **Save Baseline**. | Gets beginners to `100/100` in 1 tap without jumping across tabs, proves non-root isolation (`uid=65534`), catches duplicate Zygisk/PIF modules, and auto-alerts `+NEW` regressions. |
| **2. Inspect** | Launch your daily/sensitive apps, tap **Scan All Apps**, verify clean apps, and tap **Save Baseline** (tap **Detail** on any leaked app). | Audits every running app at once from each **app's own process view** and instantly spots newly leaked apps (`+NEW`) after Zygisk/LSPosed/SUSFS changes—zero guesswork. |
| **3. Props** | Tap **Sync Now** (safe `HIGH`-only mode) and add custom rules in `props.conf` only when specifically needed. | Eliminates leaked recovery/debug partition fingerprints and insecure boot flags while leaving stock OEM ROM props (`missi`, vendor strings) intact so ROM features never break. |
| **4. Watch** | Take a **Snapshot** after installing/updating modules; use CLI `--enable-tracefs` only for short debugging sessions. | Reveals hidden SELinux `avc: denied` spikes and mount changes across Linux `4.14–6.6+` without eBPF/BTF overhead; RAII + signal guard ensures zero leftover kernel tracing or battery drain. |
| **5. Guard** | Keep `rescue_mode=smart`, `max_boot_failures=3`, `protected_modules=flyksu`, and tap **Verify Modules** after module changes (then **Update Baseline** once confirmed safe). | Prevents bricking/wiping on bad module flashes via automatic 2-wave bootloop recovery, flags unexpected script/binary modifications, and avoids false uptime AVC alarms via per-interval delta. |
| **6. Overlay** | Check **Mount Conflicts**, tap **Skip Mount** on modules that don't need `/system` overlays, or switch to **Minimal Profile**. | Shrinks active overlay surface in `/proc/mounts`, prevents silent file-overwrite clashes between modules, and makes troubleshooting cleaner. |
| **7. Settings** | Turn `On` **Auto Props Sync** + **Auto Kernel Hardening**, keep **Auto-Disable on AVC Spike** `Off`, and use **Copy Backup** / **Backup Local**. | Keeps `100/100` hygiene automatically after every reboot with zero daily maintenance, and enables zero-terminal, zero-`/sdcard` config migration when changing ROMs or devices. |

---

### Every Button & Indicator Explained (Beginner Reference)

#### Top Bar (Always Visible)
- **`EN / ID / 中文`**: Switches the entire WebUI language immediately (saved automatically).
- **`Refresh`**: Re-reads live data for the currently open tab. It **never** reboots your phone.

#### Tab 1 — Audit (System Health Check)
- **Score (`0–100`) & Grade (`A–F`)**: Overall cleanliness score (`90–100 = A` is ideal).
- **`Quick Fix`**: Runs all safe fixes in 1 tap (fixes `HIGH` leaked properties + kernel hardening + stops leftover kernel tracing) and refreshes the score.
- **`Harden`**: Applies only the 3 kernel/folder locks (`dmesg_restrict=1`, `kptr_restrict=2`, `/data/adb 0700`).
- **`Save Baseline`**: Saves your current clean audit result as a reference photo so future updates automatically highlight new leaks (`+NEW`).
- **`Copy JSON`**: Copies the raw audit report to your clipboard for sharing or debugging.
- **Regression Check card**: Automatically compares today's scan against your saved baseline (`+NEW` = new leak appeared, `-FIXED` = old leak fixed).

#### Tab 2 — Inspect (App's-Eye View Check)
- **`Running App` dropdown / `Package / PID` box**: Choose any currently open app (or type its package name/PID).
- **`Inspect App`**: Checks that single app from its **own process view** across 5 checks: visible mounts (`mountinfo`), loaded libraries (`maps`), environment variables (`environ`), active debugger (`TracerPid`), and SELinux domain.
- **`Scan All Apps`**: Scans **every** running user app in one go and puts leaked apps (`score < 100`) at the top.
- **`Reload Apps`**: Refreshes the list of currently running user apps.
- **`Save Baseline`**: Scans all running apps and saves the clean reference list (`+NEW` / `-FIXED` on future scans).
- **`Detail`** *(on each batch row)*: Opens the full 5-check breakdown for that specific app.

#### Tab 3 — Props (System Property Consistency)
- **`Dry-Run`**: Previews property mismatches without changing anything.
- **`Sync Now`**: Safely fixes only **`HIGH`** leaked properties (like `twrp`/`eng`/`test-keys` in bootimage fingerprint or insecure boot flags) while leaving stock OEM **`INFO`** properties untouched.
- **`Custom Rules (props.conf)` -> `Property Key`, `Value`, `Add / Update Rule`, `Delete`**: Optional manual property overrides applied whenever you sync or reboot (leave empty if you do not need custom overrides).

#### Tab 4 — Watch (Live Kernel Monitor)
- **`Snapshot`**: Captures current mount count, recent SELinux `avc: denied` counts, and available kernel tracepoints (saved to `watch.jsonl`). Use after installing/updating modules to spot hidden SELinux errors.

#### Tab 5 — Guard (Bootloop Airbag & Integrity)
- **Status summary (`boot`, `wave`, `mode`, `rescues`, `Last AVC`)**: Shows failed boot counter, rescue stage, and new SELinux denials (`delta`) since the last check.
- **`Reset Counter`**: Manually resets the boot failure counter back to `0`.
- **`Recover Modules`**: Re-enables all modules that Bootloop Rescue automatically disabled.
- **`Verify Modules`** *(Module Integrity Watcher)*: Compares scripts and binaries inside `/data/adb/modules/` against your saved fingerprint baseline (`ADDED`, `MODIFIED`, `REMOVED`).
- **`Update Baseline`**: Accepts current module files as the new trusted integrity baseline (tap after you intentionally install/update a module).

#### Tab 6 — Overlay (Module Mount Manager)
- **`Mount Conflict` (`OVERLAP`)**: Warns when 2 or more active modules overwrite the exact same system file.
- **Module status badges**: `ACTIVE` (mounting files into system), `SKIP MOUNT` (module runs scripts only, no system overlay), `NO MOUNT` (module has no overlay files), `DISABLED` (module turned off).
- **`Skip Mount` / `Enable Mount`**: Toggles whether a specific module mounts files over `/system` (reboot required).
- **`Minimal Profile` / `Full Profile`**: Quickly sets all overlay modules to `skip_mount` (minimal footprint) or re-enables all mounts (reboot required).

#### Tab 7 — Settings (Automation, Backup & Logs)
- **`Save`**: Validates and saves all 8 configuration options (explained in the Settings table below).
- **`Backup Local` / `Restore Local`**: Saves or restores settings privately in `/data/adb/flyksu/backup.conf` (`0600`).
- **`Copy Backup` / `Import File` / `Restore from Text`**: Transfers settings to a new ROM/phone via clipboard, Android file picker, or pasted text with zero `/sdcard` trace.
- **`Guard Log` / `Watch Log`**: Shows recent rescue/AVC events or watch snapshots.

### How Baseline & Regression Diff Works (Beginner Guide)

Think of a **Baseline** as a saved "healthy reference photo" of your phone when everything is clean. You do not have to memorize 14 audit checks or dozens of apps.

1. **Save your baseline once when clean**:
   - In **Audit** tab: after reaching `100/100 (Grade A)` (or your desired clean state), tap **Save Baseline**.
   - In **Inspect** tab (optional): open your daily/sensitive apps, tap **Save Baseline** to record which running apps are clean.
2. **Whenever you install/update a KSU module, kernel, SUSFS, or Zygisk**:
   - Just open **Audit** (or tap **Scan All Apps** in **Inspect**). FlyKSU automatically compares today's result against your saved baseline.
3. **How to read the Regression Check card**:
   - **`Change: +0` / `No regressions`** (`PASS` green): Nothing broke—your setup is just as clean as before.
   - **`+NEW`** (`HIGH` orange): A **new leak appeared** after your update (for example, `props_fp_leaked` or a newly exposed app package). Fix that exact item immediately.
   - **`-FIXED`** (`PASS` green): An older issue or previously leaked app is now resolved. *(For apps, `-FIXED` only appears when that app is actually running and verified `100/100` clean—closed apps are never falsely marked fixed.)*
   - Once you intentionally accept a new clean state, tap **Save Baseline** again to update your reference snapshot.

### Settings Tab Explained (Beginner Guide)

| Setting Name in WebUI | Recommended | Plain-Language Meaning |
| --- | --- | --- |
| **Auto Props Sync on boot** | `On` | Automatically fixes high-risk leaked properties (like `twrp`/`eng`/`test-keys` in bootimage fingerprint) on every reboot without touching stock OEM ROM properties. |
| **Auto Kernel Hardening on boot** | `On` | Automatically hides kernel logs (`dmesg_restrict=1`), hides kernel memory addresses (`kptr_restrict=2`), and locks `/data/adb` (`0700`) on every reboot. |
| **Service AVC Interval (sec)** | `120` | How often (in seconds) the background guard checks kernel logs for sudden SELinux denial spikes. `120` seconds (2 minutes) is lightweight and battery-friendly. |
| **Max Boot Failures** | `3` | How many failed/incomplete boots in a row before Bootloop Rescue steps in to save your device. |
| **Rescue Mode** | `smart` | `smart` disables only newly installed or recently changed modules first (and automatically escalates to disabling all non-protected modules if boot still fails). `all` disables all non-protected modules immediately on the first rescue. |
| **AVC Spike Threshold** | `60` | An `AVC` (`avc: denied`) is a SELinux permission denial logged by the kernel. A broken module can flood hundreds of denials. This sets how many *new* denials in one check interval count as a spike. |
| **Auto-Disable on AVC Spike** | `Off` | When `On`, if new SELinux denials exceed the threshold, FlyKSU automatically disables newly added/changed modules (excluding Protected Modules). Keep `Off` for daily use so spikes are only logged to **Guard Log** without turning off modules unexpectedly. |
| **Protected Modules** | `flyksu` | Comma-separated whitelist of module folder IDs (e.g. `flyksu,rezygisk`) that Bootloop/AVC Rescue will **never** disable. Leave as `flyksu` if unsure so Rescue can recover from any faulty module. |

### How to Use Backup & Restore (WebUI)

Open **Settings -> Backup & Restore**:

1. **Quick local backup (same device)**:
   - Tap **Backup Local** to save all settings privately to `/data/adb/flyksu/backup.conf` (`0600`, invisible to non-root apps).
   - Tap **Restore Local** anytime to revert to that snapshot.
2. **Moving to a new phone or clean-flashing a ROM (no terminal, no `/sdcard` files)**:
   - **Before wiping / on old phone**: tap **Copy Backup**. The backup text is copied to your clipboard (and shown in the text box). Save it in Notes, Saved Messages, or a password manager.
   - **On new phone / after reinstall**: open **Settings -> Backup & Restore**, paste the saved text into the text box, and tap **Restore from Text**. All entries are validated atomically before applying.
3. **Restoring from a `.conf` / `.txt` file**:
   - Tap **Import File**, pick your saved `.conf` / `.txt` file using Android's file picker, and FlyKSU validates and restores it directly in memory via Base64 (zero temporary files created).

---

## Bootloop & AVC Guard Flow

1. `post-fs-data.sh` calls `flyksu guard boot-start` and increments `boot_count`.
2. When Android finishes booting (`sys.boot_completed=1`), `boot-completed.sh` calls `flyksu guard boot-ok`, resetting `boot_count=0`, `consecutive_rescues=0`, and saving a healthy module snapshot (`last_good_modules.state`).
3. If the device fails to complete boot more than `max_boot_failures` times (default `3`):
   - **Wave 1 (`smart`)**: disables only modules newly installed or modified since the last healthy boot.
   - **Wave 2 (`all-escalated`)**: if boot still fails without a `boot-ok`, disables all non-protected modules so the phone boots safely.
   - Every disabled module is recorded in `rescue_disabled.list` so you can restore them in one tap via **Recover Modules** or `flyksu guard recover`.
4. `service.sh` runs a single-instance background loop checking per-interval **AVC delta** (`avc_delta`) against `avc_threshold`.

---

## CLI Reference

Binary path: `/data/adb/modules/flyksu/bin/flyksu` (run as root via `su -c`).

```bash
# Global flags (place before subcommand):
#   --json                 Structured JSON output
#   --dry-run              Preview without modifying files/props
#   --state-dir <path>     Default: /data/adb/flyksu
#   --modules-dir <path>   Default: /data/adb/modules

flyksu status
flyksu audit [--save-baseline]        # System audit + auto diff vs saved baseline
flyksu fix [--apply | check]          # 1-step safe fix (HIGH props + harden + tracefs off)
flyksu inspect --list
flyksu inspect --all [--save-baseline] # Batch-scan all running user apps + baseline diff
flyksu inspect <package_or_pid>
flyksu props check
flyksu props sync                     # Dry-run (HIGH items only)
flyksu props sync --apply             # Safe apply (HIGH items only)
flyksu props sync --apply --all       # Apply HIGH + OEM INFO diffs
flyksu props custom list
flyksu props custom set <key> <value>
flyksu props custom del <key>
flyksu harden                         # Dry-run kernel hardening
flyksu harden --apply                 # Apply dmesg_restrict=1, kptr_restrict=2, /data/adb 0700
flyksu watch --once
flyksu watch --duration 10 --interval 2 [--pid <pid>] [--enable-tracefs]
flyksu guard status
flyksu guard reset
flyksu guard recover
flyksu guard avc-check
flyksu guard verify [--update]
flyksu overlay list
flyksu overlay toggle <module_id> --skip-mount | --mount
flyksu overlay profile list
flyksu overlay profile save <name>
flyksu overlay profile apply <stealth|full|name>
flyksu config get
flyksu config set <key> <value>
flyksu config export [--stdout | --out /data/adb/flyksu/backup.conf]
flyksu config import [--in /data/adb/flyksu/backup.conf | --b64 <base64>]
flyksu logs --source guard|watch --tail 50
```

---

## Configuration Files (`/data/adb/flyksu/`)

| File | Key | Default | Valid Values | Effect |
| --- | --- | --- | --- | --- |
| `flyksu.conf` | `auto_props_sync` | `false` | `true` / `false` | Run safe `props sync --apply` at `post-fs-data` and `boot-completed`. |
| `flyksu.conf` | `auto_kernel_harden` | `false` | `true` / `false` | Run `harden --apply` at `post-fs-data` and `boot-completed`. |
| `flyksu.conf` | `service_avc_interval` | `120` | `30..86400` (sec) | Interval for background `guard avc-check`. |
| `guard.conf` | `max_boot_failures` | `3` | `1..10` | Consecutive incomplete boots before triggering Rescue. |
| `guard.conf` | `rescue_mode` | `smart` | `smart` / `all` | `smart` targets new/changed modules first (escalates to `all` on wave 2). |
| `guard.conf` | `avc_threshold` | `60` | `5..10000` | New AVC denials per interval required to log a spike. |
| `guard.conf` | `auto_disable_on_avc` | `false` | `true` / `false` | Automatically disable new/changed modules on AVC spike (off by default). |
| `guard.conf` | `protected_modules` | `flyksu` | Comma-separated IDs | Modules never disabled by Rescue (`flyksu` is always included). |
| `props.conf` | `<prop.key>` | *(empty)* | `key=value` | Optional custom overrides applied during `props sync --apply`. |

---

## Fixing Audit Findings (Quick Remediation Guide)

Use this table to resolve every warning shown in the **Audit** or **Overlay** tab efficiently:

| Finding / ID | Severity | Exact Fix |
| --- | --- | --- |
| `props_fp_leaked` (`twrp`/`eng`/`test-keys` in partition fingerprint) | `HIGH` | Open **Props -> Sync Now** (`flyksu props sync --apply`). Enable **Auto Props Sync on boot** in **Settings -> Save** so it persists across reboots. |
| `props_security_mismatch` (`ro.debuggable`, `ro.boot.flash.locked`, etc.) | `HIGH` | Open **Props -> Sync Now** (`flyksu props sync --apply`). Add custom rules in `/data/adb/flyksu/props.conf` if needed. |
| `selinux_permissive` (SELinux Permissive) | `CRITICAL` | Switch back to Enforcing (`su -c setenforce 1`), find which module disables SELinux, and replace it with proper `sepolicy.rule` entries. |
| `data_adb_world` (`/data/adb` mode not `0700`) | `HIGH` | Open **Audit -> Harden** (`flyksu harden --apply`) and enable **Auto Kernel Hardening on boot** in **Settings**. |
| `dmesg_unrestricted` / `kptr_exposed` | `LOW` | Open **Audit -> Harden** (`flyksu harden --apply`) to set `dmesg_restrict=1` and `kptr_restrict=2`, then enable **Auto Kernel Hardening on boot**. |
| `mounts_exposed` / `mounts_exposed_susfs` | `HIGH`–`LOW` | Open **Overlay** -> tap **Skip Mount** on modules that do not need `/system` overlays (or apply **Minimal Profile**) -> reboot. Keep KernelSU **Unmount modules by default** enabled (plus SUSFS mount-hide if supported). |
| `fs_su_exposed` (stray `su`/`ksud`/`.magisk` paths) | `HIGH` | Delete stray files in `/data/local/tmp`, remove legacy `su` symlinks, and keep KernelSU root allowlist strictly to trusted apps. |
| `tmp_artifacts_found` (debug tools in `/data/local/tmp`) | `MEDIUM` | Clean up unused `ksud`, `magisk*`, `frida*`, `strace`, `gdbserver`, or `busybox` files from `/data/local/tmp`. |
| `cmdline_unlocked` / `cmdline_unlocked_susfs` | `MEDIUM`–`LOW` | Restrict `/proc/cmdline` (`0440`) or enable kernel-level `cmdline` spoofing in your SUSFS/KSU kernel manager. When mode is `0440`, non-root apps cannot read it and Audit reports `PASS`. |
| `adb_active` (USB Debugging active) | `LOW` | Turn off **USB Debugging** in Android **Developer Options** when not actively debugging. |
| `tracefs_active` (`tracing_on=1`) | `LOW` | Disable kernel tracing: `su -c 'echo 0 > /sys/kernel/tracing/tracing_on'`. |
| `env_leaked` (`LD_PRELOAD` / global `PATH`) | `HIGH`–`LOW` | Remove `LD_PRELOAD` or `/data/adb` exports from global init scripts or offending modules. |
| `unpriv_probe_leaked` (empirical `uid=65534` probe saw leak) | `HIGH` | Check which item reported `=exposed` in detail: run **Audit -> Quick Fix** (`dmesg`/`data_adb`), verify KernelSU hiding (`su`), and enable SUSFS/permission restriction (`cmdline`/`bootconfig`). |
| `pif_conflict` (2+ Play Integrity modules active) | `HIGH` | Disable duplicate Play Integrity / PIF modules in KernelSU Manager so only one implementation is active, then reboot. |
| **Overlay Mount Conflict** (Overlay tab) | `OVERLAP` | Two active modules modify the same target file. Tap **Skip Mount** on one module (or disable it) and reboot. |

### Fastest Path to 100/100 (Grade A)
1. **Settings**: enable **Auto Props Sync on boot** + **Auto Kernel Hardening on boot** -> **Save**.
2. **Audit**: tap **Quick Fix** -> confirm `100/100` -> tap **Save Baseline**.
3. Turn off **USB Debugging** when done debugging, keep `/data/local/tmp` clean, and minimize active overlays in **Overlay**.

---

## Complete File Map (What Every File Does)

### Module Files (`/data/adb/modules/flyksu/`)
| Path | Purpose |
| --- | --- |
| `bin/flyksu` | The single Pure-Rust binary that runs every audit, inspect, fix, watch, guard, overlay, and config command. |
| `skip_mount` | Tells KernelSU not to mount any overlay into `/system` (zero system footprint). |
| `module.prop` | Module name, version, description, and KernelSU auto-update link (`update.json`). |
| `customize.sh` | Runs once during flashing to check `arm64-v8a` architecture, preserve old settings, and set `0700`/`0755` permissions. |
| `post-fs-data.sh` | Runs early at boot: increments bootloop counter (`boot-start`) and optionally applies auto props sync / kernel hardening. |
| `service.sh` | Single-instance lightweight background loop that checks per-interval AVC spikes (`service_avc_interval`). |
| `boot-completed.sh` | Runs once Android reaches home screen: resets bootloop counter (`boot-ok`), snapshots healthy modules, and runs late-boot sync/hardening if enabled. |
| `action.sh` | Runs when you tap **Action** in KernelSU Manager to print a quick status + audit summary. |
| `uninstall.sh` | Runs when you remove FlyKSU to cleanly delete `/data/adb/flyksu/`. |
| `webroot/` | Contains the 7-tab WebUI (`index.html`, `style.css`, `app.js`). |

### Private State & Config Files (`/data/adb/flyksu/`, `0700` dir / `0600` files)
| File | Purpose |
| --- | --- |
| `flyksu.conf` | Main toggles (`auto_props_sync`, `auto_kernel_harden`, `service_avc_interval`). |
| `guard.conf` | Bootloop & AVC guard rules (`max_boot_failures`, `rescue_mode`, `avc_threshold`, `auto_disable_on_avc`, `protected_modules`). |
| `props.conf` | Optional custom `key=value` property overrides. |
| `guard.state` | Live boot failure counter, rescue wave, and last AVC count. |
| `last_good_modules.state` | Snapshot of modules from your last successful boot (used by `smart` rescue). |
| `rescue_disabled.list` | List of modules disabled by Rescue (used by 1-tap **Recover Modules**). |
| `module_integrity.state` | Saved FNV-1a file checksums for **Verify Modules**. |
| `audit_baseline.state` | Saved system audit reference for **Regression Check** (`+NEW` / `-FIXED`). |
| `inspect_baseline.state` | Saved batch app scan reference for **Inspect** regression diff. |
| `backup.conf` | Private local backup created by **Backup Local**. |
| `guard.log` / `watch.jsonl` | Bounded, auto-rotating logs read in **Settings -> Recent Logs**. |

---

## Beginner Glossary (Plain-Language Terms)

| Term | Plain-Language Meaning |
| --- | --- |
| **KernelSU (KSU)** | Kernel-level root manager that grants root only to allowed apps and unmounts module traces from normal apps by default. |
| **SUSFS** | Optional kernel patch layer that hides mounts, paths, and boot parameters from non-root apps directly inside the kernel. |
| **SELinux (`Enforcing` / `Permissive`)** | Android's built-in security lock. `Enforcing` = active and safe; `Permissive` = disabled (major red flag for apps and security). |
| **`AVC` (`avc: denied`)** | A kernel log message emitted whenever a process is blocked by SELinux. Occasional entries are normal; sudden floods indicate a broken module. |
| **Overlay / `skip_mount`** | Modules modify `/system` virtually by mounting an overlay. Adding `skip_mount` tells KSU not to mount that module's overlay, reducing visible mount traces. |
| **`resetprop`** | Tool built into KernelSU/Magisk used to adjust read-only Android properties in memory without modifying system partitions. |
| **Fingerprint** | A long device identity string (e.g. `Brand/Product/Device:...release-keys`). Custom recoveries sometimes leave `twrp`/`eng`/`test-keys` inside `ro.bootimage.build.fingerprint`. |
| **`TracerPid`** | A Linux process field showing whether a debugger/tracer (like `strace` or `frida`) is currently attached to an app (`0` = clean). |
| **Zygisk** | Framework that lets modules hook into Android apps. Running 2 Zygisk implementations at once causes conflicts and extra memory traces. |
| **PIF / Play Integrity** | Modules used to align Play Integrity checks. Running 2 PIF modules at once causes conflicts. |
| **Baseline** | A saved reference snapshot of your device when clean, used to automatically spot what changed later. |
| **`0700` / `0600`** | Strict Linux file permissions meaning **only `root`** can open the folder (`0700`) or read/write the file (`0600`); normal apps are completely blocked. |

---

## FAQ

**Do I need to uninstall the old version before updating?**
No. Flash the new zip directly over the old module or tap **Update** in KernelSU Manager, then reboot.

**Does the Refresh button reboot the phone?**
No. It only re-runs the check for the currently open WebUI tab.

**Why does `Props` show OEM differences (e.g. Xiaomi `missi` or Android 12 vendor) as `INFO`?**
Many stock OEM ROMs intentionally ship different strings across partitions. Default **Sync Now** only fixes `HIGH` leaks (such as `twrp`/`eng`/`test-keys` fingerprints or insecure boot flags) so stock ROM behavior is not disrupted.

**Why does root still see `androidboot.verifiedbootstate=orange` in `/proc/cmdline`?**
SUSFS spoofs `/proc/cmdline` for non-root apps while root (`uid=0`) reads the real kernel value. When `/proc/cmdline` permissions are `0440` or `0400`, non-root apps cannot read it and Audit reports `PASS`.

**Why are stock ROM overlays (e.g. `/mnt/vendor/mi_ext`) not flagged?**
Read-only stock OEM overlays with verified read-only `lowerdir=` layers are excluded from false alerts; any root, module, `/data/*`, or writable `upperdir=` overlay is immediately flagged.

**Does FlyKSU modify `/system`?**
No. FlyKSU ships with `skip_mount` and does not mount any overlay into `/system`.

---

## Local Build

```bash
chmod +x build.sh
./build.sh
```

Outputs `dist/flyksu-v2.0.0-arm64.zip` and `dist/flyksu-v2.0.0-arm64.zip.sha256`.

## License

[GNU General Public License v3.0 or later](LICENSE) (`dlagia`).
