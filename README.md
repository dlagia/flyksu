# FlyKSU Guard & Diagnostics

**English** | [Bahasa Indonesia](README.id.md) | [简体中文](README.zh-CN.md)

An all-in-one KernelSU module written 100% in **Pure Rust (`std`, zero external crates)** for `aarch64` Android devices, including Linux `4.14` kernels without eBPF CO-RE/BTF.

- Zero `/system` overlay footprint (`skip_mount` enabled).
- Single stripped 16KB-page-aligned Android bionic binary (`libc.so` + `libdl.so` only).
- Private `0700` state directory and `0600` config/state/log files in `/data/adb/flyksu`.
- Built-in 6-tab KernelSU WebUI with live **EN / ID / 中文** language switcher.

---

## Requirements

- Root manager: **KernelSU** (recommended), KernelSU-Next, APatch, or Magisk v20.4+
- Architecture: **`arm64-v8a` (`aarch64`)**
- Kernel: **Linux 4.14–6.6+ GKI** (Android 9–16+, including 16KB page-size devices)

---

## Installation, Upgrade & Uninstall

### Fresh Install
1. Download `flyksu-v1.4.0-arm64.zip` from [GitHub Releases](https://github.com/dlagia/flyksu/releases/latest).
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
4. Open **Props** -> tap **Sync Now** (fixes any `HIGH` leak immediately).
5. Open **Audit** -> tap **Harden** -> confirm score and findings.

---

## WebUI Guide (6 Tabs)

> **Note:** The top-right **Refresh** button re-scans the active tab; it does **not** reboot your device.

| Tab | What it does | Key buttons |
| --- | --- | --- |
| **Audit** | Scores system hygiene (0–100, Grade A–F): SUSFS, `/proc/mounts`, SELinux, virtual `su`, `/data/adb`, env, security props, recovery/debug fingerprint leaks, `adbd`, `/proc/cmdline`, `kptr_restrict`, `dmesg_restrict`, active `tracefs`, `/data/local/tmp`. | **Harden** (apply kernel hardening now), **Copy JSON** (copy report). |
| **Props** | Compares partition properties (`system`, `vendor`, `product`, `odm`, `bootimage`) and security flags. Separates `HIGH` leaks from stock OEM `INFO` diffs. | **Dry-Run** (refresh preview), **Sync Now** (applies `HIGH` items only via `resetprop -n` and auto-reloads). |
| **Watch** | Linux 4.14-safe snapshot of `/proc/self/mountinfo`, recent `avc: denied` counts from `dmesg`/`logcat`, and available `tracefs` tracepoints. | **Snapshot** (capture fresh state and append to `watch.jsonl`). |
| **Guard** | Displays boot failure counter, rescue wave, protected modules, rescue-disabled list, and per-interval `avc_delta` vs threshold. | **Reset Counter** (reset boot/wave counter), **Recover Modules** (re-enable modules disabled by Rescue). |
| **Overlay** | Scans all installed KSU modules for mountable partitions, file counts, and overlapping file conflicts between active modules. | **Skip Mount / Enable Mount** (per-module toggle), **Minimal Profile** (`skip_mount` all overlays), **Full Profile** (enable all overlays). Reboot required for mount changes. |
| **Settings** | Edits `flyksu.conf` and `guard.conf` with strict validation and views recent bounded logs. | **Save**, **Guard Log**, **Watch Log**. |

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
flyksu audit
flyksu props check
flyksu props sync                     # Dry-run (HIGH items only)
flyksu props sync --apply             # Safe apply (HIGH items only)
flyksu props sync --apply --all       # Apply HIGH + OEM INFO diffs
flyksu harden                         # Dry-run kernel hardening
flyksu harden --apply                 # Apply dmesg_restrict=1, kptr_restrict=2, /data/adb 0700
flyksu watch --once
flyksu watch --duration 10 --interval 2 [--pid <pid>] [--enable-tracefs]
flyksu guard status
flyksu guard reset
flyksu guard recover
flyksu guard avc-check
flyksu overlay list
flyksu overlay toggle <module_id> --skip-mount | --mount
flyksu overlay profile list
flyksu overlay profile save <name>
flyksu overlay profile apply <stealth|full|name>
flyksu config get
flyksu config set <key> <value>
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
| **Overlay Mount Conflict** (Overlay tab) | `OVERLAP` | Two active modules modify the same target file. Tap **Skip Mount** on one module (or disable it) and reboot. |

### Fastest Path to 100/100 (Grade A)
1. **Settings**: enable **Auto Props Sync on boot** + **Auto Kernel Hardening on boot** -> **Save**.
2. **Props**: tap **Sync Now**.
3. **Audit**: tap **Harden**.
4. Turn off **USB Debugging** when done debugging, keep `/data/local/tmp` clean, and minimize active overlays in **Overlay**.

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

Outputs `dist/flyksu-v1.4.0-arm64.zip` and `dist/flyksu-v1.4.0-arm64.zip.sha256`.

## License

[GNU General Public License v3.0 or later](LICENSE) (`dlagia`).
