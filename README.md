# FlyKSU Guard & Diagnostics

**English** | [Bahasa Indonesia](README.id.md) | [简体中文](README.zh-CN.md)

An all-in-one KernelSU module written 100% in **Pure Rust (`std`, zero external crates)** for `aarch64` Android devices (including Linux `4.14` kernels).

## Features (`flyksu`)

1. **`flyksu audit`** — Diagnostics for `/proc/mounts`, `SELinux`, SUSFS detection, `/data/adb` permissions, environment variables, boot properties, `/proc/cmdline`, and `kptr_restrict` with a 0–100 score and remediation hints.
2. **`flyksu props check | sync [--apply]`** — Cross-partition consistency checks for fingerprints, model/brand/device/manufacturer, security patch dates, and verified-boot properties (dry-run by default; opt-in `resetprop -n` sync).
3. **`flyksu watch`** — Linux 4.14-compatible monitor: `/proc/<pid>/mountinfo` diffing, `dmesg`/`logcat` `avc: denied` parser, and optional RAII + signal-guarded `tracefs` capture.
4. **`flyksu guard`** — Two-wave bootloop & AVC guard (`smart` disables newly added/modified modules first; escalates automatically to `all` on consecutive failures) with `guard recover`.
5. **`flyksu overlay`** — Per-module mount inventory, active file-overlap conflict detector, `skip_mount` toggling, and mount profiles (`stealth`, `full`, or custom).
6. **`flyksu config` & `flyksu logs`** — Strict allowlisted configuration (`0600`) and bounded log reader backing both CLI and the 6-tab WebUI (English / Bahasa Indonesia / 简体中文).

## Installation

1. Download `flyksu-v1.1.3-arm64.zip` from [GitHub Releases](https://github.com/dlagia/flyksu/releases/latest).
2. Flash in KernelSU Manager and reboot.
3. Open the FlyKSU WebUI or tap the Action button.

## Local Build

```bash
chmod +x build.sh
./build.sh
```

Outputs `dist/flyksu-v1.1.3-arm64.zip` and `.sha256`.

## License

[GNU General Public License v3.0 or later](LICENSE) (`dlagia`).
