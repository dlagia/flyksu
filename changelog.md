# Changelog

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
