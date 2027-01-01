# FlyKSU Guard & Diagnostics

Modul KernelSU yang ditulis 100% dalam **Pure Rust (`std`, tanpa crate eksternal)** untuk Android `aarch64` (termasuk kernel `4.14`).

## Fitur (`flyksu`)

1. **`flyksu audit`** — Diagnostik `/proc/mounts`, `SELinux`, SUSFS, permission `/data/adb`, env var, boot props, `/proc/cmdline`, dan `kptr_restrict` (skor 0–100 + saran perbaikan).
2. **`flyksu props check | sync [--apply]`** — Cek konsistensi fingerprint, model/brand/device/manufacturer, security patch lintas partisi, serta boot properties (dry-run default).
3. **`flyksu watch`** — Pemantau ramah kernel `4.14`: diff `/proc/<pid>/mountinfo`, ekstraksi `avc: denied` dari `dmesg`/`logcat`, dan `tracefs` opsional dengan RAII + signal guard.
4. **`flyksu guard`** — Proteksi bootloop 2-tahap (`smart` untuk modul baru/berubah, lalu eskalasi otomatis ke `all` jika masih bootloop), monitoring lonjakan AVC, dan `guard recover`.
5. **`flyksu overlay`** — Pemindai mount per modul KSU, deteksi konflik file antar modul aktif, toggle `skip_mount`, dan profil (`stealth`, `full`, atau kustom).
6. **`flyksu config` & `flyksu logs`** — Manajemen konfigurasi tervalidasi (`0600`) dan pembacaan log terbatas untuk CLI maupun WebUI 6 tab.

## Build Lokal

```bash
chmod +x build.sh
./build.sh
```

Output: `dist/flyksu-v1.0.0-arm64.zip` dan `dist/flyksu-v1.0.0-arm64.zip.sha256`.

## Lisensi

GPL-3.0-or-later (`dlagia`).
