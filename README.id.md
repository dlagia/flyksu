# FlyKSU Guard & Diagnostics

[English](README.md) | **Bahasa Indonesia** | [简体中文](README.zh-CN.md)

Modul KernelSU serba-ada yang ditulis 100% dalam **Pure Rust (`std`, tanpa crate eksternal)** untuk perangkat Android `aarch64` (termasuk kernel Linux `4.14`).

## Fitur (`flyksu`)

1. **`flyksu audit`** — Diagnostik `/proc/mounts`, `SELinux`, deteksi SUSFS, izin `/data/adb`, variabel environment, properti boot, `/proc/cmdline`, dan `kptr_restrict` lengkap dengan skor 0–100 serta saran perbaikan.
2. **`flyksu props check | sync [--apply]`** — Cek konsistensi fingerprint, model/brand/device/manufacturer, security patch lintas partisi, serta properti boot (simulasi/dry-run secara default; sinkronisasi via `resetprop -n` bersifat opt-in).
3. **`flyksu watch`** — Pemantau ramah kernel `4.14`: diff `/proc/<pid>/mountinfo`, ekstraksi `avc: denied` dari `dmesg`/`logcat`, dan dukungan `tracefs` opsional dengan RAII + signal guard.
4. **`flyksu guard`** — Proteksi bootloop 2-tahap (`smart` menonaktifkan modul baru/berubah dulu; otomatis eskalasi ke `all` bila gagal berulang), monitoring lonjakan AVC, dan `guard recover`.
5. **`flyksu overlay`** — Pemindai mount per modul KSU, deteksi konflik berkas antar modul aktif, toggle `skip_mount`, serta profil (`stealth`, `full`, atau kustom).
6. **`flyksu config` & `flyksu logs`** — Pengaturan tervalidasi (`0600`) dan pembaca log terbatas untuk CLI maupun WebUI 6 tab (English / Bahasa Indonesia / 简体中文).

## Instalasi

1. Unduh `flyksu-v1.3.0-arm64.zip` dari [GitHub Releases](https://github.com/dlagia/flyksu/releases/latest).
2. Pasang melalui KernelSU Manager lalu reboot.
3. Buka WebUI FlyKSU atau tekan tombol Action.

## Build Lokal

```bash
chmod +x build.sh
./build.sh
```

Menghasilkan `dist/flyksu-v1.3.0-arm64.zip` dan berkas `.sha256`.

## Lisensi

[GNU General Public License v3.0 or later](LICENSE) (`dlagia`).
