# FlyKSU Guard & Diagnostics

[English](README.md) | **Bahasa Indonesia** | [简体中文](README.zh-CN.md)

Modul KernelSU serba-ada yang ditulis 100% dalam **Pure Rust (`std`, tanpa crate eksternal)** untuk perangkat Android `aarch64`, termasuk kernel Linux `4.14` tanpa eBPF CO-RE/BTF.

- Nol jejak overlay ke `/system` (`skip_mount` aktif).
- 1 binary Android bionic statis/minimalis (hanya link `libc.so` + `libdl.so`).
- Direktori state privat `0700` dan seluruh berkas config/state/log `0600` di `/data/adb/flyksu`.
- WebUI KernelSU 6 tab bawaan dengan pilihan bahasa live **EN / ID / 中文**.

---

## Persyaratan

- Manajer root: **KernelSU** (disarankan), KernelSU-Next, APatch, atau Magisk v20.4+
- Arsitektur: **`arm64-v8a` (`aarch64`)**
- Kernel: **Linux 4.14+** (Android 9+)

---

## Instalasi, Update & Hapus Modul

### Instalasi Baru
1. Unduh `flyksu-v1.3.1-arm64.zip` dari [GitHub Releases](https://github.com/dlagia/flyksu/releases/latest).
2. Flash zip melalui KernelSU Manager.
3. Reboot 1x.

### Update (Menimpa Versi Lama)
- **Tidak perlu menghapus modul lama.** Cukup tekan **Update** di KernelSU Manager atau langsung flash zip terbaru menimpa modul lama, lalu reboot 1x.
- Pengaturan dan state di `/data/adb/flyksu/` otomatis terjaga saat ditimpa.

### Menghapus Modul
- Menghapus modul di KernelSU Manager akan menjalankan `uninstall.sh` dan membersihkan `/data/adb/flyksu/`.

---

## Panduan Cepat (Setup Harian yang Disarankan)

1. Buka **KernelSU Manager -> Modul -> FlyKSU -> WebUI** (atau tekan tombol **Action** untuk ringkasan cepat).
2. Pilih bahasa di kanan atas (`EN`, `ID`, `中文`).
3. Buka tab **Pengaturan**:
   - Ubah **Sinkron Properti Otomatis saat Boot** menjadi `Aktif` (otomatis menutup leak properti `TINGGI` saat boot tanpa mengganggu properti bawaan OEM).
   - Ubah **Hardening Kernel Otomatis saat Boot** menjadi `Aktif` (menerapkan `dmesg_restrict=1`, `kptr_restrict=2`, `/data/adb 0700`).
   - Tambahkan modul penting ke **Modul Terlindungi** bila perlu (pisah koma, contoh: `flyksu,rezygisk`; `flyksu` selalu dilindungi).
   - Tekan **Simpan**.
4. Buka tab **Properti** -> tekan **Sinkronkan** (menutup leak `TINGGI` saat itu juga).
5. Buka tab **Audit** -> tekan **Hardening** -> periksa skor dan hasil pemeriksaan.

---

## Panduan WebUI (6 Tab)

> **Catatan:** Tombol **Muat Ulang** di pojok kanan atas berfungsi untuk **refresh/memindai ulang data tab aktif**, **bukan** untuk restart/reboot HP.

| Tab | Fungsi | Tombol Utama |
| --- | --- | --- |
| **Audit** | Memberi skor kebersihan sistem (0–100, Grade A–F): SUSFS, `/proc/mounts`, SELinux, `su` virtual, `/data/adb`, env, properti keamanan, leak fingerprint recovery/debug, `adbd`, `/proc/cmdline`, `kptr_restrict`, `dmesg_restrict`, `tracefs` aktif, `/data/local/tmp`. | **Hardening** (terapkan hardening kernel sekarang), **Salin JSON** (salin laporan). |
| **Properti** | Membandingkan properti antar partisi (`system`, `vendor`, `product`, `odm`, `bootimage`) dan flag keamanan. Memisahkan leak `TINGGI` dari variasi normal OEM `INFO`. | **Simulasi** (cek ulang tanpa ubah), **Sinkronkan** (hanya perbaiki item `TINGGI` via `resetprop -n` lalu muat ulang otomatis). |
| **Pantau** | Snapshot ramah kernel 4.14 untuk `/proc/self/mountinfo`, jumlah `avc: denied` dari `dmesg`/`logcat`, dan daftar tracepoint `tracefs`. | **Ambil Snapshot** (ambil data terbaru dan simpan ke `watch.jsonl`). |
| **Guard** | Menampilkan hitungan gagal boot, tahap rescue, modul terlindungi, daftar modul yang dinonaktifkan Rescue, serta `delta` + `total` AVC terhadap ambang. | **Reset Counter** (reset hitungan boot/tahap), **Pulihkan Modul** (aktifkan kembali modul yang sempat dinonaktifkan Rescue). |
| **Overlay** | Memindai semua modul KSU untuk partisi mount, jumlah berkas, dan deteksi konflik berkas yang saling timpa antar modul aktif. | **Lewati Mount / Aktifkan Mount** (toggle per modul), **Profil Minimal** (`skip_mount` semua overlay), **Profil Penuh** (aktifkan semua overlay). Perubahan mount berlaku setelah reboot. |
| **Pengaturan** | Mengubah `flyksu.conf` & `guard.conf` dengan validasi ketat serta melihat log terbaru. | **Simpan**, **Log Guard**, **Log Pantau**. |

---

## Cara Kerja Proteksi Bootloop & AVC

1. `post-fs-data.sh` menjalankan `flyksu guard boot-start` dan menaikkan `boot_count`.
2. Saat Android selesai boot (`sys.boot_completed=1`), `boot-completed.sh` menjalankan `flyksu guard boot-ok` untuk mereset `boot_count=0`, `consecutive_rescues=0`, dan menyimpan snapshot modul sehat (`last_good_modules.state`).
3. Jika boot gagal melebihi `max_boot_failures` (default `3`):
   - **Tahap 1 (`smart`)**: hanya menonaktifkan modul yang baru dipasang atau berubah sejak boot sehat terakhir.
   - **Tahap 2 (`all-escalated`)**: jika masih gagal boot tanpa `boot-ok`, otomatis eskalasi menonaktifkan semua modul non-terlindungi agar HP bisa masuk sistem.
   - Semua modul yang dinonaktifkan dicatat di `rescue_disabled.list` dan dapat dipulihkan 1 klik lewat **Pulihkan Modul** atau `flyksu guard recover`.
4. `service.sh` berjalan sebagai 1 proses latar ringan yang memantau **delta AVC baru** per interval (`avc_delta`) terhadap `avc_threshold`.

---

## Referensi CLI

Lokasi binary: `/data/adb/modules/flyksu/bin/flyksu` (jalankan sebagai root lewat `su -c`).

```bash
# Opsi global (letakkan sebelum subcommand):
#   --json                 Output JSON terstruktur
#   --dry-run              Simulasi tanpa mengubah berkas/properti
#   --state-dir <path>     Default: /data/adb/flyksu
#   --modules-dir <path>   Default: /data/adb/modules

flyksu status
flyksu audit
flyksu props check
flyksu props sync                     # Simulasi (hanya item HIGH)
flyksu props sync --apply             # Sinkron aman (hanya item HIGH)
flyksu props sync --apply --all       # Sinkron HIGH + perbedaan OEM INFO
flyksu harden                         # Simulasi hardening kernel
flyksu harden --apply                 # Terapkan dmesg_restrict=1, kptr_restrict=2, /data/adb 0700
flyksu watch --once
flyksu watch --duration 10 --interval 2 [--pid <pid>] [--enable-tracefs]
flyksu guard status
flyksu guard reset
flyksu guard recover
flyksu guard avc-check
flyksu overlay list
flyksu overlay toggle <id_modul> --skip-mount | --mount
flyksu overlay profile list
flyksu overlay profile save <nama>
flyksu overlay profile apply <stealth|full|nama>
flyksu config get
flyksu config set <kunci> <nilai>
flyksu logs --source guard|watch --tail 50
```

---

## Daftar Konfigurasi (`/data/adb/flyksu/`)

| Berkas | Kunci | Default | Nilai Valid | Fungsi |
| --- | --- | --- | --- | --- |
| `flyksu.conf` | `auto_props_sync` | `false` | `true` / `false` | Jalankan `props sync --apply` (mode aman) saat `post-fs-data` & `boot-completed`. |
| `flyksu.conf` | `auto_kernel_harden` | `false` | `true` / `false` | Jalankan `harden --apply` saat `post-fs-data` & `boot-completed`. |
| `flyksu.conf` | `service_avc_interval` | `120` | `30..86400` (dtk) | Interval pengecekan `guard avc-check` di latar belakang. |
| `guard.conf` | `max_boot_failures` | `3` | `1..10` | Jumlah gagal boot beruntun sebelum Rescue aktif. |
| `guard.conf` | `rescue_mode` | `smart` | `smart` / `all` | `smart` menyasar modul baru/berubah dulu (eskalasi ke `all` di tahap 2). |
| `guard.conf` | `avc_threshold` | `60` | `5..10000` | Ambang delta AVC baru per interval untuk mencatat lonjakan. |
| `guard.conf` | `auto_disable_on_avc` | `false` | `true` / `false` | Otomatis nonaktifkan modul baru/berubah saat lonjakan AVC (nonaktif secara default). |
| `guard.conf` | `protected_modules` | `flyksu` | ID modul pisah koma | Modul yang tidak pernah dinonaktifkan Rescue (`flyksu` selalu masuk). |
| `props.conf` | `<kunci.prop>` | *(kosong)* | `kunci=nilai` | Override properti kustom opsional saat `props sync --apply`. |

---

## Pertanyaan Umum (FAQ)

**Apakah perlu hapus modul lama sebelum update?**
Tidak. Langsung timpa dengan flash zip baru atau tekan tombol **Update** di KernelSU Manager, lalu reboot.

**Apakah tombol Muat Ulang itu me-restart HP?**
Bukan. Tombol **Muat Ulang** hanya memindai ulang data pada tab WebUI yang sedang dibuka.

**Kenapa properti bawaan OEM (misal Xiaomi `missi` atau vendor Android 12) bertanda `INFO`?**
Banyak ROM bawaan pabrik memang memiliki nilai berbeda antar partisi. Tombol **Sinkronkan** secara default hanya memperbaiki leak `TINGGI` (seperti fingerprint `twrp`/`eng`/`test-keys` atau flag boot tidak aman) agar fitur bawaan ROM tetap normal.

**Kenapa `/proc/cmdline` di root masih terlihat `orange` padahal spoof SUSFS sudah aktif?**
SUSFS menyamarkan `/proc/cmdline` untuk aplikasi non-root sementara root (`uid=0`) tetap melihat nilai asli kernel. Jika izin `/proc/cmdline` adalah `0440` atau `0400`, aplikasi biasa tidak dapat membacanya dan Audit menandainya `AMAN`.

**Kenapa overlay bawaan ROM (seperti `/mnt/vendor/mi_ext`) tidak dianggap leak?**
Overlay read-only bawaan ROM dengan `lowerdir=` khusus partisi stok dikecualikan dari false-positive; setiap overlay root, modul, `/data/*`, atau yang memiliki `upperdir=` tetap langsung ditandai.

**Apakah FlyKSU memodifikasi partisi `/system`?**
Tidak. FlyKSU memakai `skip_mount` dan tidak memasang overlay apa pun ke `/system`.

---

## Build Lokal

```bash
chmod +x build.sh
./build.sh
```

Menghasilkan `dist/flyksu-v1.3.1-arm64.zip` dan `dist/flyksu-v1.3.1-arm64.zip.sha256`.

## Lisensi

[GNU General Public License v3.0 or later](LICENSE) (`dlagia`).
