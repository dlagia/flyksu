# FlyKSU Guard & Diagnostics

[English](README.md) | **Bahasa Indonesia** | [简体中文](README.zh-CN.md)

Modul KernelSU serba-ada yang ditulis 100% dalam **Pure Rust (`std`, tanpa crate eksternal)** untuk perangkat Android `aarch64`, termasuk kernel Linux `4.14` tanpa eBPF CO-RE/BTF.

- Nol jejak overlay ke `/system` (`skip_mount` aktif).
- 1 binary Android bionic minimalis berpenyelarasan 16KB page-size (hanya link `libc.so` + `libdl.so`).
- Direktori state privat `0700` dan seluruh berkas config/state/log `0600` di `/data/adb/flyksu`.
- WebUI KernelSU 7 tab bawaan dengan pilihan bahasa live **EN / ID / 中文**.

### Apa Itu FlyKSU (dan Apa yang Bukan)? — Bahasa Sederhana
- **FlyKSU ADALAH**: **Dokter kesehatan, tombol perbaikan 1-klik, dan airbag anti-bootloop** untuk HP root KernelSU. Ia mengecek apakah sistem atau aplikasi yang berjalan membocorkan jejak root/debug, menutup kebocoran aman dalam 1 klik, menyelamatkan HP saat modul bermasalah bikin bootloop, dan mendeteksi bentrok file antar modul.
- **FlyKSU BUKAN**: Pengganti KernelSU, SUSFS, Zygisk/ReZygisk, atau PlayIntegrityFix/TrickyStore. FlyKSU justru **memverifikasi** apakah semua alat tersebut sudah bekerja rapi dan langsung memberi tahu bila ada yang bentrok atau bocor.

---

## Persyaratan

- Manajer root: **KernelSU** (disarankan), KernelSU-Next, APatch, atau Magisk v20.4+
- Arsitektur: **`arm64-v8a` (`aarch64`)**
- Kernel: **Linux 4.14–6.6+ GKI** (Android 9–16+, termasuk perangkat 16KB page-size)

---

## Instalasi, Update & Hapus Modul

### Instalasi Baru
1. Unduh `flyksu-v2.0.1-arm64.zip` dari [GitHub Releases](https://github.com/dlagia/flyksu/releases/latest).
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
4. Buka tab **Audit** -> tekan **Perbaiki Cepat** (otomatis menjalankan sinkron properti `TINGGI` + hardening kernel + matikan `tracefs` lupa aktif dalam 1 klik) -> pastikan `100/100 (Grade A)` -> tekan **Simpan Baseline**.

---

## Penjelasan Rinci Setiap Fungsi

### 1. Audit (`flyksu audit`)
Menilai kebersihan sistem dengan skor 0–100 (Grade A–F) tanpa mengubah sistem:
- **Kernel & Boot**: mendeteksi `SUSFS`, memeriksa `/proc/cmdline` dan `/proc/bootconfig` (peka izin `0440`/`0400`), `kernel.kptr_restrict`, `kernel.dmesg_restrict`, serta `tracefs` aktif (`tracing_on=1`).
- **Mount**: memeriksa `/proc/mounts` untuk overlay root/modul/writable sambil mengabaikan partisi stok read-only bawaan OEM/GKI (`mi_ext`, `pangu`, `my_*`, `*_dlkm`, `apex`), serta mendeteksi konflik implementasi Zygisk ganda (`rezygisk`, `zygisksu`, `zygisk_next`, `neozygisk`).
- **SELinux & Sistem Berkas**: memastikan SELinux `Enforcing`, memeriksa izin `/data/adb` (`0700`), mendeteksi sisa path `su`/Magisk (peka terhadap `/system/bin/su` virtual KernelSU), serta memindai `/data/local/tmp` dari alat debug sisa (`frida*`, `ksud`, `strace`, dll.).
- **Properti & Environment**: memverifikasi flag verified-boot inti, menangkap tag recovery/debug (`twrp`, `eng`, `userdebug`, `test-keys`) pada fingerprint partisi, mengecek USB Debugging (`adbd`), menandai kebocoran `LD_PRELOAD`, dan mendeteksi konflik modul Play Integrity / PIF ganda (`playintegrityfix`, `playintegrityfork`, `playintegritynext`, `pif_inject`, `autopif2`).
- **Perbaiki Cepat 1-Klik (`flyksu fix`)**: menggabungkan sinkron properti aman khusus `HIGH`, hardening kernel (`dmesg_restrict=1`, `kptr_restrict=2`, `/data/adb 0700`), dan mematikan `tracing_on=0` yang lupa aktif dalam 1 langkah aman.
- **Uji Empiris Non-Root (`uid=65534`)**: saat berjalan sebagai root, otomatis menjalankan proses terisolasi `nobody` (`uid=65534`, hak & grup diturunkan penuh) untuk membuktikan langsung apakah `/system/bin/su` tersembunyi, `/data/adb` terblokir, `/proc/cmdline` & `/proc/bootconfig` terblokir atau tersamar bersih, dan `dmesg` terblokir.
- **Perbandingan Baseline / Regresi (`audit --save-baseline`)**: menyimpan patokan kondisi bersih di `/data/adb/flyksu/audit_baseline.state` (`0600`) dan otomatis membandingkan setiap scan berikutnya (selisih skor, temuan `+BARU`, dan `-BERES`).

### 1b. Inspeksi Stealth per Aplikasi & Massal (`flyksu inspect`)
- Memeriksa **sudut pandang aplikasi yang sedang berjalan** (`/proc/<pid>/mountinfo`, `/proc/<pid>/maps`, `/proc/<pid>/environ`, `TracerPid`, dan domain SELinux) untuk membuktikan apakah KSU umount, SUSFS, & Zygisk hiding benar-benar efektif di proses app tersebut.
- **Pindai Semua Aplikasi (`flyksu inspect --all [--save-baseline]`)**: memindai seluruh aplikasi user yang sedang berjalan sekaligus dalam 1 klik, mengurutkan aplikasi yang bocor (`skor < 100`) paling atas, membandingkan terhadap baseline aplikasi tersimpan (`+BARU` bocor vs `-BERES` yang dipastikan aktif & `100/100`), dan tombol **Detail** untuk membuka laporan lengkap tiap aplikasi.
- Tidak pernah mencetak nilai/rahasia env aplikasi (hanya mengecek nama kunci root/injeksi) dan mengabaikan `memfd` ART JIT standar.

### 2. Konsistensi Properti & Aturan Kustom (`flyksu props`)
- Memindai `ro.build.fingerprint`, `ro.system.*`, `ro.vendor.*`, `ro.product.*`, `ro.odm.*`, `ro.bootimage.*`, dan properti keamanan boot.
- Memisahkan leak nyata (`twrp`/`eng`/`test-keys`, flag boot tidak aman, aturan kustom `props.conf`) sebagai **`TINGGI` (`HIGH`)** dari variasi normal bawaan OEM (misal Xiaomi `missi`) sebagai **`INFO`**.
- **Sinkronisasi Aman (`props sync --apply`)** hanya memperbaiki item `HIGH` lewat `resetprop -n` agar perilaku bawaan ROM tetap utuh (`--all` bila ingin menyamakan `INFO` juga).
- **Aturan Kustom (`props custom list|set|del`)**: tambah/hapus override tervalidasi di `/data/adb/flyksu/props.conf` langsung dari tab **Properti** WebUI atau CLI.

### 3. Hardening Kernel Aman (`flyksu harden`)
- Menerapkan 3 pengaturan keamanan berisiko nol secara manual atau otomatis saat boot (`auto_kernel_harden=true`):
  - `kernel.dmesg_restrict=1` (mencegah aplikasi non-root membaca log kernel).
  - `kernel.kptr_restrict=2` (menyembunyikan alamat simbol kernel di `/proc/kallsyms`).
  - `chmod 0700 /data/adb` (mencegah akses direktori tanpa hak akses).

### 4. Pemantau Kernel 4.14–6.6+ (`flyksu watch`)
- Bekerja dari Linux `4.14` hingga `6.6+` tanpa perlu eBPF CO-RE/BTF.
- Melacak perubahan `/proc/<pid>/mountinfo`, mengekstrak & mengelompokkan `avc: denied` dari `dmesg`/`logcat`, serta mendukung capture `tracefs` per PID dengan pelindung RAII + `SIGINT`/`SIGTERM` (selalu mematikan `tracing_on=0` saat keluar).
- Menyimpan snapshot ke `/data/adb/flyksu/watch.jsonl` (`0600`) dengan rotasi ukuran terbatas.

### 5. Proteksi Bootloop & AVC (`flyksu guard`)
- **Rescue Bootloop 2-Tahap**: menghitung gagal boot di `post-fs-data` dan mereset di `boot-completed`. Tahap 1 (`smart`) hanya menonaktifkan modul baru/berubah; Tahap 2 (`all-escalated`) menonaktifkan semua modul non-terlindungi jika masih gagal boot.
- **Modul Terlindungi (`protected_modules`)**: daftar pengecualian (whitelist) ID modul dipisah koma (misal `flyksu,rezygisk`) agar **tidak pernah dinonaktifkan** oleh Rescue (`flyksu` selalu masuk otomatis; jika ragu biarkan default `flyksu` agar Rescue bisa mengamankan semua modul bermasalah).
- **Pemulihan 1-Klik (`guard recover`)**: mengaktifkan kembali seluruh modul yang sempat dinonaktifkan oleh Rescue.
- **Monitor Delta AVC**: `service.sh` tunggal di latar memeriksa **penambahan AVC baru** per interval (`avc_delta`, aman saat ring-buffer penuh) terhadap `avc_threshold` sehingga tidak false-positive saat uptime lama.
- **Pemantau Integritas Modul (`guard verify [--update]`)**: menghitung digest streaming FNV-1a 64-bit atas skrip & binary di `/data/adb/modules/*` dibanding baseline `0600` (`module_integrity.state`) untuk mendeteksi berkas baru, berubah, atau terhapus.

### 6. Manajer Overlay Selektif (`flyksu overlay`)
- Mendata setiap modul KSU: partisi mount (`system`, `vendor`, `product`, `system_ext`, `odm`), jumlah berkas, dan status aktif/skip/nonaktif (aman dari symlink loop).
- **Detektor Konflik**: menandai jalur berkas yang ditimpa secara bersamaan oleh 2 atau lebih modul aktif.
- **Toggle & Profil**: ubah `skip_mount` per modul atau terapkan profil (`stealth` = lewati semua overlay, `full` = aktifkan semua overlay, atau profil kustom).

### 7. Konfigurasi & Log (`flyksu config` / `flyksu logs`)
- Validasi allowlist + rentang nilai ketat untuk `flyksu.conf` dan `guard.conf` dengan penulisan atomik `0600`.
- Backup & pemulihan tervalidasi tanpa terminal & tanpa jejak di `/sdcard`: **Salin Backup** (clipboard), **Import File** (Android file picker), **Pulihkan dari Teks** (tempel teks), plus backup lokal privat (`/data/adb/flyksu/backup.conf` `0600`) dengan validasi atomik 2-tahap.
- Pembaca log ekor terbatas untuk `guard.log` dan `watch.jsonl` (maks 200 baris per permintaan).

---

## Panduan WebUI (7 Tab)

> **Catatan:** Tombol **Muat Ulang** di pojok kanan atas berfungsi untuk **refresh/memindai ulang data tab aktif**, **bukan** untuk restart/reboot HP.

| Tab | Fungsi | Tombol Utama |
| --- | --- | --- |
| **Audit** | Memberi skor kebersihan sistem (0–100, Grade A–F): SUSFS, `/proc/mounts`, SELinux, `su` virtual, `/data/adb`, env, properti keamanan, leak fingerprint recovery/debug, `adbd`, `/proc/cmdline`, `/proc/bootconfig`, `kptr_restrict`, `dmesg_restrict`, `tracefs` aktif, `/data/local/tmp`, dobel Zygisk & Play Integrity, uji empiris non-root `uid=65534`, dan **Perbandingan Baseline** otomatis. | **Perbaiki Cepat**, **Hardening**, **Simpan Baseline**, **Salin JSON**. |
| **Inspeksi** | Memeriksa 1 aplikasi atau memindai massal **semua aplikasi user yang berjalan** (`/proc/<pid>/mountinfo`, `maps`, `environ`, `TracerPid`, SELinux), mengurutkan yang bocor di atas, dan membandingkan terhadap baseline (`+BARU` / `-BERES`). | **Inspeksi App**, **Pindai Semua**, **Muat Daftar App**, **Simpan Baseline**, **Detail**. |
| **Properti** | Membandingkan properti antar partisi (`system`, `vendor`, `product`, `odm`, `bootimage`), flag keamanan, dan mengelola aturan kustom `props.conf`. | **Simulasi**, **Sinkronkan**, **Tambah / Simpan Aturan**, **Hapus**. |
| **Pantau** | Snapshot ramah kernel 4.14 untuk `/proc/self/mountinfo`, jumlah `avc: denied` dari `dmesg`/`logcat`, dan daftar tracepoint `tracefs`. | **Ambil Snapshot** (ambil data terbaru dan simpan ke `watch.jsonl`). |
| **Guard** | Menampilkan hitungan gagal boot, tahap rescue, modul terlindungi, daftar modul yang dinonaktifkan Rescue, serta `delta` + `total` AVC terhadap ambang. | **Reset Counter** (reset hitungan boot/tahap), **Pulihkan Modul** (aktifkan kembali modul yang sempat dinonaktifkan Rescue). |
| **Overlay** | Memindai semua modul KSU untuk partisi mount, jumlah berkas, dan deteksi konflik berkas yang saling timpa antar modul aktif. | **Lewati Mount / Aktifkan Mount** (toggle per modul), **Profil Minimal** (`skip_mount` semua overlay), **Profil Penuh** (aktifkan semua overlay). Perubahan mount berlaku setelah reboot. |
| **Pengaturan** | Mengubah `flyksu.conf` & `guard.conf` dengan validasi ketat serta melihat log terbaru. | **Simpan**, **Log Guard**, **Log Pantau**. |

### Optimasi & Manfaat Nyata Setiap Menu

| Menu | Langkah Optimasi Terbaik | Manfaat Nyata |
| --- | --- | --- |
| **1. Audit** | Tekan **Perbaiki Cepat** 1x untuk membereskan properti `TINGGI` + hardening + `tracefs` sekaligus, pastikan `100/100 (Grade A)`, lalu tekan **Simpan Baseline**. | Membawa pemula ke `100/100` dalam 1 klik tanpa bolak-balik tab, membuktikan isolasi non-root (`uid=65534`), menangkap konflik Zygisk/PIF ganda, dan otomatis memberi tanda `+BARU` jika ada regresi. |
| **2. Inspeksi** | Buka aplikasi harian/sensitif, tekan **Pindai Semua**, pastikan bersih, lalu tekan **Simpan Baseline** (tekan **Detail** pada app yang bocor). | Mengaudit seluruh aplikasi aktif sekaligus dari **sudut pandang proses masing-masing app** dan langsung menangkap app yang baru bocor (`+BARU`) setelah ubah Zygisk/LSPosed/SUSFS tanpa tebak-tebakan. |
| **3. Properti** | Tekan **Sinkronkan** (mode aman khusus `TINGGI`), dan isi **Aturan Kustom** (`props.conf`) hanya bila memang perlu. | Menutup leak fingerprint recovery/debug dan flag boot tidak aman tanpa menyentuh properti bawaan OEM (`missi`, vendor), sehingga fitur bawaan ROM tetap normal 100%. |
| **4. Pantau** | Ambil **Snapshot** setelah pasang/update modul baru; gunakan CLI `--enable-tracefs` hanya saat debugging singkat. | Menampilkan lonjakan `avc: denied` SELinux dan perubahan mount dari kernel `4.14–6.6+` tanpa perlu eBPF/BTF; RAII + signal guard menjamin tracing selalu mati kembali (hemat baterai & nol jejak). |
| **5. Guard** | Biarkan `rescue_mode=smart`, `max_boot_failures=3`, `protected_modules=flyksu`; jalankan **Cek Integritas** setelah ubah modul (lalu **Perbarui Baseline** bila aman). | Mencegah bootloop/wipe data lewat penyelamatan otomatis 2-tahap, mendeteksi skrip/binary modul yang berubah diam-diam, dan bebas false alarm berkat hitungan delta AVC per interval. |
| **6. Overlay** | Cek **Konflik Mount**, tekan **Lewati Mount** pada modul yang tidak perlu overlay `/system`, atau pakai **Profil Minimal**. | Memperkecil jejak overlay aktif di `/proc/mounts`, mencegah bentrok file antar modul aktif, dan mempermudah isolasi modul bermasalah. |
| **7. Pengaturan** | Aktifkan **Sinkron Properti Otomatis** + **Hardening Kernel Otomatis**, biarkan **Nonaktifkan Otomatis saat Lonjakan AVC** `Nonaktif`, dan gunakan **Salin Backup** / **Backup Lokal**. | Menjaga skor `100/100` secara otomatis setiap reboot tanpa repot harian, serta memudahkan pindah ROM/HP tanpa terminal dan tanpa file sisa di `/sdcard`. |

---

### Penjelasan Lengkap Setiap Tombol & Indikator (Panduan Pemula)

#### Bilah Atas (Selalu Terlihat)
- **`EN / ID / 中文`**: Mengganti bahasa seluruh tampilan WebUI secara langsung (tersimpan otomatis).
- **`Muat Ulang`**: Memindai ulang data terbaru pada tab yang sedang dibuka. **Bukan** tombol restart/reboot HP.

#### Tab 1 — Audit (Pemeriksaan Kesehatan Sistem)
- **Skor (`0–100`) & Grade (`A–F`)**: Nilai kebersihan sistem secara keseluruhan (`90–100 = Grade A` paling ideal).
- **`Perbaiki Cepat`**: Menjalankan semua perbaikan aman dalam **1 klik** (sinkron properti `TINGGI` + hardening kernel + matikan `tracefs` lupa aktif) lalu langsung menghitung ulang skor.
- **`Hardening`**: Hanya menerapkan 3 kunci keamanan kernel/folder (`dmesg_restrict=1`, `kptr_restrict=2`, `/data/adb 0700`).
- **`Simpan Baseline`**: Menyimpan hasil audit bersih saat ini sebagai "foto patokan" agar setiap update modul/kernel ke depan otomatis menandai kebocoran baru (`+BARU`).
- **`Salin JSON`**: Menyalin hasil audit lengkap ke clipboard untuk dibagikan atau dicek lebih lanjut.
- **Kartu Perbandingan Baseline**: Otomatis membandingkan hasil hari ini dengan patokan tersimpan (`+BARU` = muncul kebocoran baru, `-BERES` = masalah lama sudah teratasi).

#### Tab 2 — Inspeksi (Cek dari Sudut Pandang Aplikasi)
- **Dropdown `Aplikasi Berjalan` / kolom `Paket / PID`**: Pilih aplikasi yang sedang terbuka (atau ketik nama paket/PID-nya).
- **`Inspeksi App`**: Memeriksa 1 aplikasi langsung dari **mata proses aplikasi itu sendiri** lewat 5 cek: mount terlihat (`mountinfo`), library di memori (`maps`), variabel env (`environ`), debugger menempel (`TracerPid`), dan domain SELinux.
- **`Pindai Semua`**: Memindai **seluruh** aplikasi user yang sedang berjalan sekaligus dan menaruh aplikasi yang bocor (`skor < 100`) di paling atas.
- **`Muat Daftar App`**: Menyegarkan daftar aplikasi user yang sedang aktif berjalan.
- **`Simpan Baseline`**: Memindai semua aplikasi berjalan lalu menyimpannya sebagai patokan (`+BARU` / `-BERES` di pemindaian berikutnya).
- **`Detail`** *(di tiap baris hasil massal)*: Membuka rincian lengkap 5 cek untuk aplikasi tersebut.

#### Tab 3 — Properti (Konsistensi Properti Sistem)
- **`Simulasi`**: Melihat daftar perbedaan properti tanpa mengubah apa pun.
- **`Sinkronkan`**: Memperbaiki secara aman khusus properti **`TINGGI`** (misal `twrp`/`eng`/`test-keys` pada fingerprint bootimage atau flag boot tidak aman) tanpa menyentuh properti bawaan OEM (**`INFO`**).
- **`Aturan Kustom (props.conf)` -> `Kunci Properti`, `Nilai`, `Tambah / Simpan Aturan`, `Hapus`**: Override manual opsional yang ikut diterapkan saat sinkron/boot (kosongkan saja bila tidak butuh aturan khusus).

#### Tab 4 — Pantau (Monitor Kernel Langsung)
- **`Ambil Snapshot`**: Mengambil data jumlah mount saat ini, ringkasan `avc: denied` SELinux terbaru, dan daftar tracepoint kernel (tersimpan ke `watch.jsonl`). Cocok dipakai setelah pasang/update modul untuk melihat error SELinux tersembunyi.

#### Tab 5 — Guard (Airbag Anti-Bootloop & Integritas Modul)
- **Ringkasan status (`boot`, `tahap`, `mode`, `penyelamatan`, `AVC terakhir`)**: Menampilkan hitungan gagal boot, tahap rescue, dan lonjakan penolakan SELinux baru (`delta`) per interval.
- **`Reset Counter`**: Mereset hitungan gagal boot kembali ke `0` secara manual.
- **`Pulihkan Modul`**: Mengaktifkan kembali semua modul yang sempat dinonaktifkan otomatis oleh Penyelamatan Bootloop.
- **`Cek Integritas`** *(Pemantau Integritas Modul)*: Membandingkan seluruh skrip & binary di `/data/adb/modules/` terhadap baseline sidik jari tersimpan (`BARU`, `BERUBAH`, `DIHAPUS`).
- **`Perbarui Baseline`**: Menyimpan kondisi file modul saat ini sebagai baseline tepercaya yang baru (tekan setelah Anda sengaja memasang/mengupdate modul).

#### Tab 6 — Overlay (Manajer Mount Modul)
- **`Konflik Mount` (`BENTROK`)**: Peringatan jika 2 atau lebih modul aktif menimpa file sistem yang persis sama.
- **Label status modul**: `AKTIF` (sedang memasang overlay ke sistem), `LEWATI MOUNT` (modul hanya jalankan skrip tanpa overlay sistem), `TANPA MOUNT` (modul tidak punya file overlay), `NONAKTIF` (modul dimatikan).
- **`Lewati Mount` / `Aktifkan Mount`**: Mematikan atau menyalakan overlay `/system` per modul (perlu reboot).
- **`Profil Minimal` / `Profil Penuh`**: Sekali klik mengatur semua modul overlay ke `skip_mount` (jejak minimal) atau mengaktifkan semua mount lagi (perlu reboot).

#### Tab 7 — Pengaturan (Otomatisasi, Backup & Log)
- **`Simpan`**: Memvalidasi dan menyimpan seluruh 8 opsi pengaturan (dijelaskan rinci pada tabel Pengaturan di bawah).
- **`Backup Lokal` / `Pulihkan Lokal`**: Menyimpan atau memulihkan pengaturan secara privat di `/data/adb/flyksu/backup.conf` (`0600`).
- **`Salin Backup` / `Import File` / `Pulihkan dari Teks`**: Pindah pengaturan ke ROM/HP baru lewat clipboard, pemilih file Android, atau tempel teks tanpa meninggalkan file di `/sdcard`.
- **`Log Guard` / `Log Pantau`**: Menampilkan catatan kejadian rescue/AVC atau snapshot terbaru.

### Cara Kerja Baseline & Perbandingan Regresi (Panduan untuk Pemula)

Bayangkan **Baseline** seperti **"foto patokan saat HP dalam kondisi sehat/bersih"**. Anda tidak perlu menghafal 14 item audit atau puluhan aplikasi satu per satu.

1. **Simpan patokan sekali saja saat kondisi sudah bersih**:
   - Di tab **Audit**: setelah skor mencapai `100/100 (Grade A)` (atau kondisi terbaik Anda), tekan **Simpan Baseline**.
   - Di tab **Inspeksi** *(opsional)*: buka aplikasi harian/penting Anda, lalu tekan **Simpan Baseline** untuk menyimpan daftar aplikasi yang sudah bersih.
2. **Setiap kali pasang/update modul KSU, kernel, SUSFS, atau Zygisk**:
   - Cukup buka tab **Audit** (atau tekan **Pindai Semua** di tab **Inspeksi**). FlyKSU otomatis membandingkan kondisi sekarang dengan patokan yang pernah disimpan.
3. **Cara membaca kartu Perbandingan Baseline (sangat mudah)**:
   - **`Selisih: +0` / `Tidak ada penurunan`** (badge hijau `AMAN`): Aman 100%, tidak ada yang rusak akibat update.
   - **`+BARU`** (badge oranye `TINGGI`): Muncul **kebocoran baru** setelah update (misalnya `props_fp_leaked` atau nama paket aplikasi yang baru bocor). Anda langsung tahu titik mana yang harus diperbaiki.
   - **`-BERES`** (badge hijau `AMAN`): Masalah lama atau aplikasi yang tadinya bocor sekarang sudah teratasi. *(Khusus aplikasi, `-BERES` hanya muncul jika aplikasinya benar-benar sedang berjalan dan terverifikasi `100/100`—aplikasi yang sedang ditutup tidak akan salah dianggap beres.)*
   - Setelah kondisi baru sudah aman dan sesuai keinginan, tekan **Simpan Baseline** lagi untuk memperbarui patokan.

### Penjelasan Menu Pengaturan (Untuk Pemula)

| Nama Opsi di WebUI | Disarankan | Arti Sederhana |
| --- | --- | --- |
| **Sinkron Properti Otomatis saat Boot** | `Aktif` | Otomatis memperbaiki properti berisiko tinggi (seperti jejak `twrp`/`eng`/`test-keys` di fingerprint bootimage) setiap kali HP menyala, tanpa mengganggu properti bawaan ROM. |
| **Hardening Kernel Otomatis saat Boot** | `Aktif` | Otomatis memblokir aplikasi biasa membaca log kernel (`dmesg_restrict=1`), menyembunyikan alamat kernel (`kptr_restrict=2`), dan mengunci izin `/data/adb` (`0700`) setiap reboot. |
| **Interval Cek AVC Servis (dtk)** | `120` | Jarak waktu (dalam detik) pengecekan latar belakang untuk mendeteksi lonjakan error SELinux. Nilai `120` detik (2 menit) sangat ringan dan hemat baterai. |
| **Batas Gagal Boot** | `3` | Berapa kali HP gagal masuk sistem secara beruntun sebelum fitur Penyelamatan Bootloop (Rescue) otomatis bertindak. |
| **Mode Penyelamatan** | `smart` | `smart` hanya mematikan modul yang baru dipasang/diubah dulu (dan otomatis naik ke tahap 2 mematikan semua modul lain jika masih bootloop). `all` langsung mematikan semua modul non-terlindungi sejak pertama kali Rescue aktif. |
| **Ambang Lonjakan AVC** | `60` | `AVC` (`avc: denied`) adalah catatan penolakan izin SELinux di kernel. Modul bermasalah biasanya membanjiri log ini. Angka ini menentukan batas jumlah penolakan *baru* per interval yang dianggap lonjakan. |
| **Nonaktifkan Otomatis saat Lonjakan AVC** | `Nonaktif` | Jika `Aktif`, saat penolakan SELinux baru melampaui ambang, FlyKSU otomatis menonaktifkan modul baru/berubah (kecuali Modul Terlindungi). Untuk pemakaian harian biarkan `Nonaktif` agar lonjakan hanya dicatat di **Log Guard** tanpa mematikan modul secara tiba-tiba. |
| **Modul Terlindungi** | `flyksu` | Daftar pengecualian (whitelist) ID folder modul dipisah koma (contoh: `flyksu,rezygisk`) yang **tidak akan pernah dimatikan** oleh Rescue. Jika ragu, biarkan `flyksu` saja agar Rescue bebas mengamankan modul bermasalah apa pun. |

### Cara Menggunakan Backup & Pemulihan (WebUI)

Buka tab **Pengaturan -> Backup & Pemulihan**:

1. **Backup cepat di HP yang sama (privat)**:
   - Tekan **Backup Lokal** untuk menyimpan seluruh pengaturan secara privat di `/data/adb/flyksu/backup.conf` (`0600`, tidak terlihat aplikasi non-root).
   - Tekan **Pulihkan Lokal** kapan saja untuk mengembalikan snapshot tersebut.
2. **Pindah HP atau sebelum ganti ROM (tanpa terminal, tanpa file di `/sdcard`)**:
   - **Sebelum wipe / di HP lama**: tekan **Salin Backup**. Teks konfigurasi otomatis tersalin ke clipboard (dan tampil di kotak teks). Simpan di Catatan, Pesan Tersimpan Telegram, atau password manager.
   - **Di HP baru / setelah pasang ulang**: buka **Pengaturan -> Backup & Pemulihan**, tempel teks backup ke kotak teks, lalu tekan **Pulihkan dari Teks**. Semua isi divalidasi penuh secara atomik sebelum diterapkan.
3. **Pulihkan dari berkas `.conf` / `.txt`**:
   - Tekan **Import File**, pilih berkas `.conf` / `.txt` lewat Android File Picker; FlyKSU langsung memvalidasi dan memulihkannya lewat Base64 di memori (nol file sementara).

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
flyksu audit [--save-baseline]        # Audit sistem + auto bandingkan ke baseline
flyksu fix [--apply | check]          # Perbaikan cepat 1 langkah (properti HIGH + harden + tracefs)
flyksu inspect --list
flyksu inspect --all [--save-baseline] # Pindai massal semua app + bandingkan baseline
flyksu inspect <paket_atau_pid>
flyksu props check
flyksu props sync                     # Simulasi (hanya item HIGH)
flyksu props sync --apply             # Sinkron aman (hanya item HIGH)
flyksu props sync --apply --all       # Sinkron HIGH + perbedaan OEM INFO
flyksu props custom list
flyksu props custom set <kunci> <nilai>
flyksu props custom del <kunci>
flyksu harden                         # Simulasi hardening kernel
flyksu harden --apply                 # Terapkan dmesg_restrict=1, kptr_restrict=2, /data/adb 0700
flyksu watch --once
flyksu watch --duration 10 --interval 2 [--pid <pid>] [--enable-tracefs]
flyksu guard status
flyksu guard reset
flyksu guard recover
flyksu guard avc-check
flyksu guard verify [--update]
flyksu overlay list
flyksu overlay toggle <id_modul> --skip-mount | --mount
flyksu overlay profile list
flyksu overlay profile save <nama>
flyksu overlay profile apply <stealth|full|nama>
flyksu config get
flyksu config set <kunci> <nilai>
flyksu config export [--stdout | --out /data/adb/flyksu/backup.conf]
flyksu config import [--in /data/adb/flyksu/backup.conf | --b64 <base64>]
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

## Cara Memperbaiki Temuan Deteksi (Cepat & Efisien)

Gunakan tabel ini untuk menyelesaikan setiap peringatan pada tab **Audit** maupun **Overlay**:

| Temuan / ID | Tingkat | Cara Fix Tepat & Efisien |
| --- | --- | --- |
| `props_fp_leaked` (`twrp`/`eng`/`test-keys` di fingerprint partisi) | `TINGGI` | Buka **Properti -> Sinkronkan** (`flyksu props sync --apply`). Aktifkan **Sinkron Properti Otomatis saat Boot** di **Pengaturan -> Simpan** agar permanen tiap reboot. |
| `props_security_mismatch` (`ro.debuggable`, `ro.boot.flash.locked`, dll.) | `TINGGI` | Buka **Properti -> Sinkronkan** (`flyksu props sync --apply`). Tambahkan aturan khusus di `/data/adb/flyksu/props.conf` bila perlu. |
| `selinux_permissive` (SELinux Permissive) | `KRITIS` | Kembalikan ke Enforcing (`su -c setenforce 1`), cari modul yang memaksa Permissive, lalu ganti dengan aturan `sepolicy.rule` yang benar. |
| `data_adb_world` (izin `/data/adb` bukan `0700`) | `TINGGI` | Buka **Audit -> Hardening** (`flyksu harden --apply`) dan aktifkan **Hardening Kernel Otomatis saat Boot** di **Pengaturan**. |
| `dmesg_unrestricted` / `kptr_exposed` | `RENDAH` | Buka **Audit -> Hardening** (`flyksu harden --apply`) untuk mengatur `dmesg_restrict=1` & `kptr_restrict=2`, lalu aktifkan **Hardening Kernel Otomatis saat Boot**. |
| `mounts_exposed` / `mounts_exposed_susfs` | `TINGGI`–`RENDAH` | Buka **Overlay** -> tekan **Lewati Mount** pada modul yang tidak butuh overlay `/system` (atau pakai **Profil Minimal**) -> reboot. Pastikan **Unmount modules by default** di KernelSU aktif (plus SUSFS hide-mount jika kernel mendukung). |
| `fs_su_exposed` (jejak `su`/`ksud`/`.magisk`) | `TINGGI` | Hapus sisa file di `/data/local/tmp`, bersihkan symlink `su` lama, dan batasi daftar izin root KernelSU hanya ke aplikasi tepercaya. |
| `tmp_artifacts_found` (alat debug di `/data/local/tmp`) | `SEDANG` | Hapus berkas sisa `ksud`, `magisk*`, `frida*`, `strace`, `gdbserver`, atau `busybox` di `/data/local/tmp`. |
| `cmdline_unlocked` / `cmdline_unlocked_susfs` | `SEDANG`–`RENDAH` | Batasi izin `/proc/cmdline` (`0440`) atau aktifkan spoof `cmdline` level kernel di pengelola SUSFS/KSU. Jika izin sudah `0440`, app non-root tidak bisa membacanya dan Audit menjadi `AMAN`. |
| `adb_active` (USB Debugging aktif) | `RENDAH` | Matikan **USB Debugging** di **Opsi Pengembang** Android saat sedang tidak dipakai debugging. |
| `tracefs_active` (`tracing_on=1`) | `RENDAH` | Matikan perekaman trace kernel: `su -c 'echo 0 > /sys/kernel/tracing/tracing_on'`. |
| `env_leaked` (`LD_PRELOAD` / `PATH` global) | `TINGGI`–`RENDAH` | Hapus ekspor `LD_PRELOAD` atau `/data/adb` dari skrip init global atau modul pemicunya. |
| `unpriv_probe_leaked` (uji empiris `uid=65534` melihat kebocoran) | `TINGGI` | Cek item berstatus `=exposed` pada detail: jalankan **Audit -> Perbaiki Cepat** (`dmesg`/`data_adb`), pastikan penyembunyian KernelSU (`su`), dan aktifkan spoof SUSFS/izin terbatas (`cmdline`/`bootconfig`). |
| `pif_conflict` (2+ modul Play Integrity aktif bersamaan) | `TINGGI` | Nonaktifkan modul Play Integrity / PIF ganda di KernelSU Manager agar hanya 1 implementasi yang aktif, lalu reboot. |
| **Konflik Mount** (tab Overlay) | `BENTROK` | Dua modul aktif menimpa berkas target yang sama. Tekan **Lewati Mount** pada salah satu modul (atau nonaktifkan) lalu reboot. |

### Jalur Tercepat Menuju 100/100 (Grade A)
1. **Pengaturan**: aktifkan **Sinkron Properti Otomatis saat Boot** + **Hardening Kernel Otomatis saat Boot** -> **Simpan**.
2. **Audit**: tekan **Perbaiki Cepat** -> pastikan `100/100` -> tekan **Simpan Baseline**.
3. Matikan **USB Debugging** setelah selesai debugging, jaga `/data/local/tmp` tetap bersih, dan minimalkan overlay aktif di tab **Overlay**.

---

## Peta Lengkap Seluruh Berkas Modul (Fungsi Tiap File)

### Berkas Modul (`/data/adb/modules/flyksu/`)
| Lokasi | Fungsi Sederhana |
| --- | --- |
| `bin/flyksu` | Satu-satunya binary Pure-Rust yang menjalankan semua perintah audit, inspeksi, fix, pantau, guard, overlay, dan pengaturan. |
| `skip_mount` | Memberi tahu KernelSU agar tidak memasang overlay apa pun ke `/system` (nol jejak sistem). |
| `module.prop` | Identitas nama, versi, deskripsi modul, dan tautan update otomatis KernelSU (`update.json`). |
| `customize.sh` | Berjalan 1x saat flash untuk cek arsitektur `arm64-v8a`, menjaga pengaturan lama saat timpa/update, dan mengatur izin `0700`/`0755`. |
| `post-fs-data.sh` | Berjalan di awal boot: menaikkan penghitung bootloop (`boot-start`) dan menjalankan sinkron properti / hardening otomatis jika diaktifkan. |
| `service.sh` | Proses latar tunggal yang sangat ringan untuk memantau lonjakan delta AVC berkala (`service_avc_interval`). |
| `boot-completed.sh` | Berjalan saat HP berhasil masuk sistem: mereset penghitung bootloop (`boot-ok`), mencatat daftar modul sehat, dan menjalankan sinkron/hardening akhir jika aktif. |
| `action.sh` | Berjalan saat Anda menekan tombol **Action** di KernelSU Manager untuk menampilkan ringkasan cepat status + audit. |
| `uninstall.sh` | Berjalan saat modul dihapus untuk membersihkan seluruh folder `/data/adb/flyksu/`. |
| `webroot/` | Berisi seluruh antarmuka WebUI 7 tab (`index.html`, `style.css`, `app.js`). |

### Berkas State & Pengaturan Privat (`/data/adb/flyksu/`, folder `0700` / file `0600`)
| Nama Berkas | Fungsi Sederhana |
| --- | --- |
| `flyksu.conf` | Pengaturan utama (`auto_props_sync`, `auto_kernel_harden`, `service_avc_interval`). |
| `guard.conf` | Aturan proteksi bootloop & AVC (`max_boot_failures`, `rescue_mode`, `avc_threshold`, `auto_disable_on_avc`, `protected_modules`). |
| `props.conf` | Aturan properti kustom opsional (`kunci=nilai`). |
| `guard.state` | Penghitung gagal boot aktif, tahap rescue, dan catatan jumlah AVC terakhir. |
| `last_good_modules.state` | Daftar modul dari boot sehat terakhir (dipakai oleh mode rescue `smart`). |
| `rescue_disabled.list` | Daftar modul yang sempat dinonaktifkan Rescue (dipakai tombol 1-klik **Pulihkan Modul**). |
| `module_integrity.state` | Sidik jari checksum FNV-1a untuk fitur **Cek Integritas**. |
| `audit_baseline.state` | Patokan hasil audit sistem untuk **Perbandingan Baseline** (`+BARU` / `-BERES`). |
| `inspect_baseline.state` | Patokan hasil pindai massal aplikasi untuk perbandingan tab **Inspeksi**. |
| `backup.conf` | Backup lokal privat hasil tombol **Backup Lokal**. |
| `guard.log` / `watch.jsonl` | File log berukuran terbatas (rotasi otomatis) yang dibaca di **Pengaturan -> Log Terbaru**. |

---

## Kamus Istilah untuk Pemula

| Istilah | Arti Sederhana |
| --- | --- |
| **KernelSU (KSU)** | Manajer root di level kernel yang hanya memberi akses root ke app pilihan dan otomatis menyembunyikan mount modul dari app biasa. |
| **SUSFS** | Patch kernel tambahan yang menyembunyikan mount, path, dan parameter boot dari aplikasi non-root langsung di dalam kernel. |
| **SELinux (`Enforcing` / `Permissive`)** | Kunci keamanan bawaan Android. `Enforcing` = aktif & aman; `Permissive` = dimatikan (sangat mudah terdeteksi & tidak aman). |
| **`AVC` (`avc: denied`)** | Catatan log kernel saat proses diblokir oleh SELinux. Sesekali wajar; jika membanjir tiba-tiba menandakan ada modul bermasalah. |
| **Overlay / `skip_mount`** | Cara modul mengubah file `/system` secara virtual. Menambahkan `skip_mount` memerintahkan KSU tidak memasang overlay modul tersebut agar jejak mount lebih bersih. |
| **`resetprop`** | Alat bawaan KernelSU/Magisk untuk menyelaraskan properti read-only Android di memori tanpa merusak partisi sistem. |
| **Fingerprint** | Identitas panjang perangkat (contoh: `Brand/Product/Device:...release-keys`). Recovery kustom sering meninggalkan tag `twrp`/`eng`/`test-keys` di `ro.bootimage.build.fingerprint`. |
| **`TracerPid`** | Penanda proses Linux apakah aplikasi sedang ditempeli debugger/tracer seperti `strace` atau `frida` (`0` = bersih). |
| **Zygisk** | Framework agar modul dapat menyuntikkan fitur ke aplikasi Android. Menyalakan 2 implementasi Zygisk bersamaan menyebabkan konflik dan jejak memori ganda. |
| **PIF / Play Integrity** | Modul untuk menyelaraskan cek Play Integrity. Menyalakan 2 modul PIF sekaligus menyebabkan bentrok. |
| **Baseline** | Foto patokan kondisi bersih yang disimpan agar perubahan atau kebocoran baru di masa depan langsung ketahuan otomatis. |
| **`0700` / `0600`** | Izin Linux ketat yang berarti **hanya `root`** yang bisa membuka folder (`0700`) atau membaca/menulis file (`0600`); aplikasi biasa diblokir total. |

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

Menghasilkan `dist/flyksu-v2.0.1-arm64.zip` dan `dist/flyksu-v2.0.1-arm64.zip.sha256`.

## Lisensi

[GNU General Public License v3.0 or later](LICENSE) (`dlagia`).
