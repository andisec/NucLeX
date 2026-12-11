# NucLeX v0.5.3 — Panduan Penggunaan Desktop

Panduan ini menjelaskan tata letak sidebar, fungsi setiap halaman, alur scan pertama, tombol utama, penyimpanan data, dan troubleshooting. NucLeX adalah antarmuka desktop untuk **Nuclei CLI**. Nuclei tetap menjadi satu-satunya scanning engine.

## 1. Mengenal tata letak baru

Jendela aplikasi dibagi menjadi empat area:

1. **Header** — nama NucLeX di kiri dan tombol `DONATE !!!` di tengah.
2. **Sidebar kiri** — navigasi halaman yang dikelompokkan berdasarkan pekerjaan.
3. **Area konten** — menampilkan satu halaman aktif dengan judul serta deskripsi singkat.
4. **Footer tindakan** — status aplikasi, `Preview Command`, `MULAI SCAN`, `Stop`, dan `Buka Folder Laporan`.

Klik nama menu pada sidebar untuk berpindah halaman. Jika daftar menu tidak seluruhnya terlihat, gulir sidebar. Halaman konten juga memiliki scrollbar sendiri.

### Kelompok sidebar

| Kelompok | Halaman |
|---|---|
| Overview | Dashboard |
| Governance | Scope Registry, Asset Inventory, Scan Plans |
| Scanning | Scan Builder, Advanced Settings, Advanced Modules, Custom Flags, Template Manager, Uncover Search |
| Analysis & Reports | Findings Analyzer, Compare Scans, Portfolio, Finding Triage, History & Reports |
| Monitoring | Live Console |

### Advanced Modules memiliki sidebar kedua

Saat membuka **Advanced Modules**, gunakan sidebar kecil di dalam area konten untuk berpindah antara:

- Workflow Studio
- DAST / Fuzzing
- Headless Browser
- Interactsh / OAST
- Authentication
- Module Diagnostics

## 2. Header dan footer

### Header

- **NucLeX** — identitas aplikasi.
- **DONATE !!!** — membuka dialog poster QRIS yang disertakan pada `assets/donate_qris.png`.

Poster QRIS akan terlihat oleh siapa pun yang dapat melihat atau mengunduh repository publik. Pastikan pemilik QR memang bermaksud mempublikasikannya. Ganti `assets/donate_qris.png` dengan poster milik sendiri atau hapus fitur donasi sebelum publikasi bila tidak ingin kode pembayaran itu tersedia secara publik.

### Footer

| Kontrol | Fungsi |
|---|---|
| Status | Menampilkan pesan kesiapan, validasi, atau status operasi. |
| Preview Command | Membuat dan menampilkan command dari pengaturan saat ini; tidak menjalankan scan. |
| MULAI SCAN | Menjalankan command setelah validasi, persetujuan, dan konfirmasi final. |
| Stop | Meminta proses Nuclei aktif berhenti. |
| Buka Folder Laporan | Membuka direktori laporan lokal. |

Selalu periksa command preview sebelum menekan `MULAI SCAN`. Nilai sensitif seharusnya disamarkan dalam tampilan preview, tetapi tetap perlakukan konfigurasi dan log sebagai data privat.

## 3. Penjelasan setiap halaman utama

### 3.1 Dashboard

**Tujuan:** ringkasan kondisi portfolio dan aktivitas aplikasi.

Yang ditampilkan:
- Total findings dan jumlah berdasarkan severity.
- Distribusi severity.
- Status operasi serta durasi jika proses berjalan.
- Sumber laporan yang sedang dibaca.
- Aktivitas/riwayat scan terbaru.

Tombol:
- **Finding Analyzer** — berpindah ke Findings Analyzer.
- **Compare Scans** — berpindah ke Compare Scans.
- **Refresh** — menghitung ulang tampilan berdasarkan data yang sedang dimuat.

Dashboard bukan pengganti verifikasi temuan. Severity berasal dari template Nuclei dan bukan skor risiko bisnis.

### 3.2 Scope Registry

**Tujuan:** membuat allowlist lokal sebagai perlindungan dari salah memasukkan target.

Jenis entri:
- **Domain** — domain terdaftar dan subdomain yang sesuai.
- **Hostname** — hostname yang cocok persis.
- **CIDR** — rentang alamat IP yang divalidasi sebagai jaringan.

Cara pakai:
1. Isi nilai domain/hostname/CIDR.
2. Pilih jenis entri dan masukkan deskripsi bila tersedia.
3. Tambahkan ke allowlist.
4. Gunakan **Check Scope Match** untuk memeriksa contoh target.
5. Aktifkan **Require every scan target to match a registered scope entry** hanya setelah daftar scope lengkap.

Saat enforcement aktif, target tunggal, file target list, dan target inline yang tidak cocok harus diblokir sebelum command dibuat. Resume scan diblokir saat enforcement aktif karena target di dalam resume tidak dapat diverifikasi seluruhnya oleh NucLeX.

Allowlist lokal tidak membuktikan izin tertulis. Izin tetap harus diperoleh dari pemilik sistem.

### 3.3 Asset Inventory

**Tujuan:** menyimpan metadata host yang muncul dalam laporan Nuclei.

Metadata yang dikelola dapat meliputi:
- Owner/team.
- Environment (misalnya Development, Staging, Production).
- Scope classification.
- Notes.

Cara pakai:
1. Pilih host dari tabel aset.
2. Isi atau ubah owner, environment, klasifikasi scope, dan catatan.
3. Simpan metadata.
4. Gunakan pencarian/refresh untuk menemukan aset.

Menghapus metadata aset tidak sama dengan menghapus finding terkait. Inventory tidak melakukan scan sendiri.

### 3.4 Scan Plans

**Tujuan:** menyimpan konfigurasi dasar agar dapat dipakai kembali.

Cara pakai:
1. Atur parameter umum melalui Scan Builder.
2. Buka Scan Plans.
3. Isi nama plan dan catatan.
4. Gunakan **Capture Scan Builder** untuk mengambil konfigurasi yang didukung.
5. Simpan plan.
6. Pilih plan dan gunakan **Load into Scan Builder** untuk memuat pengaturan.
7. Periksa ulang target, scope, authorization, dan preview sebelum scan.

Plan tidak menyimpan token, cookie, HTTP headers, proxy credentials, secrets paths, private keys, atau status persetujuan. Memuat plan tidak otomatis menjalankan scan.

### 3.5 Scan Builder

**Tujuan:** menyusun target, template, filter, dan output sebelum menjalankan Nuclei.

#### Target Manager

Mode yang tersedia:
- **Single URL / Host** — satu URL atau host.
- **Target List File** — path file dengan satu target per baris.
- **Inline Target List** — beberapa target dimasukkan dalam kotak teks.
- **Resume from File** — melanjutkan sesi Nuclei dari file resume yang cocok.

Gunakan Browse untuk file lokal. Pastikan seluruh target berada dalam scope izin.

#### Scan Profile

Profil bawaan dapat mencakup Quick Scan, Full Template Scan, CVE Templates, Exposure Checks, Misconfiguration, SSL/TLS, DNS, HTTP/Web, Headless Browser, Custom Template, dan Workflow.

Profil hanya menyusun parameter. Profil bukan jaminan bahwa semua template tidak berdampak atau cocok untuk production. Periksa severity, tags, protocol, dan path template sebelum menjalankan.

#### Template dan filter

Bagian ini mengelola:
- Template directory/file atau template URL.
- Workflow directory/file atau workflow URL.
- Severity.
- Protocol type.
- Tags dan exclude tags.
- Template ID dan exclude ID.
- Author.
- Include/exclude template paths.
- Exclude matchers.
- Template condition.
- New templates only/version.
- Automatic scan bila didukung engine.

Untuk scan pertama di lab, gunakan profil terbatas dan jangan menambah banyak custom template sekaligus.

#### Output Manager

Format output yang didukung sesuai CLI lokal dapat mencakup TXT, JSONL, JSON, PDF, Markdown, dan SARIF. JSONL/JSON/SARIF biasanya lebih mudah diproses secara terstruktur oleh Analyzer.

Opsi tambahan dapat mencakup timestamp, silent output, omit raw request/response, omit template, store response, redact keys, dan reporting database. Menyimpan request/response dapat menyimpan cookie, token, atau data aplikasi; aktifkan hanya bila diperlukan.

#### Authorization

Centang konfirmasi izin hanya setelah kamu memastikan izin tertulis dan cakupan pengujian. NucLeX tidak memeriksa kontrak atau membuktikan kepemilikan target.

### 3.6 Advanced Settings

**Tujuan:** mengatur karakteristik request dan performa scan.

Kelompok pengaturan:
- **Rate/concurrency:** request rate, rate duration, template concurrency, bulk size, payload/probe/template-loading concurrency.
- **Headless concurrency:** jumlah host dan template browser paralel.
- **Timeout/retries:** waktu tunggu dan pengulangan request.
- **Error handling:** maksimum error host dan strategi melewati host.
- **Scan strategy:** auto, host-spray, template-spray; stream mode dan stop-at-first-match.
- **HTTP:** redirect, header, variables, HTTP/2, response-size cap.
- **Proxy:** HTTP/SOCKS proxy serta proxy internal.
- **DNS/network:** resolvers, interface, source IP, SNI.
- **Project:** project mode dan project path.

Mulai dari rate/concurrency rendah pada lab kecil. Naikkan secara bertahap hanya bila kamu mengerti dampak beban pada target.

### 3.7 Advanced Modules

Buka halaman Advanced Modules, lalu pilih modul dari sidebar kedua.

#### Workflow Studio

Pilih workflow lokal atau URL workflow. Gunakan tombol aktivasi profil workflow, lalu buka Scan Builder untuk memasukkan target. Periksa command preview sebelum eksekusi. Workflow dapat menjalankan rangkaian template; pastikan semua langkah sesuai scope.

#### DAST / Fuzzing

Konfigurasi DAST/fuzzing dapat mencakup aggression (`low`, `medium`, `high`), type (`replace`, `prefix`, `postfix`, `infix`), mode (`single`, `multiple`), fuzz scope/out-of-scope regex, display fuzz points, dan report file.

DAST mengirim payload aktif. Gunakan lab khusus, mulai dari low, batasi scope, dan pastikan ada izin eksplisit. Jangan gunakan terhadap production tanpa persetujuan dan rencana pengujian.

#### Headless Browser

Atur page timeout, gunakan System Chrome bila diperlukan, browser display, Chrome options, atau remote CDP endpoint. Remote CDP hanya boleh diarahkan ke browser yang kamu kendalikan. Periksa ketersediaan flag di Module Diagnostics.

#### Interactsh / OAST

Atur Interactsh server, token (bila server membutuhkan autentikasi), cache size, eviction, polling, dan cooldown. Token tidak boleh ditulis ke README, issue publik, atau screenshot. Gunakan `Disable Interactsh` bila pengujian OAST tidak diperlukan.

#### Authentication

Pilih file Nuclei secrets melalui file picker. Batasi permission file secrets, misalnya `chmod 600 secrets.yaml`. Mutual TLS dapat memakai client certificate, private key, dan CA. Jangan commit file credential/certificate pribadi ke Git.

#### Module Diagnostics

Periksa fitur yang didukung binary Nuclei lokal. Bila flag tidak tersedia, update binary sesuai prosedur resminya atau nonaktifkan fitur terkait. Diagnostics memeriksa dukungan opsi; tidak membuktikan konfigurasi remote/provider valid.

### 3.8 Custom Flags

**Tujuan:** memilih flag CLI dari katalog yang dibaca dari output `nuclei -h` binary lokal.

Cara pakai:
1. Buka Custom Flags.
2. Cari flag berdasarkan nama, alias, kategori, atau deskripsi.
3. Pilih flag dan baca tipe argumen.
4. Masukkan nilai jika flag membutuhkan nilai.
5. Tambahkan ke command preview.
6. Periksa flag duplikat/konflik sebelum scan.

Flag yang sudah dikelola oleh kontrol khusus atau merupakan flag tindakan/maintenance dapat dibatasi. Jangan memaksa flag berisiko tinggi/eksperimental tanpa memahami fungsinya.

### 3.9 Template Manager

**Tujuan:** mengelola koneksi binary dan koleksi template.

Fungsi umum:
- Memilih path binary Nuclei.
- Memilih direktori template.
- Memeriksa engine version dan template version.
- Update engine atau template.
- Melihat tag dan daftar template.
- Menampilkan isi template.
- Memvalidasi template.

Update dapat mengubah perilaku template yang berjalan. Catat versi template saat membandingkan hasil scan.

### 3.10 Uncover Search

**Tujuan:** membentuk pencarian aset memakai engine Uncover yang disediakan Nuclei.

Atur query, engine, field keluaran, limit, rate limit, dan output file. Gunakan hanya pada akun/provider dan query yang sesuai kewenanganmu. Hasil Uncover adalah data pencarian aset; bukan otorisasi untuk memindai hasil tersebut.

### 3.11 Findings Analyzer

**Tujuan:** memuat laporan dan menampilkan temuan yang dinormalisasi.

Cara pakai:
1. Pilih file JSONL, JSON, SARIF, atau TXT/LOG (TXT best-effort).
2. Import laporan.
3. Filter severity atau cari berdasarkan teks.
4. Pilih baris untuk melihat metadata temuan.
5. Ekspor HTML, CSV, atau JSON bila diperlukan.

Analyzer hanya menampilkan field terstruktur yang dapat diparsing. Raw request/response dan credential tidak ditampilkan pada detail normalisasi.

### 3.12 Compare Scans

**Tujuan:** membandingkan file baseline dan current.

- **NEW:** muncul pada current tetapi tidak ada pada baseline.
- **RESOLVED:** ada di baseline tetapi tidak terdeteksi pada current.
- **UNCHANGED:** ada di kedua laporan.

Status RESOLVED bukan bukti bahwa kerentanan sudah diperbaiki. Pastikan scan terbaru mencakup host/template yang sama dan lakukan validasi manual.

### 3.13 Portfolio

**Tujuan:** melihat temuan lintas laporan yang tersimpan pada database SQLite.

Fitur dapat mencakup KPI tracked/open/high-critical/fixed/accepted-risk, tren 30 hari, snapshot laporan, Executive HTML Report, backup database, dan restore backup.

Backup sebelum restore. Restore mengganti database aktif setelah validasi; jangan memilih file backup yang salah.

### 3.14 Finding Triage

**Tujuan:** mengelola status dan tindak lanjut kasus.

Status: Open, Triaged, Accepted Risk, Fixed, False Positive.

Priority: P1, P2, P3, P4.

Isi assignee, due date, labels, analyst notes, dan remediation/follow-up. Gunakan Fixed/False Positive hanya setelah diverifikasi oleh analis. NucLeX tidak menentukan status tersebut secara otomatis.

### 3.15 History & Reports

**Saved Scan Profiles:** simpan konfigurasi dan muat/hapus profil.

**Scan History:** lihat waktu, profil, status, dan output; analisis output terpilih bila tersedia.

**Reports Folder:** refresh daftar, buka file terpilih, atau buka folder laporan.

Profile tidak boleh dianggap sebagai tempat menyimpan credentials. Masukkan secret hanya saat runtime dan hindari screenshot yang memperlihatkannya.

### 3.16 Live Console

**Tujuan:** memantau proses dan output CLI.

- Status menunjukkan IDLE/RUNNING/COMPLETED/ERROR sesuai proses.
- Command preview adalah representasi untuk diperiksa; nilai sensitif disamarkan.
- Live output menunjukkan teks dari proses Nuclei.
- Clear Output hanya membersihkan tampilan console, bukan menghapus laporan.
- Stop meminta proses berhenti; hasil yang sudah ditulis ke file dapat tetap ada.

## 4. Alur scan pertama secara ringkas

1. Pastikan binary Nuclei dan template tersedia pada Template Manager.
2. Daftarkan target yang berizin pada Scope Registry.
3. Buka Scan Builder, pilih Single URL/Host, lalu masukkan target lab.
4. Pilih Quick Scan dan format output JSONL.
5. Atur rate/concurrency rendah pada Advanced Settings.
6. Centang konfirmasi authorization setelah memeriksa izin.
7. Tekan Preview Command dan baca seluruh flag.
8. Tekan MULAI SCAN dan setujui dialog final hanya bila target benar.
9. Pantau Live Console.
10. Setelah proses selesai, import/analisis hasil pada Findings Analyzer jika belum dimuat otomatis.
11. Kelola temuan di Portfolio/Triage dan buat laporan.

## 5. Cara membaca hasil

- Severity adalah label dari template Nuclei.
- Finding yang sama dapat memiliki fingerprint berbeda bila host, path, atau matcher berubah.
- Import file yang sama berulang kali dapat menghasilkan snapshot terpisah.
- Trend harian didasarkan pada snapshot yang tersimpan; hari tanpa snapshot bukan bukti bahwa tidak ada temuan.
- Hasil scan tidak menggantikan validasi manual, analisis dampak, atau proses vulnerability management organisasi.

## 6. Penyimpanan dan backup

Lokasi default:

- Aplikasi terpasang: `~/.local/share/NucLeX/`
- Pengaturan: `~/.config/nuclex/`
- Portfolio database: `~/.config/nuclex/ultimate.sqlite3`
- Scope settings: `~/.config/nuclex/ultimate_settings.json`
- Scan profiles: `~/.config/nuclex/profiles.json`
- Operation history: `~/.config/nuclex/history.json`
- Reports: `~/NucLeX/reports/`

Buat backup melalui Portfolio sebelum restore atau pindah perangkat. Simpan hasil scan di lokasi privat dengan permission yang sesuai.

## 7. Troubleshooting

### Nuclei tidak ditemukan

```bash
command -v nuclei
nuclei -version
```

Pilih binary yang benar melalui Template Manager. Jika belum terpasang, ikuti dokumentasi instalasi Nuclei resmi.

### Template tidak ditemukan

Periksa template directory dan jalankan update template bila memang diperlukan. Periksa juga `nuclei -tv` dan validasi template.

### Target ditolak scope check

Periksa ejaan domain, jenis scope (Domain/Hostname/CIDR), port, dan apakah semua target file termasuk daftar allowlist. Jangan menonaktifkan enforcement hanya untuk melewati pemeriksaan pada target yang tidak jelas izinnya.

### Flag tidak didukung

Buka Module Diagnostics atau periksa `nuclei -h`. Flag yang tersedia berbeda antarversi Nuclei. NucLeX membaca kemampuan dari binary lokal.

### Headless tidak berjalan

Periksa instalasi Chrome/Chromium, System Chrome setting, page timeout, dan dukungan headless pada binary. Jangan menghubungkan CDP ke browser yang bukan milikmu.

### Hasil tidak muncul

Pastikan format output benar, proses selesai, dan file output tersedia di folder laporan. JSONL/JSON/SARIF direkomendasikan untuk parsing terstruktur. TXT diproses secara best-effort.

### Tidak bisa membuka GUI

```bash
sudo apt install -y python3-tk
python3 -c 'import tkinter; print("Tkinter OK")'
```

## 8. Uninstall

```bash
chmod +x uninstall.sh
./uninstall.sh
```

Uninstaller menghapus aplikasi dan desktop launcher, tetapi mempertahankan konfigurasi, database, profile, history, scope, dan reports. Hapus data pengguna secara manual hanya bila memang ingin menghapus semua data tersebut.
