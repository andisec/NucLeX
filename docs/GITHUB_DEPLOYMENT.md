# Panduan Deploy NucLeX ke GitHub

Panduan ini untuk mengunggah source NucLeX v0.5.3 ke repository GitHub milik
maintainer. Lakukan pemeriksaan sebelum membuat repository menjadi public.

## 1. Siapkan akun dan repository

1. Login ke GitHub dengan akun maintainer.
2. Buat repository baru bernama `NucLeX` di akun `andisec`.
3. Tentukan Public atau Private. Untuk pemeriksaan pertama, Private lebih aman.
4. Jika source sudah tersedia di folder lokal, buat repository GitHub kosong:
   jangan centang pembuatan README, `.gitignore`, atau License dari GitHub.
5. Jangan menambahkan token GitHub ke file source atau command yang disimpan.

Repository yang direncanakan:

`https://github.com/andisec/NucLeX`

## 2. Ekstrak paket dan buka terminal

Ekstrak `NucLeX_KaliLinux_v0.5.3_GitHubReady.zip`. Masuk ke folder root proyek,
yaitu folder yang berisi `nuclex.py`, `README.md`, dan `LICENSE`.

```bash
cd NucLeX_v0.5.3
```

## 3. Jalankan pemeriksaan sebelum publikasi

```bash
./scripts/prepublish_check.sh
```

Periksa juga file donasi. `assets/donate_qris.png` akan dapat dilihat dan
diunduh publik apabila repository dibuat public. Pertahankan hanya jika kamu
memang ingin QRIS tersebut dipublikasikan.

Jangan upload:

- database lokal (`*.sqlite3`, `*.db`);
- laporan scan atau screenshot yang memuat data target;
- daftar target yang bukan milik publik;
- file `.env`, API token, bearer token, cookies, secrets YAML;
- private key, client certificate, atau credential;
- data pelanggan/klien dan informasi pribadi.

Periksa `git status --short` dan baca setiap file yang akan dipublikasikan.
Script pemeriksaan bersifat bantuan awal, bukan jaminan bahwa semua secret
berhasil ditemukan.

## 4. Inisialisasi Git dan staging

Jalankan dari folder root proyek:

```bash
git init
git branch -M main
git status --short
```

Tambahkan file yang sudah ditinjau:

```bash
git add -A
git diff --cached --check
git diff --cached --stat
git diff --cached
```

Jika ada file pribadi atau hasil scan yang ikut ter-stage, batalkan staging
file tersebut dengan `git restore --staged PATH` dan perbaiki `.gitignore`.
Jangan lanjut jika ada konten sensitif.

## 5. Commit dan push

```bash
git commit -m "Release NucLeX v0.5.3"
git remote add origin https://github.com/andisec/NucLeX.git
git push -u origin main
```

Jika remote sudah pernah ditambahkan, periksa dahulu:

```bash
git remote -v
```

Jangan menjalankan `git remote add` berulang kali. Gunakan Git Credential
Manager atau mekanisme autentikasi resmi GitHub; jangan menaruh Personal Access
Token pada URL remote atau file proyek.

## 6. Setelah push

1. Buka halaman repository dan periksa README, gambar, lisensi, serta struktur.
2. Pastikan GitHub Actions selesai tanpa kegagalan.
3. Buka Settings → Code security and analysis; aktifkan fitur yang tersedia,
   khususnya Dependabot alerts, secret scanning, dan push protection.
4. Pertimbangkan mengaktifkan private vulnerability reporting.
5. Pastikan SECURITY.md dan kontak maintainer masih benar.
6. Buat Release dari tag `v0.5.3` setelah semua pemeriksaan selesai.

## 7. Lisensi dan cakupan

`LICENSE` menyediakan lisensi MIT untuk source code dan dokumentasi asli
NucLeX, dengan pengecualian aset yang dijelaskan pada
`THIRD_PARTY_NOTICES.md`. Gambar QRIS bukan bagian dari lisensi MIT NucLeX.
Nuclei CLI dan nuclei-templates juga merupakan proyek terpisah dengan lisensi
masing-masing.

## 8. Bila repository sudah pernah dibuat

Jangan menginisialisasi ulang repository atau menimpa history secara membabi
buta. Periksa `git status`, `git log --oneline`, dan `git remote -v`; lakukan
backup folder terlebih dahulu, lalu sinkronkan perubahan secara terkontrol.
