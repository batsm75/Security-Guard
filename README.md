# Security Guard

Security Guard adalah tool Python tanpa dependensi eksternal untuk pemeriksaan keamanan website yang **terbatas, berizin, dan sesuai scope**. Tool menyediakan pemindai terminal dan dashboard lokal, serta dapat dijalankan di Linux dan Termux dengan Python 3.9+.

> **Gunakan hanya pada sistem milik Anda atau sistem yang secara eksplisit Anda diizinkan untuk uji.** Opsi `--authorized` hanyalah pernyataan dari operator; opsi itu bukan izin, bukan bukti kepemilikan, dan tidak mengubah batas scope.

## Sikap etis sebelum melakukan testing

Sebelum mengirim request apa pun, pastikan semua poin berikut terpenuhi:

1. **Izin tertulis dan masih berlaku.** Anda pemilik sistem atau mendapat persetujuan dari pihak yang berwenang. Website yang bisa diakses publik, daftar program bug bounty, atau sekadar mengetahui URL **bukan** izin otomatis.
2. **Scope dipahami dengan tepat.** Periksa domain, subdomain, port, path, akun, waktu pengujian, aset yang dikecualikan, dan teknik yang diizinkan. Jangan menganggap layanan pihak ketiga atau aset perusahaan terkait otomatis termasuk scope.
3. **Aturan dan kontak jelas.** Baca aturan program/kontrak. Ketahui batas request, periode pengujian, kontak pemilik sistem, serta prosedur jika layanan terganggu. Tanyakan terlebih dahulu bila ada keraguan.
4. **Dampak sekecil mungkin.** Utamakan staging dan akun uji. Kirim request sesedikit yang diperlukan. Jangan menguji production tanpa persetujuan eksplisit atau di luar jadwal yang disetujui.
5. **Jaga data.** Jangan mengakses, mengunduh, menyalin, menyebarkan, atau menyimpan data orang lain maupun secret yang bukan milik Anda. Jika data sensitif muncul tanpa sengaja, hentikan pengujian, jangan lanjut mengaksesnya, simpan bukti seminimal mungkin sesuai aturan, lalu laporkan lewat kanal resmi pemilik.
6. **Laporkan secara bertanggung jawab.** Buat laporan privat berisi scope, waktu, langkah reproduksi, dampak, dan saran perbaikan. Jangan mempublikasikan atau menggunakan temuan sebelum diizinkan.
7. **Bertanggung jawab dan siap berhenti.** Catat izin dan aktivitas. Hentikan segera jika diminta, scope tidak jelas, atau ada dampak yang tidak diharapkan. Jangan menguji ulang setelah izin berakhir.

## Fitur

- Pemeriksaan status HTTP, header keamanan umum, atribut cookie, dan petunjuk teknologi dasar.
- **Deteksi indikasi kebocoran data** pada body response yang sedang diperiksa (maksimal 512 KB): marker private key, pola token cloud/GitHub/Slack umum, kemungkinan kredensial hard-coded, dan pesan debug/stack trace. Laporan hanya mencantumkan jenis dan jumlah kecocokan; nilai yang terdeteksi tidak ditampilkan atau disimpan dalam finding.
- **Pemeriksaan sinyal SQLi terbatas** (`--sqli`): menambahkan satu tanda petik ke maksimal enam parameter query URL dan mencari pesan error database umum. Tidak melakukan ekstraksi data, time-delay, crawling, pengujian form/body, brute force, ataupun operasi tulis.
- Saran mitigasi dan laporan JSON lokal di folder `reports/`.
- Dashboard lokal dengan ringkasan modul, temuan, dan tingkat severity.

Deteksi kebocoran bersifat heuristik: dapat menghasilkan false positive dan **tidak** menemukan semua jenis data sensitif. Tool hanya memeriksa response URL yang Anda berikan; tidak merayapi website, mencoba path seperti `.env`/backup/source map, ataupun memeriksa halaman lain atau database. Hasil bersih bukan bukti bahwa website aman.

Temuan SQLi juga hanya sinyal awal, bukan bukti eksploitabilitas. Tidak ada payload ekstraksi ataupun teknik destruktif. Project ini tidak mengunduh atau menjalankan repo pihak ketiga `psqli-pro`; fitur SQLi internal sengaja dibuat lebih sempit dan minim dampak.

## Persiapan scope

Buat `scope.json` dari template, lalu ganti contoh dengan origin yang memang tercakup dalam izin tertulis:

```sh
cp scope.example.json scope.json
```

Contoh `scope.json`:

```json
{
  "authorized_origins": [
    "https://staging.example.org",
    "http://127.0.0.1:8000"
  ]
}
```

Masukkan **origin saja**: skema, hostname, dan port opsional—tanpa path, query, atau fragment. Target yang dipindai harus cocok persis dengan salah satu origin. Jangan menambahkan domain hanya untuk melewati proteksi scope.

## Linux

Pastikan Python 3.9+ tersedia. Untuk membuka menu interaktif (layar dibersihkan saat program mulai dan setiap kali berpindah menu), cukup jalankan:

```sh
python3 security_guard.py
```

Menu terminal menyediakan pemindaian web + indikasi kebocoran data, pemeriksaan sinyal SQLi terbatas, dashboard, wizard scope, dan panduan. Jika `scope.json` belum ada, pilih menu 4 atau pilih dashboard/scan lalu ikuti wizard untuk memasukkan origin berizin. Untuk berpindah kembali ke menu utama, tekan Enter saat diminta; pilih `0` untuk keluar.

Pemakaian langsung lewat subcommand juga tetap tersedia. Siapkan scope terlebih dahulu, lalu:

```sh
python3 --version
cp scope.example.json scope.json
# Edit scope.json dengan origin yang telah diizinkan.
python3 security_guard.py --scope scope.json scan https://staging.example.org/ --authorized
```

Dashboard:

```sh
python3 security_guard.py --scope scope.json dashboard --authorized
# Buka http://127.0.0.1:8765
```

Pemeriksaan SQLi opsional memerlukan dua konfirmasi terpisah:

```sh
python3 security_guard.py --scope scope.json scan 'https://staging.example.org/search?q=hello' --authorized --sqli --confirm-active
```

## Termux

Instal Python dari Termux, masuk ke folder project, siapkan scope, lalu jalankan perintah yang sama:

```sh
pkg update && pkg install python
cd ~/Security-Guard
cp scope.example.json scope.json
nano scope.json
python security_guard.py --scope scope.json dashboard --authorized
```

Untuk menjalankan pemindaian terminal di Termux, gunakan subcommand `scan` seperti contoh Linux. Dashboard default tersedia di `http://127.0.0.1:8765`; port dapat diganti dengan `--port 9000`.

## Batas keamanan dan penyimpanan

- Redirect tidak diikuti agar request tidak keluar dari origin yang disetujui.
- Validasi sertifikat HTTPS tetap aktif; timeout request 10 detik dan body response dibatasi 512 KB.
- Dashboard hanya bind ke loopback (`127.0.0.1`, `localhost`, atau `::1`); jangan mengeksposnya ke internet.
- SQLi opt-in mengirim maksimal enam variasi query, satu per parameter unik, dengan jeda. Jangan gunakan tanpa izin eksplisit untuk pengujian aktif.
- Laporan JSON tersimpan lokal di `reports/`. Periksa dan hapus laporan saat tidak diperlukan, terutama bila target URL atau hasil pengujian mengandung informasi sensitif.
- Tool ini bukan pengganti pentest menyeluruh, code review, atau prosedur responsible disclosure.

## Perintah singkat

```text
python security_guard.py --scope scope.json scan URL --authorized
python security_guard.py --scope scope.json scan URL --authorized --sqli --confirm-active
python security_guard.py --scope scope.json dashboard --authorized [--port 8765]
```

Tidak memerlukan paket Python tambahan. Tes unit dapat dijalankan dengan:

```sh
python3 -m unittest discover -s tests -v
```
