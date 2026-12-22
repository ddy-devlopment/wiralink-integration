# WiraLink VPN Integration

Installer integrasi panel untuk **VPS dengan vendor VPN yang kompatibel**, kosong atau berisi akun lama.
Repo ini terpisah dari aplikasi panel/PPOB. Paket hanya berisi source integrasi,
enam engine vendor yang dipin hash, dan template pengaturan.

**v1.3.3 · Backup akun unlimited.** Ekspor berpasangan mengizinkan berkas pemakaian Xray yang tidak ada hanya bila limit vendor nol, tanpa periode kuota dan tanpa ledger kuota. Berkas yang ada tetap disalin utuh. Akun berkuota tetap wajib memiliki data pemakaian.

Nama dasar pesanan SSH, VMess, VLESS dan Trojan boleh dipakai berulang. Bila nama akhir sudah terpakai, hanya pengacakan tiga angka bawaan Newbie yang diulang sebelum akun ditulis. Format nama dan menu manual tetap sama.

Installer mengenali skrip menu asli Newbie 3.3.3 dan 3.3.5 yang cocok dengan hash terverifikasi. Gunakan Node ID yang sama di panel dan installer agar backup cocok. Penjualan diaktifkan terpisah di Admin Web.

## v1.3.4 — IP WebSocket melalui Cloudflare (opsional)

**Upgrade saja belum mengaktifkan koreksi.** Tanpa `--aop-public`, jalur lama tetap berlaku dan IP edge bisa memicu salah kunci. Gunakan mode ini hanya bila seluruh profil Cloudflare Xray memakai WebSocket TLS 443 pada `/vmess`, `/vless`, `/trojan` atau `/trojan-ws`. Koneksi Xray dari edge tanpa autentikasi yang cocok atau melalui transport lain akan ditolak. Direct tetap memakai IP koneksi. Batas menghitung IP publik, bukan perangkat.

1. Di laptop tepercaya dengan Python dan `cryptography`, dari source rilis, ganti `node.example.com` dan kedua contoh Host/SNI dengan nama lengkap VPS. Buat satu folder baru **per VPS**:

   ```sh
   python sources/aop_certificate.py CF-node node.example.com satu.node.example.com dua.node.example.com
   ```

2. Pada zona Cloudflare yang memakai pola Custom Hostnames ini, pertahankan domain utama dan wildcard **DNS Only**, **Fallback Origin** tersendiri **Proxied / Active**. Pastikan setiap Custom Hostname dan sertifikat edge **Active**. Pertahankan SSL Full yang sudah berfungsi. Full (strict) memerlukan sertifikat origin yang cocok untuk semua nama. WebSockets aktif, Pseudo IPv4 bukan Overwrite Headers, tanpa Worker atau aturan yang mengubah IP pengunjung.
3. **SSL/TLS → Origin Server → Authenticated Origin Pulls → Per-hostname**: unggah `1-cloudflare.crt` dan `2-cloudflare.key` satu kali. Kaitkan sertifikat yang sama ke setiap nama lengkap pada langkah 1. Pastikan semua aktif. Jangan gunakan sakelar seluruh zona. Kunci privat hanya untuk Cloudflare, jangan kirim ke VPS, Git atau chat. [Dokumentasi Cloudflare](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/set-up/per-hostname/).
4. Salin **hanya** `3-vps-public.pem` ke `/root/3-vps-public.pem` milik root. Pada pemasangan baru tambahkan `--aop-public /root/3-vps-public.pem` ke `quickstart` atau `configure`. Pada node terpasang, ikuti prosedur pembaruan di bawah dengan opsi itu pada **setiap** `check-upgrade` dan `upgrade`, termasuk bila versi sudah v1.3.4. Installer memvalidasi domain dan sertifikat, mencadangkan konfigurasi, lalu me-reload Nginx dan HAProxy. Hentikan jika ada error.
5. Uji akun sendiri: direct dan masing-masing hostname lewat Cloudflare harus tersambung; gunakan satu IP publik selama dua siklus pemeriksaan. Pastikan tidak ada peringatan, lalu uji batas dengan IP publik kedua. Buka kembali akun uji melalui panel atau menu pemilik akun. Bila koneksi ditolak, cek asosiasi AOP, SNI = Host, port, path dan masa berlaku. Jangan mengizinkan header IP bebas.
6. Catat pengingat 30 dan 14 hari sebelum tanggal kedaluwarsa yang dicetak (365 hari). Untuk rotasi atau perubahan nama, buat folder baru, siapkan sertifikat baru lalu jadwalkan pergantian asosiasi dan pembaruan VPS bersama. Selama keduanya belum cocok koneksi baru bisa gagal. Simpan pasangan lama sampai uji berhasil. Sertifikat edge dikelola terpisah.

## Pilih mode per node

`--hybrid` saat `configure`, `quickstart`, `check-upgrade` atau `upgrade` mengaktifkan pemisahan akun. Untuk settings manual, gunakan `"hybrid": true` seperti contoh. Tanpa opsi ini pemasangan baru tetap mensyaratkan vendor kosong; upgrade biasa mempertahankan mode node. Tidak ada downgrade otomatis.

- **Panel** hanya mengelola akun WiraLink. Akun manual dan lama tetap lokal. Sisa slot penjualan mengikuti kapasitas panel; sisakan ruang untuk pengguna manual saat mengatur kapasitas. Respons `health` juga memuat pemakaian CPU, RAM, disk `/` dan conntrack seluruh VPS bila tersedia, tanpa daftar pengguna.
- **Vendor**: gunakan `menu` → 1 SSH atau 2 Xray, bahkan saat panel offline. Nomor pilihan, pertanyaan, hasil dan navigasi kembali menggunakan skrip asli Newbie. Buat, perpanjang, lihat daftar, kunci/buka, atur IP/kuota, trial dan hapus berdasarkan nama lengkap. Lisensi dan OTP vendor tetap berlaku. Pilihan 9 membuka Backup & Restore. Backup memakai tujuan pengiriman milik vendor. Simpan backup dan kunci secara privat.
- **Administrasi**: cek login dan konfigurasi tidak me-restart Xray. Clear Logs mempertahankan `auth.log` dan `xray/access.log` untuk limiter. Restart Service mencatat trafik sebelum me-restart layanan VPN, termasuk instance OpenVPN aktif. SSH admin, cron, firewall dan UDP Custom dibiarkan berjalan. Setiap start UDP Custom pada Newbie 3.3.5 di lab menambah aturan INPUT dan menulis ulang NAT.
- Adapter lokal memakai pengunci bersama. Expiry mengikuti tanggal provider (Xray WIB, SSH UTC); trial diperiksa setiap menit. Kuota vendor menghitung downlink, penggunaan dipertahankan saat terkunci. Batas IP Xray menggunakan log terbaru dan kelompok IPv4 /16; SSH memakai sesi langsung yang dapat diatribusikan. Dua pengamatan berlebih memicu kunci 15 menit; kunci manual tidak dibuka oleh timer. Perubahan konfigurasi Xray dapat memutus koneksi sementara.
- Integrasi menyimpan menu asli dalam `vendor-originals`, menghentikan dan menonaktifkan SellVPN serta mengisolasi direktori API lama. Restore penuh, updater dan penulis alternatif yang bertabrakan tidak tersedia lewat menu Hybrid. Jangan jalankan salinan skrip asli atau menimpa wrapper saat ada transaksi.
- Sebelum migrasi, simpan dan uji **backup vendor tiap VPS**. Pulihkan data VPN yang diperlukan dan uji koneksi lama **sebelum** memasang Hybrid. Jangan salin akun admin/sistem, cron, API, bridge atau state panel dari server lain. Xray harus cocok di keempat transport. Tanpa file IP, limiter vendor melewati akun tersebut. Konflik identitas, format atau versi yang tidak dikenali menghentikan pemasangan.
- SSH hanya dapat dikelola bila DB dan OS cocok. Baris historis yang sudah kedaluwarsa tanpa akun OS tidak diaktifkan kembali. Login dengan ciri SSH vendor yang ketat namun tanpa DB atau dengan password DB usang dihitung sebagai `sshRetained`: nama dicadangkan, hash dan tanggal OS dipertahankan. Expiry OS tetap berlaku; menu, hapus otomatis dan limiter Hybrid tidak mengubah akun ini. Periksa terpisah bila perlu. Salinan `menu.1` yang identik diamankan agar login vendor tidak menimpa menu Hybrid; OTP tetap milik vendor.
- Backup WiraLink melindungi state managed. Salinan konfigurasi bersama dapat memuat data vendor, tetapi tidak menjamin pemulihan akun manual, timer atau akun OS. Jangan restore seluruh file bersama di atas node aktif.

## Pembaruan dari v1.2.0 atau v1.3.0–v1.3.3 (termasuk node yang sudah berisi akun)

Gunakan instalasi asli yang berhasil dan sesuai identitas panel.
Untuk node Hybrid kandidat `v130b3` dan `v130b6`, installer memeriksa manifest sumber, bukti aktivasi dan file vendor. `v130b3` mendapat sembilan perintah tambahan untuk menu asli; `v130b6` sudah memilikinya. Mode Hybrid dan salinan asli tetap dipertahankan.
Pastikan Maintenance aktif, worker VPN/observasi mati, tidak ada pekerjaan tertunda,
dan backup sudah diverifikasi. Unduh `install.sh` v1.3.4 sebagai `/root/wiralink-134.sh`,
cocokkan SHA-256 dengan catatan rilis. Gunakan Node ID dari instalasi di VPS ini.

```bash
bash /root/wiralink-134.sh check-upgrade --node-id UUID_NODE --hybrid --json
```

Hanya jika hasilnya `upgrade-available`, jalankan `bash /root/wiralink-134.sh upgrade --node-id UUID_NODE --hybrid --json`.
Installer menyimpan salinan file yang diganti ke direktori privat `before-v130-*` dalam folder staging. Data akun, periode kuota, riwayat dan mesin vendor tetap dipertahankan. Jika ada modifikasi lokal, periksa perbedaannya terlebih dahulu.
Periksa lagi dengan `check-upgrade`: hasil harus `already-current`. Cek koneksi dan backup
melalui panel. Status aktivasi awal bukan bukti versi upgrade. Jika ada kesalahan atau SSH terputus,
periksa dahulu; jangan hapus pengunci, timpa file, atau ulangi `quickstart`.

## Instalasi baru

Jalankan sebagai `root` di VPS VPN dengan vendor kompatibel. Ganti dua isian **kunci publik**. Cocokkan SHA-256 installer dengan catatan rilis.

```bash
(
  set -eu
  cd /root
  url=https://github.com/ddy-devlopment/wiralink-integration/releases/download/v1.3.4
  curl -fsSL --proto '=https' "$url/install.sh" -o wiralink-install.sh
  curl -fsSL --proto '=https' "$url/SHA256SUMS" | awk '$2=="install.sh" {print $1 "  wiralink-install.sh"}' | sha256sum --check -
  bash /root/wiralink-install.sh quickstart --ensure-deps --hybrid \
    --backup-recipient 'BASE64_X25519_PUBLIC_KEY' \
    --panel-ssh-key 'ssh-ed25519 PANEL_PUBLIC_KEY'
)
```

Untuk memeriksa pemasangan, jalankan `bash /root/wiralink-install.sh status --json`.
`quickstart` tidak memasang ulang node yang sudah terdaftar.

| Kondisi VPS | Hasil `quickstart` |
|---|---|
| Belum ada instalasi | Memeriksa prasyarat dan kompatibilitas vendor, lalu memasang integrasi jika pemeriksaan lulus. |
| Instalasi sebelumnya berhasil | `WiraLink sudah berhasil dipasang. Tidak dipasang ulang.` |
| Instalasi sebelumnya gagal | `Instalasi sebelumnya gagal dan perlu diperiksa. Tidak dipasang ulang.` |
| Ada data instalasi tetapi hasilnya belum pasti | `Instalasi dilewati. Hasil instalasi sebelumnya belum dapat dipastikan.` |

Pada tiga kondisi terakhir, hasil langsung tampil tanpa perintah tambahan. Kode keluar `1`
berarti percobaan pemasangan baru dilewati. Hasil berasal dari catatan aktivasi lokal;
koneksi panel dan login VPN pelanggan tetap perlu diuji terpisah.

- Kedua *public key* bersifat tetap dan dapat dipakai ulang di semua VPS baru.
  **Private key backup tetap off-node; private key SSH panel tetap di host panel.**
- Jika VPS memiliki lebih dari satu IPv4 global, tambahkan `--host <IPV4_VPS>`.
- Mode interaktif/bertahap tetap didukung penuh:

```sh
bash /root/wiralink-install.sh configure --hybrid
bash /root/wiralink-install.sh preflight
bash /root/wiralink-install.sh install
bash /root/wiralink-install.sh status
```

Pada `configure` interaktif, IPv4 VPS tunggal otomatis terdeteksi sebagai nilai
default (cukup tekan **Enter**), dan UUID node otomatis dibuat jika dikosongkan.
Settings disimpan root-only mode `0600` di `/root/integration-settings.json`.

`preflight` harus berhasil sebelum `install`. Installer melakukan preflight lagi,
menyimpan encrypted baseline, lalu menjalankan unit systemd
`wiralink-integration-install`. Gunakan `status` untuk membaca hasil durable.
Status `submitted` bukan `activated`. Disconnect, error, atau stage yang sudah
ada bukan izin replay: periksa `status` dan receipt yang dipertahankan.

Pada pemasangan baru, `quickstart` menampilkan progres empat tahap
dan `status` memberikan ringkasan berbahasa Indonesia jika dijalankan di terminal.
`[TUNGGU]` berarti hasil aktivasi belum tersedia; `[PERIKSA]` bukan izin mengulang
instalasi. `activated` berarti instalasi berhasil; `readyForSales: false` adalah
status awal sebelum pemeriksaan dan aktivasi penjualan oleh pemilik. Untuk registrasi node atau otomasi,
gunakan `status --json`. Jika `quickstart` menemukan instalasi sebelumnya, ia langsung
membaca hasil aktivasi lokal dan mencetak satu kalimat, termasuk lewat SSH tanpa TTY.
Tidak ada pemasangan ulang. Gunakan `quickstart --json` untuk format mesin.

## Prasyarat dan cakupan

- Linux/systemd/root, Python 3.10–3.12 (`python3-cryptography`, `curl`, `cron`, `at`
  — otomatis dipastikan oleh `--ensure-deps` pada Ubuntu/Debian).
- OS/vendor dipasang owner terlebih dahulu; profil vendor harus cocok dengan pin
  source/config/layout installer. Vendor lain ditolak oleh preflight.
- Timezone WIB tetap, misalnya `Asia/Jakarta`.
- Profil Hybrid diuji di Newbie Tunneling 3.3.5. Untuk 3.3.3, kesesuaian sembilan perintah tambahan belum dikonfirmasi langsung. Jalankan `preflight` atau `check-upgrade` dan periksa bila hash berbeda. Akses SSH admin dipertahankan.

Integrasi memasang SSH forced-command bridge, quota/expiry/IP limiter, penyesuaian
proxy source, dan backup state v4 terenkripsi. Direktori runtime adalah
`/root/wiralink-vpn`.
Original vendor dan journal disimpan untuk recovery. Menu vendor dipertahankan,
hourly reboot yang dikenali dinonaktifkan, dan tidak ada reboot otomatis installer.

Setelah `activated`: registrasikan node baru di panel memakai nilai `nodeRegistration`
(`host`, `nodeId`, `sshHostKeyFingerprint`), jalankan acceptance create/renew/repair/revoke,
quota/expiry/limit/transport, backup/delivery dan persistence sebelum owner mengaktifkan sales.
Backup v4 mencakup state integrasi, bukan OS atau database/key panel.

## Isi publik dan data runtime

Repo/release tidak membawa database panel, akun/credential pelanggan, secrets,
private keys, backup, receipt operasi, atau fixture historis. Pengaturan target
dibuat pada VPS tujuan. **Data runtime setelah instalasi dapat mengandung secrets**
dan harus tetap privat; jangan mengunggah `/root/wiralink-vpn` atau stage ke repo.

Engine vendor disimpan byte-identical agar pin dan transform yang ditinjau tetap
valid. Adapter meniadakan pengiriman notifikasi credential pada jalur managed;
raw engine bukan entrypoint pengguna. Lihat `THIRD_PARTY.md`.

## Build lokal

```sh
python3 tools/audit.py
python3 tools/build.py --repository ddy-devlopment/wiralink-integration --output dist/wiralink
```

Hasil di `dist/`: archive content-addressed, checksum archive/manifest,
`install.sh`, `release.json`, dan daftar SHA256. Semua aset tersebut diunggah ke
tag release yang dicetak build. Build tidak mengunggah, menginstal atau menyentuh VPS.
Repo menggunakan LF untuk menjaga hash lintas Windows/Linux. Build menolak
aset existing; simpan setiap versi di direktori output baru bila perlu.

## Verifikasi lokal

Suite portable memakai container Linux network-none. Uji fresh fixture menguji
publication, rollback setelah kegagalan, crypto backup v4, deteksi otomatis IPv4,
quickstart non-interaktif/anti-replay, dan admin-key retention.
Fixture sintetis bukan bukti live acceptance pada vendor fresh.
