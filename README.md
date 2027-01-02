# WiraLink VPN Integration

Installer integrasi panel untuk **VPS dengan vendor VPN yang kompatibel**, kosong atau berisi akun lama.
Repo ini terpisah dari aplikasi panel/PPOB. Paket hanya berisi source integrasi,
enam engine vendor yang dipin hash, dan template pengaturan.

**v1.3.15 · Suspend SSH dan masa aktif.** Perbarui Panel ke v1.5.24 dahulu. Saat IP asli tertutup proxy lokal, Integration dapat memutus sesi jika autentikasi, proses dan koneksinya terbukti milik akun tersebut. Penghitungan batas IP tetap memerlukan IP yang dapat dipastikan. Panel bisa memproses akun lain setelah kunci login terverifikasi. Suspend baru dinyatakan selesai setelah sesi habis dan hasil perintah terkonfirmasi. Jika masa aktif sudah ditangani otomatis, Panel dapat menggunakan hasil yang cocok tanpa mengulang suspend.

**v1.3.14 · Nama akun dan penghapusan setelah pencabutan.** Gunakan Panel v1.5.22 terlebih dahulu. SSH, VMess, VLESS dan Trojan menerima huruf, angka, `_`, titik dan tanda hubung. Karakter pertama harus huruf, angka atau `_`. Panjang nama manual 3–32 karakter, panel 3–20 sebelum akhiran server. Awalan `Trial-` khusus sistem. Menu Hybrid hanya mengubah akun manual yang terverifikasi.

Panel dapat memeriksa kelayakan penghapusan dengan `checkCleanup`. Pemeriksaan diulang di bawah kunci tulis saat penghapusan. Akun yang sudah dicabut permanen dapat dihapus sebelum kedaluwarsa bila identitas, catatan, penguncian dan pemeriksaan sesi cocok. Akun berbayar yang kedaluwarsa normal menunggu lewat 30 hari. Kunci luar atau perintah belum pasti memerlukan pemeriksaan. Jangan membuka kunci untuk memaksa penghapusan. Upgrade sendiri tidak menghapus akun.

**v1.3.13 · Registrasi IP dan bukti pencabutan.** Panel v1.5.21 dapat memperbarui IP mesin yang sama setelah verifikasi identitas. Periksa koneksi di alamat lama dahulu, gunakan Maintenance saat menyimpan alamat baru, lalu periksa ulang sebelum mengaktifkan penjualan. Untuk akun yang dicabut, Integration membedakan kunci milik sendiri, kunci luar dan akses yang masih terbuka. Tindakan korektif memerlukan keputusan admin dan pemeriksaan ulang. Upgrade tidak mencabut akses atau membuka kunci akun.

**v1.3.12 · Satu installer Hybrid untuk Newbie 3.3.3, 3.3.5 dan 3.3.7.** Installer membaca versi lokal dan memeriksa isi skrip sebelum memasang pengendali WiraLink. Pemeriksaan masa aktif tiap menit kini langsung lewat WiraLink. Jika pembaruan vendor menimpa `xp`, jadwal ini tidak menjalankan skrip penggantinya. Jadwal pembaruan sertifikat ACME standar yang dikenali tetap aktif.

**v1.3.11 · Antrean SSH Hybrid:** saat konfirmasi akhir pembatasan akun kedaluwarsa terlambat, node dapat membuktikan login sudah terkunci dan tidak ada proses tulis lain. Panel v1.5.20 dapat melanjutkan akun lain bila bukti cocok. Konfirmasi sesi dan hasil perintah asli tetap wajib. Upgrade dari v1.3.9 mempertahankan akun dan pengaturan.

**v1.3.9 · Kuota akun panel:** bila pembacaan pemakaian gagal sementara, akses tetap berjalan dan pemeriksaan berikutnya mencoba lagi dari catatan terakhir. Kunci kuota hanya dipasang saat pemakaian terkonfirmasi mencapai batas. Pemakaian yang belum tercatat saat Xray dimulai ulang bisa terlewat. Upgrade tidak membuka kunci lama atau mengaktifkan izin pemulihan kuota. Panel v1.5.18 memeriksa izin ini sebelum mengirim perintah.

**v1.3.8 · Akun kedaluwarsa:** pada Hybrid, panel v1.5.13 dapat membersihkan akun trial dan gratis yang sudah kedaluwarsa setelah penguncian terkonfirmasi. Akun berbayar menunggu lewat 30 hari. Pemeriksaan SSH memerlukan kepemilikan lock dan laporan sesi bersih. Backup memberi tahu panel jika catatan pemakaian wajib belum tersedia. Upgrade mempertahankan paket dan pemakaian pelanggan.

**Instalasi Hybrid baru:** auto-lock IP VMess, VLESS dan Trojan nonaktif untuk akun panel dan vendor. Nilai limit IP tetap tersimpan. Limit SSH, masa aktif, kuota sesuai paket dan lock manual tetap berlaku. Tidak perlu sertifikat AOP. Upgrade biasa mempertahankan kebijakan node lama.

Nama dasar pesanan SSH, VMess, VLESS dan Trojan boleh dipakai berulang. Bila nama akhir sudah terpakai, hanya pengacakan tiga angka bawaan Newbie yang diulang sebelum akun ditulis. Format nama dan menu manual tetap sama.

Gunakan Node ID yang sama di panel dan installer agar backup cocok. Penjualan diaktifkan terpisah di Admin Web.

## Instalasi Hybrid baru

Pasang vendor kompatibel terlebih dahulu. Jika ada akun lama, verifikasi backup vendor dan koneksinya sebelum memasang Hybrid. Jalankan sebagai `root` di VPS VPN. Untuk node yang sudah memakai Integration, gunakan [pembaruan](#pembaruan).

```bash
(
  set -eu
  cd /root
  url=https://github.com/ddy-devlopment/wiralink-integration/releases/download/v1.3.15
  curl -fsSL --proto '=https' "$url/install.sh" -o wiralink-install.sh
  curl -fsSL --proto '=https' "$url/SHA256SUMS" | awk '$2=="install.sh" {print $1 "  wiralink-install.sh"}' | sha256sum --check -
  bash /root/wiralink-install.sh quickstart --ensure-deps --hybrid
)
```

Konfirmasi IPv4, kosongkan Node ID untuk membuatnya otomatis atau masukkan ID dari panel. Siapkan dua **kunci publik**: backup X25519 (base64) dan akses SSH panel terbatas (ssh-ed25519). Untuk otomasi gunakan `--backup-recipient` dan `--panel-ssh-key`. Jika IPv4 global lebih dari satu, tentukan `--host`. Kunci privat tidak diperlukan di VPS VPN.

Sesudah `activated`, cocokkan **Node ID** dan **fingerprint SSH server ED25519** dengan **Kenali Server** di panel. Fingerprint berasal dari kunci host VPS, bukan kunci login panel atau owner. Periksa dari sesi tepercaya dengan `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256`. Untuk melihat kembali identitas, jalankan `bash /root/wiralink-install.sh status` atau `status --json` untuk otomasi. Uji koneksi dan backup sebelum mengaktifkan penjualan.

## Pilih mode per node

`--hybrid` saat `configure`, `quickstart`, `check-upgrade` atau `upgrade` mengaktifkan pemisahan akun. Untuk settings manual, gunakan `"hybrid": true` seperti contoh. Tanpa opsi ini pemasangan baru tetap mensyaratkan vendor kosong; upgrade biasa mempertahankan mode node. Tidak ada downgrade otomatis.

- **Panel** hanya mengelola akun WiraLink. Akun manual dan lama tetap lokal. Sisa slot penjualan mengikuti kapasitas panel; sisakan ruang untuk pengguna manual saat mengatur kapasitas. Respons `health` juga memuat pemakaian CPU, RAM, disk `/` dan conntrack seluruh VPS bila tersedia, tanpa daftar pengguna.
- **Vendor**: gunakan `menu` → 1 SSH atau 2 Xray, bahkan saat panel offline. Nomor pilihan, pertanyaan, hasil dan navigasi kembali menggunakan skrip asli Newbie. Buat, perpanjang, lihat daftar, kunci/buka, atur IP/kuota, trial dan hapus berdasarkan nama lengkap. Lisensi dan OTP vendor tetap berlaku. Pilihan 9 membuka Backup & Restore. Backup memakai tujuan pengiriman milik vendor. Simpan backup dan kunci secara privat.
- **Administrasi**: cek login dan konfigurasi tidak me-restart Xray. Clear Logs mempertahankan `auth.log` dan `xray/access.log` untuk limiter. Restart Service mencatat trafik sebelum me-restart layanan VPN, termasuk instance OpenVPN aktif. SSH admin, cron, firewall dan UDP Custom dibiarkan berjalan. Setiap start UDP Custom pada Newbie 3.3.5 di lab menambah aturan INPUT dan menulis ulang NAT.
- Adapter lokal memakai pengunci bersama. Expiry mengikuti tanggal provider (Xray WIB, SSH UTC); trial diperiksa setiap menit. Kuota vendor menghitung downlink, penggunaan dipertahankan saat terkunci. SSH memakai sesi langsung yang dapat diatribusikan. Timer lock IP lama tetap berjalan; kunci manual tidak dibuka oleh timer. Perubahan konfigurasi Xray dapat memutus koneksi sementara.
- Integrasi menyimpan menu asli dalam `vendor-originals`, menghentikan dan menonaktifkan SellVPN serta mengisolasi direktori API lama. Restore penuh, updater dan penulis alternatif yang bertabrakan tidak tersedia lewat menu Hybrid. Jangan jalankan salinan skrip asli atau menimpa wrapper saat ada transaksi.
- Sebelum migrasi, simpan dan uji **backup vendor tiap VPS**. Pulihkan data VPN yang diperlukan dan uji koneksi lama **sebelum** memasang Hybrid. Jangan salin akun admin/sistem, cron, API, bridge atau state panel dari server lain. Xray harus cocok di keempat transport. Tanpa file IP, limiter vendor melewati akun tersebut. Konflik identitas, format atau versi yang tidak dikenali menghentikan pemasangan.
- SSH hanya dapat dikelola bila DB dan OS cocok. Baris historis yang sudah kedaluwarsa tanpa akun OS tidak diaktifkan kembali. Login dengan ciri SSH vendor yang ketat namun tanpa DB atau dengan password DB usang dihitung sebagai `sshRetained`: nama dicadangkan, hash dan tanggal OS dipertahankan. Expiry OS tetap berlaku; menu, hapus otomatis dan limiter Hybrid tidak mengubah akun ini. Periksa terpisah bila perlu. Salinan `menu.1` yang identik diamankan agar login vendor tidak menimpa menu Hybrid; OTP tetap milik vendor.
- Backup WiraLink melindungi state managed. Salinan konfigurasi bersama dapat memuat data vendor, tetapi tidak menjamin pemulihan akun manual, timer atau akun OS. Jangan restore seluruh file bersama di atas node aktif.

## Pembaruan

Gunakan instalasi asli v1.2.0 atau v1.3.0–v1.3.14 dengan manifest yang dikenali dan identitas panel yang sesuai. Pembaruan Integration mempertahankan versi vendor. Jika muncul `VENDOR_VERSION_CHANGED`, periksa perubahan vendor, jadwal dan konfigurasi proxy sebelum melanjutkan. Jangan mengganti hash secara otomatis atau memasang ulang di atas data lama.
Untuk node Hybrid kandidat `v130b3` dan `v130b6`, installer memeriksa manifest sumber, bukti aktivasi dan file vendor. `v130b3` mendapat sembilan perintah tambahan untuk menu asli; `v130b6` sudah memilikinya. Mode Hybrid dan salinan asli tetap dipertahankan.
Pastikan Maintenance aktif, worker VPN/observasi mati, tidak ada pekerjaan tertunda,
dan backup sudah diverifikasi. Unduh [install.sh v1.3.15](https://github.com/ddy-devlopment/wiralink-integration/releases/download/v1.3.15/install.sh) sebagai `/root/wiralink-1315.sh`,
cocokkan SHA-256 dengan catatan rilis. Gunakan Node ID dari instalasi di VPS ini.

```bash
bash /root/wiralink-1315.sh check-upgrade --node-id UUID_NODE --json
```

Hanya jika hasilnya `upgrade-available`, jalankan `bash /root/wiralink-1315.sh upgrade --node-id UUID_NODE --json`.
Untuk mematikan auto-lock IP Xray pada Hybrid lama, tambahkan `--no-xray-ip-lock` pada kedua perintah. Jika sudah mati, tidak perlu opsi tambahan. Tambahkan `--hybrid` pada keduanya hanya bila ingin mengubah mode ke Hybrid.
Installer menyimpan salinan file yang diganti ke direktori privat `before-v130-*` dalam folder staging. Data akun, periode kuota, riwayat dan mesin vendor tetap dipertahankan. Jika ada modifikasi lokal, periksa perbedaannya terlebih dahulu.
Periksa lagi dengan `check-upgrade`: hasil harus `already-current`. Cek koneksi dan backup
melalui panel. Status aktivasi awal bukan bukti versi upgrade. Jika ada kesalahan atau SSH terputus,
periksa dahulu; jangan hapus pengunci, timpa file, atau ulangi `quickstart`.

## Pemeriksaan dan pemasangan bertahap

| Kondisi VPS | Hasil `quickstart` |
|---|---|
| Belum ada instalasi | Memeriksa prasyarat dan kompatibilitas vendor, lalu memasang integrasi jika pemeriksaan lulus. |
| Instalasi sebelumnya berhasil | `WiraLink sudah berhasil dipasang. Tidak dipasang ulang.` |
| Instalasi sebelumnya gagal | `Instalasi sebelumnya gagal dan perlu diperiksa. Tidak dipasang ulang.` |
| Ada data instalasi tetapi hasilnya belum pasti | `Instalasi dilewati. Hasil instalasi sebelumnya belum dapat dipastikan.` |

Pada tiga kondisi terakhir, hasil langsung tampil tanpa perintah tambahan. Kode keluar `1`
berarti percobaan pemasangan baru dilewati. Hasil berasal dari catatan aktivasi lokal;
koneksi panel dan login VPN pelanggan tetap perlu diuji terpisah.

Untuk memisahkan pemeriksaan dari aktivasi pada VPS baru, gunakan urutan ini sebagai pengganti `quickstart`:

```sh
bash /root/wiralink-install.sh configure --ensure-deps --hybrid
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

## Opsi lanjutan: Cloudflare AOP

AOP terpisah dari auto-lock IP. Tanpa `--aop-public`, upgrade mempertahankan konfigurasi proxy sebelumnya. Untuk instalasi yang sengaja memakai [AOP per hostname](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/set-up/per-hostname/), gunakan hanya rantai publik `--aop-public /root/3-vps-public.pem` saat `configure`/`quickstart` atau pada kedua tahap pembaruan. Kunci privat tetap di luar VPS. Perubahan sertifikat memuat ulang proxy; pastikan asosiasi hostname, SNI dan sertifikat cocok, kemudian uji direct dan WebSocket TLS 443 melalui setiap hostname. Ketidakcocokan dapat menolak koneksi.

## Prasyarat dan cakupan

- Linux/systemd/root, Python 3.10–3.12 (`python3-cryptography`, `curl`, `cron`, `at`
  — otomatis dipastikan oleh `--ensure-deps` pada Ubuntu/Debian).
- OS/vendor dipasang owner terlebih dahulu; profil vendor harus cocok dengan pin
  source/config/layout installer. Vendor lain ditolak oleh preflight.
- Timezone WIB tetap, misalnya `Asia/Jakarta`.
- Jalankan `preflight` untuk instalasi baru atau `check-upgrade` untuk instalasi yang sudah aktif. Nomor versi yang cocok saja belum cukup: skrip, konfigurasi dan jadwal juga harus sesuai. Perubahan lokal pada `/etc/cron.d/wiralink-fresh` menghentikan pembaruan dengan `SCHEDULE_CHANGED`. Akses SSH admin dipertahankan.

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
python3 tools/build.py --repository ddy-devlopment/wiralink-integration --output dist/v1.3.15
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
