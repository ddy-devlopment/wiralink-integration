# WiraLink VPN Integration

Installer integrasi panel untuk **VPS fresh yang sudah terpasang vendor VPN**.
Repo ini terpisah dari aplikasi panel/PPOB. Paket hanya berisi source integrasi,
enam engine vendor yang dipin hash, dan template pengaturan.

**v1.2.0** · Kuota kelipatan durasi dan progres perpanjangan, buka kunci IP oleh admin, serta ping internet dari node. Gunakan Node ID yang sama di panel dan installer agar backup cocok. Penjualan diaktifkan terpisah di Admin Web.

## Pembaruan dari v1.1.0 (termasuk node yang sudah berisi akun)

Perbarui integrasi sebelum Panel v1.4.0. Gunakan instalasi v1.1.0 asli yang berhasil dan sesuai identitas panel.
Pastikan Maintenance aktif, worker VPN/observasi mati, tidak ada pekerjaan tertunda,
dan backup sudah diverifikasi. Unduh `install.sh` v1.2.0 sebagai `/root/wiralink-120.sh`,
cocokkan SHA-256 dengan catatan rilis. Gunakan Node ID dari instalasi di VPS ini.

```bash
bash /root/wiralink-120.sh check-upgrade --node-id UUID_NODE --json
```

Hanya jika hasilnya `upgrade-available`, jalankan `bash /root/wiralink-120.sh upgrade --node-id UUID_NODE --json`.
Installer menyimpan salinan file yang diganti ke direktori privat `before-v120-*` dalam folder staging. Data akun, periode kuota, riwayat dan mesin vendor tetap dipertahankan. Jika ada modifikasi lokal, periksa perbedaannya terlebih dahulu.
Periksa lagi dengan `check-upgrade`: hasil harus `already-current`. Cek koneksi dan backup
melalui panel. Status aktivasi awal bukan bukti versi upgrade. Jika ada kesalahan atau SSH terputus,
periksa dahulu; jangan hapus pengunci, timpa file, atau ulangi `quickstart`.

## Instalasi baru

Jalankan sebagai `root` di VPS VPN dengan vendor kompatibel. Ganti dua isian **kunci publik**. Cocokkan SHA-256 installer dengan catatan rilis.

```bash
(
  set -eu
  cd /root
  url=https://github.com/ddy-devlopment/wiralink-integration/releases/download/v1.2.0
  curl -fsSL --proto '=https' "$url/install.sh" -o wiralink-install.sh
  curl -fsSL --proto '=https' "$url/SHA256SUMS" | awk '$2=="install.sh" {print $1 "  wiralink-install.sh"}' | sha256sum --check -
  bash /root/wiralink-install.sh quickstart --ensure-deps \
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
bash /root/wiralink-install.sh configure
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
- Belum ada akun VPN pelanggan; admin SSH existing dipertahankan.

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
