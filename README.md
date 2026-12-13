# WiraLink VPN Integration

Installer integrasi panel untuk **VPS fresh yang sudah terpasang vendor VPN**.
Repo ini terpisah dari aplikasi panel/PPOB. Paket hanya berisi source integrasi,
enam engine vendor yang dipin hash, dan template pengaturan.

**Status: release candidate. Fresh-node live acceptance belum selesai dan sales
tetap disabled.** Distribusi via GitHub tidak mengubah status acceptance.

## Instalasi 1x Command (Quickstart)

Release WiraLink terbaru: [rc-164a2e3857e99afe](https://github.com/ddy-devlopment/wiralink-integration/releases/tag/rc-164a2e3857e99afe).
Jalankan sebagai `root` **setelah OS + script vendor fresh yang kompatibel terpasang**.
Command di bawah mendeteksi otomatis IPv4 global VPS, membuat UUID node baru,
mengecek/memasang prasyarat OS (`--ensure-deps`), menjalankan `preflight` + `install`,
menunggu aktivasi selesai, lalu mencetak JSON `status` beserta `nodeRegistration`
(`host`, `nodeId`, `machineId`, `sshHostKeyFingerprint`) untuk didaftarkan ke panel.

Ganti kedua placeholder public key, lalu salin seluruh command berikut:

```sh
curl --fail --location --proto '=https' --tlsv1.2 \
  https://github.com/ddy-devlopment/wiralink-integration/releases/download/rc-164a2e3857e99afe/install.sh \
  -o /root/wiralink-install.sh && \
printf '%s  %s\n' f0890fdacdb96c0a20aa7ddf978502733ca5c4d5edf79dc562340ed7018b2bc9 /root/wiralink-install.sh | sha256sum --check - && \
bash /root/wiralink-install.sh quickstart \
  --ensure-deps \
  --backup-recipient 'BASE64_X25519_PUBLIC_KEY' \
  --panel-ssh-key 'ssh-ed25519 PANEL_PUBLIC_KEY'
```

Enam aset release telah diunduh ulang tanpa autentikasi dan seluruh checksum
cocok. Delapan tes distribusi offline lulus. Ini bukan bukti pemasangan live
fresh. Tag release menunjuk source paket yang dibekukan; README branch `main`
dapat lebih baru.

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

Pada build lokal setelah rilis di atas, `quickstart` menampilkan progres empat tahap
dan `status` memberikan ringkasan berbahasa Indonesia jika dijalankan di terminal.
`[TUNGGU]` berarti hasil aktivasi belum tersedia; `[PERIKSA]` bukan izin mengulang
instalasi. `activated` berarti instalasi berhasil; `readyForSales: false` adalah
penanda rilis uji, bukan kesalahan instalasi. Untuk registrasi node atau otomasi,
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
`/root/wiralink-lab`; itu nama path, bukan identitas atau data lab.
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
dan harus tetap privat; jangan mengunggah `/root/wiralink-lab` atau stage ke repo.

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
aset existing; simpan setiap candidate di direktori output baru bila perlu.

## Verifikasi lokal

Suite portable memakai container Linux network-none. Uji fresh fixture menguji
publication, rollback setelah kegagalan, crypto backup v4, deteksi otomatis IPv4,
quickstart non-interaktif/anti-replay, dan admin-key retention.
Fixture sintetis bukan bukti live acceptance pada vendor fresh.
