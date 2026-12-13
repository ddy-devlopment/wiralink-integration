# WiraLink VPN Integration

Installer integrasi panel untuk **VPS fresh yang sudah terpasang vendor VPN**.
Repo ini terpisah dari aplikasi panel/PPOB. Paket hanya berisi source integrasi,
enam engine vendor yang dipin hash, dan template pengaturan.

**Status: release candidate. Fresh-node live acceptance belum selesai dan sales
tetap disabled.** Distribusi via GitHub tidak mengubah status acceptance.

## Instalasi 1x Command (Quickstart)

Gunakan URL dan checksum yang sama untuk dua kondisi berikut. Jalankan sebagai `root`.
Public key **hanya diperlukan saat pemasangan pertama di VPS baru**.

### VPS baru — pasang integrasi

Setelah OS dan skrip vendor selesai dipasang, ganti kedua placeholder dengan
**public key** backup dan panel milikmu, lalu salin seluruh blok:

```sh
curl --fail --location --proto '=https' --tlsv1.2 \
  https://github.com/ddy-devlopment/wiralink-integration/releases/download/rc-a917b701ba0523c6-640e8ecfd390/install.sh \
  -o /root/wiralink-install.sh && \
printf '%s  %s\n' f49c2235b0fedbcef7acfb88b6180c65f069de03dd7e12a575b4cd92324266e6 /root/wiralink-install.sh | sha256sum --check --quiet - && \
bash /root/wiralink-install.sh quickstart \
  --ensure-deps \
  --backup-recipient 'BASE64_X25519_PUBLIC_KEY' \
  --panel-ssh-key 'ssh-ed25519 PANEL_PUBLIC_KEY'
```

### VPS yang sudah terpasang — cek tanpa public key

Salin blok di bawah apa adanya; tidak ada placeholder yang perlu diganti.
Saat menemukan instalasi sebelumnya, `quickstart` membaca hasilnya sebelum
memproses opsi public key. Jika kedua opsi tadi ikut tersalin, keduanya diabaikan.

```sh
curl --fail --location --proto '=https' --tlsv1.2 \
  https://github.com/ddy-devlopment/wiralink-integration/releases/download/rc-a917b701ba0523c6-640e8ecfd390/install.sh \
  -o /root/wiralink-install.sh && \
printf '%s  %s\n' f49c2235b0fedbcef7acfb88b6180c65f069de03dd7e12a575b4cd92324266e6 /root/wiralink-install.sh | sha256sum --check --quiet - && \
bash /root/wiralink-install.sh quickstart
```

Pada kondisi ini installer hanya membaca receipt lokal dan tidak melakukan
pemasangan ulang, tidak mengubah public key, serta tidak meminta public key.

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
