"""Embedded in release install.sh; download and verify before executing payload."""
import argparse
import base64
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import urllib.request
import uuid

RELEASE = None  # Replaced with the pinned release descriptor at build time.
MAX_ARCHIVE = 8 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
SETTINGS_PATH = Path('/root/integration-settings.json')
STAGE_PATH = Path('/root/wiralink-integration-stage')
NODE_ROOT_PATH = Path('/root/wiralink-vpn')
SSH_HOST_ED25519_PUB = Path('/etc/ssh/ssh_host_ed25519_key.pub')
MACHINE_ID_PATH = Path('/etc/machine-id')
INSTALL_UNIT = 'wiralink-integration-install'
LEGACY_STAGE = Path('/root/nusalink-integration-stage')
LEGACY_ROOT = Path('/root/nusalink-lab')

# Only fixed operator messages are rendered. Raw service errors may contain secrets.
STATUS_TEXT = {
    'configured': '[OK] KONFIGURASI: pengaturan node tersimpan. Berikutnya: jalankan preflight.',
    'preflight-passed': '[OK] PREFLIGHT: VPS dan vendor kompatibel.',
    'submitted': '[TUNGGU] INSTALASI: permintaan diterima, tetapi aktivasi belum selesai.',
    'activated': 'Instalasi VPS: BERHASIL. WiraLink sudah terpasang dan aktif.',
    'not-started': '[INFO] INSTALASI: belum ada catatan aktivasi.',
    'release-running': '[TUNGGU] INSTALASI: proses aktivasi sedang berjalan.',
    'restoring-cron': '[TUNGGU] PEMULIHAN: jadwal tugas sedang dipulihkan.',
    'failed-restored': '[GAGAL] INSTALASI: aktivasi gagal, tetapi cron awal sudah dipulihkan.',
    'recovery-required': '[GAGAL] PEMULIHAN: perlu pemeriksaan operator sebelum melanjutkan.',
}
HINTS = {
    'EXISTING_STATE_INSPECT_STATUS': 'Data instalasi sebelumnya ditemukan. Jangan hapus data atau ulangi quickstart.',
    'EXISTING_ACCOUNTS': 'Akun VPN sudah ada. Periksa backup dan gunakan mode Hybrid pada vendor kompatibel.',
    'HYBRID_SSH_INCOMPLETE': 'Data SSH vendor dan akun OS belum cocok. Periksa hasil restore.',
    'HYBRID_VENDOR_CHANGED': 'Skrip atau jadwal vendor tidak cocok dengan versi yang diuji.',
    'GLOBAL_IPV4_NOT_DETECTED': 'IPv4 publik tidak terdeteksi. Periksa jaringan dan opsi --host.',
    'MULTIPLE_GLOBAL_IPV4_SPECIFY_HOST': 'Ada beberapa IPv4 publik. Tentukan alamat dengan --host.',
    'PENDING_JOBS': 'Ada tugas terjadwal yang belum selesai.',
    'LINUX_ROOT_REQUIRED': 'Jalankan dari terminal Linux sebagai root.',
}
CHECK_STATUS = 'Cek hasil: bash /root/wiralink-install.sh status. Jangan ulangi quickstart.'

def summary(payload):
    if not isinstance(payload, dict):
        payload = {}
    status = payload.get('status')
    print(STATUS_TEXT.get(status, '[PERIKSA] Hasil aktivasi belum terkonfirmasi.') if isinstance(status, str) else '[PERIKSA] Status tidak tersedia.')
    if payload.get('cronRestoration') == 'confirmed':
        print('[OK] Status awal cron sudah dipulihkan.')
    if status == 'preflight-passed' and payload.get('hybrid') is True:
        counts = payload['vendorAccounts']
        print('Akun vendor (tanpa impor):', ', '.join(f'{p}: {counts[p]}' for p in ('ssh','vmess','vless','trojan')))
        if counts.get('sshRetained'):
            print('SSH lama hanya dipertahankan di OS (tanpa perubahan otomatis):', counts['sshRetained'])
    errors = payload.get('errors')
    if isinstance(errors, list):
        if errors:
            print('Kesalahan instalasi yang tercatat:', len(errors))
        else:
            print('Kesalahan instalasi: tidak ada yang tercatat.')
        phases = {'release-running': 'aktivasi', 'cron-restore': 'pemulihan cron', 'writer-restore': 'pemulihan layanan', 'receipt': 'pemeriksaan hasil'}
        for error in errors[:10]:
            phase = error.get('phase') if isinstance(error, dict) else None
            print(' - Tahap:', phases.get(phase, 'lainnya') if isinstance(phase, str) else 'lainnya')
    code = payload.get('code')
    if isinstance(code, str) and code in HINTS:
        print(HINTS[code])
    if status == 'activated':
        registration = payload.get('nodeRegistration') or {}
        if registration.get('nodeId'):
            print('Node ID:', registration['nodeId'])
        if registration.get('sshHostKeyFingerprint'):
            print('Fingerprint SSH server (ED25519):', registration['sshHostKeyFingerprint'])
            print('Cocokkan dengan “Kenali Server” di panel.')
        print('Akun dan koneksi VPN: tidak diuji oleh installer.')
    if payload.get('readyForSales') is False:
        print('Penjualan diatur terpisah di Admin Web.')
    if status == 'activated':
        print('Berikutnya: cocokkan node di panel, buat akun sendiri, lalu coba sambungkan VPN.')
        print('Detail untuk panel: bash /root/wiralink-install.sh status --json')
    elif status not in ('configured', 'preflight-passed', 'not-started'):
        print(CHECK_STATUS)

def render_result(result, human):
    if not human:
        return _emit_result(result)
    try:
        payload = json.loads(result.stdout)
    except ValueError:
        payload = None
    summary(payload)


def require(ok, code):
    if not ok:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def detect_global_ipv4s():
    raw = subprocess.check_output(['ip', '-j', '-4', 'address', 'show'], timeout=15)
    interfaces = json.loads(raw)
    found = []
    for iface in interfaces:
        for info in iface.get('addr_info', []):
            local = info.get('local')
            if not isinstance(local, str):
                continue
            try:
                addr = ipaddress.IPv4Address(local)
            except ipaddress.AddressValueError:
                continue
            if addr.is_global and str(addr) not in found:
                found.append(str(addr))
    return found


def resolve_host(explicit_host='', detected=None):
    explicit = (explicit_host or '').strip()
    if explicit:
        return explicit
    candidates = detect_global_ipv4s() if detected is None else list(detected)
    if len(candidates) == 1:
        return candidates[0]
    if not candidates:
        raise ValueError('GLOBAL_IPV4_NOT_DETECTED')
    raise ValueError('MULTIPLE_GLOBAL_IPV4_SPECIFY_HOST')


def missing_dependencies():
    missing = []
    if importlib.util.find_spec('cryptography') is None:
        missing.append('python3-cryptography')
    if shutil.which('atq') is None:
        missing.append('at')
    if shutil.which('curl') is None:
        missing.append('curl')
    return missing


def ensure_os_dependencies(auto_install=False):
    missing = missing_dependencies()
    if not missing:
        return []
    codes = {
        'python3-cryptography': 'MISSING_DEPENDENCY_CRYPTOGRAPHY',
        'at': 'MISSING_DEPENDENCY_AT',
        'curl': 'MISSING_DEPENDENCY_CURL',
    }
    if not auto_install:
        raise ValueError(codes[missing[0]])
    env = dict(os.environ, DEBIAN_FRONTEND='noninteractive')
    subprocess.run(['apt-get', 'update'], check=True, capture_output=True, timeout=180, env=env)
    subprocess.run(['apt-get', 'install', '-y', '--no-install-recommends', *missing],
                   check=True, capture_output=True, timeout=300, env=env)
    if 'at' in missing:
        subprocess.run(['systemctl', 'enable', '--now', 'atd.service'],
                       check=False, capture_output=True, timeout=30)
    remaining = missing_dependencies()
    require(not remaining, 'MISSING_DEPENDENCY_AFTER_INSTALL')
    return missing


def ssh_ed25519_fingerprint(pub_line):
    parts = pub_line.strip().split()
    require(len(parts) >= 2 and parts[0] == 'ssh-ed25519', 'SSH_HOST_KEY_UNSUPPORTED')
    raw = base64.b64decode(parts[1], validate=True)
    digest = base64.b64encode(hashlib.sha256(raw).digest()).decode('ascii').rstrip('=')
    return 'SHA256:' + digest, parts[0] + ' ' + parts[1]


def node_registration_info(*, settings_path=None, node_root=None, machine_id_path=None, host_pub_path=None):
    sp = Path(settings_path) if settings_path is not None else SETTINGS_PATH
    lr = Path(node_root) if node_root is not None else NODE_ROOT_PATH
    mp = Path(machine_id_path) if machine_id_path is not None else MACHINE_ID_PATH
    hp = Path(host_pub_path) if host_pub_path is not None else SSH_HOST_ED25519_PUB
    policy_path = lr / 'policy.json'
    if not (os.path.isfile(sp) and not os.path.islink(sp)) and not (os.path.isfile(policy_path) and not os.path.islink(policy_path)):
        return None
    info = {}
    source = policy_path if (os.path.isfile(policy_path) and not os.path.islink(policy_path)) else sp
    try:
        loaded = json.loads(source.read_text(encoding='utf-8'))
        for field in ('host', 'nodeId', 'installationId'):
            if isinstance(loaded.get(field), str) and loaded[field]:
                info[field] = loaded[field]
    except (OSError, ValueError):
        pass
    if os.path.isfile(mp) and not os.path.islink(mp):
        try:
            machine = mp.read_text(encoding='utf-8').strip()
            if re.fullmatch(r'[0-9a-f]{32}', machine):
                info['machineId'] = machine
        except OSError:
            pass
    if os.path.isfile(hp) and not os.path.islink(hp):
        try:
            fp, pub = ssh_ed25519_fingerprint(hp.read_text(encoding='utf-8'))
            info['sshHostKeyFingerprint'] = fp
            info['sshHostPublicKey'] = pub
        except (OSError, ValueError):
            pass
    return info or None


def archive_files(path, release):
    raw = path.read_bytes()
    require(len(raw) <= MAX_ARCHIVE and sha(raw) == release['archiveSha256'], 'ARCHIVE_HASH_MISMATCH')
    files, total = {}, 0
    with tarfile.open(path, 'r:gz') as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            require(member.isfile() and not name.is_absolute() and len(name.parts) > 1
                    and name.parts[0] == 'wiralink-integration'
                    and all(re.fullmatch(r'[A-Za-z0-9_.-]+', p) and p not in ('.', '..') for p in name.parts)
                    and member.name == name.as_posix(), 'ARCHIVE_PATH_INVALID')
            relative = '/'.join(name.parts[1:])
            require(relative not in files and 0 <= member.size <= MAX_ARCHIVE, 'ARCHIVE_ENTRY_INVALID')
            total += member.size
            require(total <= MAX_TOTAL and len(files) < 256, 'ARCHIVE_BOUND')
            files[relative] = archive.extractfile(member).read()
    require('manifest.json' in files and sha(files['manifest.json']) == release['manifestSha256'], 'MANIFEST_HASH_MISMATCH')
    manifest = json.loads(files['manifest.json'])
    require(manifest.get('format') == 'wiralink-integration-release-v1'
            and manifest.get('version') == release['tag'] and manifest.get('readyForSales') is False
            and set(files) == set(manifest['files']) | {'manifest.json'}, 'MANIFEST_INVALID')
    for name, row in manifest['files'].items():
        require(row == {'sha256': sha(files[name]), 'bytes': len(files[name])}, 'PAYLOAD_HASH_MISMATCH')
    return files


def download(url, destination):
    require(url.startswith('https://github.com/'), 'DOWNLOAD_URL_INVALID')
    request = urllib.request.Request(url, headers={'User-Agent': 'wiralink-integration-installer'})
    with urllib.request.urlopen(request, timeout=60) as response:
        require(response.url.startswith('https://'), 'DOWNLOAD_TLS_REQUIRED')
        with destination.open('xb') as out:
            total = 0
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                require(total <= MAX_ARCHIVE, 'DOWNLOAD_TOO_LARGE')
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())


def protected_directory(path):
    if not path.exists():
        path.mkdir(mode=0o700)
    info = path.lstat()
    require(not path.is_symlink() and path.is_dir() and info.st_uid == 0
            and info.st_mode & 0o077 == 0, 'DOWNLOAD_DIRECTORY_UNSAFE')


def bundle(release):
    parent = Path('/root/wiralink-downloads')
    protected_directory(parent)
    dest = parent / release['manifestSha256']
    if os.path.lexists(dest):
        protected_directory(dest)
        archive = dest / release['archive']
        require(not archive.is_symlink() and archive.is_file(), 'DOWNLOAD_INCOMPLETE_INSPECT')
        files = archive_files(archive, release)
        root = dest / 'wiralink-integration'
        require(root.is_dir() and not root.is_symlink(), 'EXTRACTION_INCOMPLETE_INSPECT')
        found = set()
        for p in root.rglob('*'):
            require(not p.is_symlink(), 'BUNDLE_SYMLINK')
            if p.is_file():
                name = p.relative_to(root).as_posix()
                require(name in files and p.read_bytes() == files[name], 'BUNDLE_CHANGED')
                found.add(name)
        require(found == set(files), 'BUNDLE_INCOMPLETE_INSPECT')
        return root
    dest.mkdir(mode=0o700)
    archive = dest / release['archive']
    url = 'https://github.com/' + release['repository'] + '/releases/download/' + release['tag'] + '/' + release['archive']
    download(url, archive)
    files = archive_files(archive, release)
    root = dest / 'wiralink-integration'
    root.mkdir(mode=0o700)
    for name, raw in files.items():
        path = root / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open('xb') as out:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
    return root


def configure(root, args=None, *, settings_path=None, detector=None):
    settings = Path(settings_path) if settings_path is not None else SETTINGS_PATH
    require(not os.path.lexists(settings), 'SETTINGS_EXISTS_PRESERVED')
    if getattr(args, 'ensure_deps', False):
        ensure_os_dependencies(True)
    else:
        require(importlib.util.find_spec('cryptography') is not None, 'MISSING_DEPENDENCY_CRYPTOGRAPHY')
    explicit_host = (getattr(args, 'host', '') or '').strip()
    explicit_node_id = (getattr(args, 'node_id', '') or '').strip()
    backup_key = (getattr(args, 'backup_recipient', '') or '').strip()
    panel_key = (getattr(args, 'panel_ssh_key', '') or '').strip()

    def safe_detect():
        try:
            return (detector or detect_global_ipv4s)()
        except (OSError, ValueError, subprocess.SubprocessError):
            return []

    if backup_key and panel_key:
        detected = safe_detect() if not explicit_host else []
        host = resolve_host(explicit_host, detected)
        node_id = explicit_node_id or str(uuid.uuid4())
        value = {
            'host': host,
            'nodeId': node_id,
            'backupRecipient': backup_key,
            'panelSshPublicKey': panel_key,
        }
    else:
        detected = safe_detect() if not explicit_host else []
        with open('/dev/tty', 'r+') as terminal:
            def ask(label, default=None, optional=False):
                suffix = f' [{default}]' if default else ''
                terminal.write(label + suffix + ': ')
                terminal.flush()
                raw = terminal.readline()
                require(bool(raw), 'INPUT_REQUIRED')
                stripped = raw.strip()
                if stripped:
                    return stripped
                if default is not None:
                    return default
                if optional:
                    return ''
                raise ValueError('INPUT_REQUIRED')

            host = explicit_host or ask('IPv4 VPS', default=detected[0] if len(detected) == 1 else None)
            node_id = explicit_node_id or ask('UUID node (kosong = otomatis)', optional=True) or str(uuid.uuid4())
            value = {
                'host': host,
                'nodeId': node_id,
                'backupRecipient': backup_key or ask('Public key backup X25519 (base64)'),
                'panelSshPublicKey': panel_key or ask('Public key panel SSH (ssh-ed25519 ...)'),
            }
    # Code has been verified against pinned archive and manifest before import.
    sources_dir = str(Path(root) / 'sources')
    if sources_dir not in sys.path:
        sys.path.insert(0, sources_dir)
    from fresh_vendor_profile import settings as validate
    if getattr(args, 'hybrid', False):
        value['hybrid'] = True
    if getattr(args, 'aop_public', None):
        value['aopPublicChain'] = aop_input(args.aop_public)
    value = validate(value)
    with settings.open('x', encoding='utf-8') as out:
        json.dump(value, out)
        out.flush()
        os.fsync(out.fileno())
    return {
        'status': 'configured',
        'path': str(settings),
        'host': value['host'],
        'nodeId': value['nodeId'],
        'nextAction': 'preflight',
    }


def _unit_active_state():
    result = subprocess.run(['systemctl', 'show', INSTALL_UNIT, '--property=ActiveState', '--value'],
                            capture_output=True, text=True, timeout=15)
    return result.stdout.strip() if result.returncode == 0 else ''


def _run_install_py(root, action_args):
    return subprocess.run([sys.executable, '-B', str(Path(root) / 'install.py'), *action_args],
                          capture_output=True, text=True, check=False)


def _emit_result(result):
    if result.stdout:
        sys.stdout.write(result.stdout)
        if not result.stdout.endswith('\n'):
            sys.stdout.write('\n')
        sys.stdout.flush()
    if result.stderr:
        sys.stderr.write(result.stderr)
        if not result.stderr.endswith('\n'):
            sys.stderr.write('\n')
        sys.stderr.flush()


def run_status(root, *, runner=None, settings_path=None, node_root=None, machine_id_path=None, host_pub_path=None, human=False):
    call = runner or _run_install_py
    result = call(root, ['status'])
    if not result.stdout.strip():
        render_result(result, human)
        return result.returncode
    try:
        payload = json.loads(result.stdout)
    except ValueError:
        render_result(result, human)
        return result.returncode
    registration = node_registration_info(
        settings_path=settings_path,
        node_root=node_root,
        machine_id_path=machine_id_path,
        host_pub_path=host_pub_path,
    )
    if registration is not None and isinstance(payload, dict):
        payload['nodeRegistration'] = registration
    summary(payload) if human else print(json.dumps(payload))
    return result.returncode


def quickstart(root, release, args=None, *, settings_path=None, stage_path=None, node_root=None,
               machine_id_path=None, host_pub_path=None, runner=None, unit_state_fn=None, detector=None, human=False):
    sp = Path(settings_path) if settings_path is not None else SETTINGS_PATH
    st = Path(stage_path) if stage_path is not None else STAGE_PATH
    lr = Path(node_root) if node_root is not None else NODE_ROOT_PATH
    require(not any(os.path.lexists(p) for p in (sp, st, lr)), 'EXISTING_STATE_INSPECT_STATUS')
    def progress(line):
        if human:
            print(line, flush=True)
    progress('[1/4] Memeriksa prasyarat OS dan menyiapkan pengaturan node...')
    ensure_os_dependencies(bool(getattr(args, 'ensure_deps', False)))
    configure(root, args, settings_path=sp, detector=detector)
    call = runner or _run_install_py
    progress('[OK] Prasyarat tersedia dan pengaturan node tersimpan.')
    for step in ('preflight', 'install'):
        progress('[2/4] Memeriksa kompatibilitas VPS dan vendor...' if step == 'preflight' else '[3/4] Mengirim permintaan instalasi...')
        res = call(root, [step, '--sha256', release['manifestSha256'], '--settings', str(sp)])
        if res.returncode != 0:
            progress('[GAGAL] Pemeriksaan awal tidak lulus.' if step == 'preflight' else '[PERIKSA] Pengiriman instalasi belum terkonfirmasi.')
            render_result(res, human)
            return res.returncode or 1
        progress('[OK] Pemeriksaan awal lulus.' if step == 'preflight' else '[OK] Permintaan instalasi diterima.')
    state_fn = unit_state_fn or _unit_active_state
    deadline = time.monotonic() + 90.0
    progress('[4/4] Menunggu hasil aktivasi...')
    while time.monotonic() < deadline:
        if state_fn() != 'activating':
            break
        time.sleep(0.5)
    res = call(root, ['status'])
    if not res.stdout.strip():
        render_result(res, human)
        return res.returncode or 1
    try:
        payload = json.loads(res.stdout)
    except ValueError:
        render_result(res, human)
        return 1
    registration = node_registration_info(
        settings_path=sp,
        node_root=lr,
        machine_id_path=machine_id_path,
        host_pub_path=host_pub_path,
    )
    if registration is not None and isinstance(payload, dict):
        payload['nodeRegistration'] = registration
    summary(payload) if human else print(json.dumps(payload))
    return 0 if isinstance(payload, dict) and payload.get('status') == 'activated' else 1


def repeat_result(stage):
    # Read only the saved activation result. Never fetch a bundle or execute staged code.
    unknown = 'Instalasi dilewati. Hasil instalasi sebelumnya belum dapat dipastikan.'
    if stage is None:
        return unknown
    try:
        protected = stage.lstat()
        if not stat.S_ISDIR(protected.st_mode) or protected.st_uid != 0 or protected.st_mode & 0o022:
            return unknown
        path = stage / 'fresh-activation.json'
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
            s = os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_uid != 0 or s.st_mode & 0o022:
                return unknown
            data = f.read(65537)
        if len(data) > 65536:
            return unknown
        receipt = json.loads(data)
        status = receipt.get('status') if isinstance(receipt, dict) else None
        if status == 'activated' and receipt.get('releaseOutcome') == 'activated' and receipt.get('errors') == []:
            return 'WiraLink sudah berhasil dipasang. Tidak dipasang ulang.'
        if status in ('recovery-required', 'failed-restored'):
            return 'Instalasi sebelumnya gagal dan perlu diperiksa. Tidak dipasang ulang.'
    except (OSError, ValueError, RecursionError):
        pass
    return unknown

def aop_input(path):
    from fresh_release import read
    return read(Path(path).absolute()).decode('ascii').replace('\r\n', '\n')


def upgrade_node(bundle_root, node_id, apply=False, hybrid=False, aop_public=None, no_xray_ip_lock=False):
    """Upgrade pinned installations in place, preserving an existing Hybrid setup."""
    require(node_id and str(uuid.UUID(node_id)) == node_id, 'EXPECTED_NODE_ID_REQUIRED')
    # bundle() already checked every byte against the descriptor embedded in install.sh.
    sources = bundle_root / 'sources'
    sys.path.insert(0, str(sources))
    import fresh_release as fs
    import integration_release
    import node_identity
    from vendor_guard import verify_vendor_manifest
    from xray_loaded_config import legacy_writer_guard

    root = NODE_ROOT_PATH
    state = root / 'state'
    fence = state / 'circuit-breaker.json'
    old_digest = 'ef02a5b093dd77e86e13240b60d7722286f3c37b0e1545eabbe8f1ad6cc47762'
    hybrid_b3_digest = '8e10652aac96d769ba6ce7d0fccc5ca877d6fa0bc560ce0fb23ca520e0c7a6be'
    hybrid_b6_digest = 'fad675d8af6ad6dac55716c2318f6a98caed3265bd214e7e431587c89e1947d6'
    v130_digest = '1ec39f7edce3e126470daccc6eb6964a48cf9641d9551ae8c1da2b1ba46f94ce'
    v131_digest = '4fc7b21b8a5c6f14025e09a8409ca8ef20daf6e9c9446986b044a7350268d7b5'
    v132_digest = 'a50e270129303918555ba16c3f3e100b64e1647722d5fe498daa1ee6b8c0a8c9'
    v133_digest = 'd6d501b929dd6ab5c3ff95a4052636d447a682b2767e533a0adb672451e6fa91'
    v134_digest = 'd071880daa9b1787f9040044283e5ed4891b33b98a4b81b3c345fca469ddf278'
    v135_digest = '101eb1866181c2502676926cdcdbbba876557772ed4722b037df1de2112db749'
    v136_digest = '01d0b4cd42ef1cf7ec7352fa3f4a08437b0983d03e5390eb747a0f242021f8eb'
    v137_digest = '20b5d5d087370af63f014f364dfc79f4e6df377fa8179c4326e1e3ac6c62306c'
    v138_digest = 'bb463ec626b23ff78f6682ed6ea3b45e5d92b8c665585badd9e4463799668c91'
    v139_digest = '20df3c273fb7ef590b0c2cb9d3aeb4bd84786e7112a3484a0b9c3fc80955b3d4'
    v1310_digest = 'b2e8d93de4d5c2dc5f89bd02e8dd211f30d9c3af894e9efd1980376b4df7e418'
    v1311_digest = '360df7af147860862e26224f3d320524a8bd319457981827b98f70074e09ff3a'
    v1311_compat_digest = '8362c7e79d30197f273a0f10ac8e1beecd3a4f7f95314e8a1b0d69fcaf94d2ea'
    v1312_digest = '1624179298a9d274c020bc24cbf6d7f4da934bb61e77f3bd9efade132e2a1b43'
    v1313_digest = 'f558825a2016d299d9418c65c3c1ef0ea449d473bbef3ea4ce53f9b948ed461c'
    v1314_digest = '035d2690416c5598b405c4298d62d57ce6f10b289373bd4baa40e30a8fde6755'
    patch_digests = (v130_digest, v131_digest, v132_digest, v133_digest, v134_digest, v135_digest,
                     v136_digest, v137_digest, v138_digest, v139_digest, v1310_digest,
                     v1311_digest, v1311_compat_digest, v1312_digest, v1313_digest, v1314_digest)
    def load(path):
        return json.loads(fs.read(path), object_pairs_hook=fs.unique)

    require(RELEASE['tag'] == integration_release.VERSION, 'UPGRADE_TARGET_UNSUPPORTED')
    manifest = load(bundle_root / 'manifest.json')
    target = {k[8:]: v['sha256'] for k, v in manifest['files'].items() if k.startswith('sources/')}
    fs.native_preflight(sources)
    with fs.locked(Path('/run/lock/wiralink-vpn.lock')):
        for directory in (root, state, STAGE_PATH):
            require(stat.S_IMODE(fs.protected(directory, directory=True).st_mode) == 0o700, 'PRIVATE_DIRECTORY_REQUIRED')
        legacy_writer_guard(state)
        activation = load(STAGE_PATH / 'fresh-activation.json')
        require(activation['status'] == activation['releaseOutcome'] == 'activated' and
                activation['cronRestoration'] == 'confirmed' and activation['errors'] == [], 'ACTIVATION_UNCONFIRMED')
        policy = load(root / 'policy.json')
        host = node_identity.validate(policy, fs.read(MACHINE_ID_PATH).decode().strip())
        installation = load(root / 'installation.json')
        require(host in detect_global_ipv4s() and node_id == policy['nodeId'] and
                all(policy[k] == installation[k] for k in ('nodeId', 'installationId', 'machineId', 'host')),
                'NODE_IDENTITY_MISMATCH')
        require(policy['mutations'] is True and policy.get('managedExpiryEnabled') is True and
                policy.get('quotaCollectorExclusive') is True and isinstance(policy.get('allowedActions'), list) and
                {'create', 'renew', 'suspend', 'resume'} <= set(policy['allowedActions']) and
                not any(k in policy for k in ('replacementSelection', 'panelSelectionHash',
                    'replacementRestoreEnabled', 'managedExpiryHistorySha256')), 'POLICY_UNSUPPORTED')
        require(not os.path.lexists(state / 'managed-expiry-pending.json') and
                all(load(p).get('status') == 'succeeded' for p in state.glob('command-*.json')) and
                all(load(p).get('phase') == 'confirmed' for p in state.glob('restriction-account-*.json')),
                'PENDING_COMMAND')
        require(policy['vendorManifest'] == str(root / 'vendor-manifest.json'), 'VENDOR_PATH_CHANGED')
        receipt = load(root / 'fresh-release.json')
        require(receipt['status'] == 'activated' and receipt['vendor'] == load(root / 'vendor-manifest.json'),
                'ACTIVATION_RECEIPT_REQUIRED')
        verify_vendor_manifest(root / 'vendor-manifest.json')
        raw = fs.read(root / 'source-manifest.json')
        current = json.loads(raw, object_pairs_hook=fs.unique)
        require(sha(raw) == installation['sourceManifestSha256'] and set(current) <= set(target) and
                {p.name for p in root.glob('*.py')} == set(current), 'SOURCE_SET_CHANGED')
        require(all(sha(fs.read(root / n)) == current[n] for n in current),
                'INSTALLED_SOURCE_CHANGED')
        require('unlock_ip' in policy['allowedActions'] and policy.get('managedExpiryUnmanagedMode') == 'retain', 'POLICY_UNSUPPORTED')
        from hybrid_install import Change, verify
        installed_hybrid = policy.get('hybrid') is True
        if installed_hybrid:
            require(receipt.get('hybrid', {}).get('phase') == 'installed' and receipt.get('sources') == current,
                    'ACTIVATION_RECEIPT_REQUIRED')
            verify(receipt['vendor'])
        proxy = None
        if aop_public is not None:
            from fresh_install_support import ProxyChange
            proxy = ProxyChange()
            proxy.prepare(aop_input(aop_public), installed=policy, originals=root / 'release-originals')
            if proxy.pins() == policy['xrayLimiterProxyPins']:
                proxy = None
        elif 'xrayAopSince' in policy:
            from xray_proxy_source import verify_pins
            verify_pins(policy)
        require(not no_xray_ip_lock or installed_hybrid or hybrid, 'HYBRID_REQUIRED')
        disable_lock = no_xray_ip_lock and policy.get('xrayIpAutoLock') is not False
        cron = fs.protected(fs.CRON)
        schedule = fs.read(fs.CRON)
        require(cron.st_gid == 0 and stat.S_IMODE(cron.st_mode) == 0o644 and not os.listxattr(fs.CRON)
                and schedule in (fs.LEGACY_SCHEDULE, fs.SCHEDULE), 'SCHEDULE_CHANGED')
        migrate_schedule = schedule == fs.LEGACY_SCHEDULE
        if current == target and (not hybrid or installed_hybrid) and proxy is None and not disable_lock and not migrate_schedule:
            return 'already-current'
        if installed_hybrid:
            require(current == target or sha(raw) in (hybrid_b3_digest, hybrid_b6_digest, *patch_digests), 'UPGRADE_SOURCE_UNSUPPORTED')
        else:
            require((sha(raw) in (old_digest, *patch_digests) or current == target) and 'hybrid' not in policy, 'UPGRADE_SOURCE_UNSUPPORTED')
        changed = {n for n in target if target[n] != current.get(n)}
        added = changed - set(current)
        before = {n: fs.read(root / n) for n in sorted(changed - added)}
        after = {n: fs.read(sources / n) for n in sorted(changed)}
        require(all(sha(after[n]) == target[n] for n in after), 'UPGRADE_SOURCE_CHANGED')
        # b6 and v1.3.0 Hybrid already have both wrapper groups, verified above.
        change = None
        if (installed_hybrid and sha(raw) == hybrid_b3_digest) or (hybrid and not installed_hybrid):
            change = Change(policy)
        if change:
            counts = change.prepare()
        if not apply:
            return 'upgrade-available'
        before.update({'source-manifest.json': raw, 'installation.json': fs.read(root / 'installation.json'),
                       'policy.json': fs.read(root / 'policy.json'), 'fresh-release.json': fs.read(root / 'fresh-release.json'),
                       'vendor-manifest.json': fs.read(root / 'vendor-manifest.json')})
        backup = STAGE_PATH / ('before-v130-' + uuid.uuid4().hex)
        backup.mkdir(mode=0o700)
        for name, data in before.items():
            fs.write(backup / name, data)
        require(all(fs.read(backup / name) == data for name, data in before.items()), 'BACKUP_UNCONFIRMED')
        if migrate_schedule:
            fs.write(backup / fs.CRON.name, schedule)
            require(fs.read(backup / fs.CRON.name) == schedule, 'BACKUP_UNCONFIRMED')
        if change:
            receipt['vendor'].update(change.pins)
            after['vendor-manifest.json'] = json.dumps(receipt['vendor'], sort_keys=True).encode()
            if not installed_hybrid:
                receipt['hybrid'] = {'phase': 'installed', 'vendorAccounts': counts}
                policy['hybrid'] = True
        new_raw = json.dumps(target, sort_keys=True).encode()
        after['source-manifest.json'] = new_raw
        after['installation.json'] = json.dumps(dict(installation, sourceManifestSha256=sha(new_raw)), sort_keys=True).encode()
        # A crash leaves the normal writer fence in place. Never clear a pre-existing fence.
        journal = {'added': sorted(added), 'hybrid': installed_hybrid or change is not None}
        def persist():
            fs.write(backup / 'upgrade.json', journal)
        persist()
        fs.write(fence, {'reason': 'UPGRADING_NODE_1315'})
        cron_started = False
        try:
            if migrate_schedule:
                require(fs.read(fs.CRON) == schedule, 'SCHEDULE_CHANGED')
                cron_started = True
                fs.write(fs.CRON, fs.SCHEDULE, 0o644)
            if change:
                change.apply()
            if proxy:
                proxy.apply(backup, journal, persist)
                proxy.publish_policy(policy)
                receipt['proxy'] = journal['proxy']
            if disable_lock:
                policy['xrayIpAutoLock'] = False
            enable_cleanup = policy.get('hybrid') and 'revoke' in policy['allowedActions'] and 'cleanup' not in policy['allowedActions']
            if enable_cleanup:
                policy['allowedActions'].append('cleanup')
            if enable_cleanup or disable_lock or proxy or (change and not installed_hybrid):
                after['policy.json'] = json.dumps(policy, sort_keys=True).encode()
            after['fresh-release.json'] = json.dumps(dict(receipt, sources=target), sort_keys=True).encode()
            for name, data in after.items():
                fs.write(root / name, data)
            require(fs.read(fs.CRON) == fs.SCHEDULE and all(fs.read(root / n) == data for n, data in after.items()),
                    'UPGRADE_READBACK_FAILED')
            verify_vendor_manifest(root / 'vendor-manifest.json')
        except BaseException:
            if cron_started:
                require(fs.read(fs.CRON) in (schedule, fs.SCHEDULE), 'ROLLBACK_CONFLICT')
                fs.write(fs.CRON, schedule, 0o644)
                require(fs.read(fs.CRON) == schedule, 'ROLLBACK_UNCONFIRMED')
            if proxy:
                proxy.rollback()
            for name, data in before.items():
                fs.write(root / name, data)
            for name in added:
                if os.path.lexists(root / name):
                    require(fs.read(root / name) == after[name], 'ROLLBACK_CONFLICT')
                    fs.remove(root / name)
            if change:
                change.rollback()
            require(all(fs.read(root / n) == data for n, data in before.items()) and
                    not any(os.path.lexists(root / n) for n in added), 'ROLLBACK_UNCONFIRMED')
            verify_vendor_manifest(root / 'vendor-manifest.json')
            fs.remove(fence)
            raise
        fs.remove(fence)
        return 'upgraded'

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('quickstart', 'configure', 'preflight', 'install', 'status',
                                          'check-upgrade', 'upgrade'))
    parser.add_argument('--host', default=os.environ.get('WIRALINK_HOST', ''))
    parser.add_argument('--node-id', default=os.environ.get('WIRALINK_NODE_ID', ''))
    parser.add_argument('--backup-recipient', default=os.environ.get('WIRALINK_BACKUP_RECIPIENT', ''))
    parser.add_argument('--panel-ssh-key', default=os.environ.get('WIRALINK_PANEL_SSH_KEY', ''))
    parser.add_argument('--ensure-deps', action='store_true')
    parser.add_argument('--hybrid', action='store_true', help='Pisahkan akun vendor dan panel. Instalasi Hybrid baru tanpa auto-lock IP Xray.')
    parser.add_argument('--no-xray-ip-lock', action='store_true', help='Hybrid: hentikan auto-lock IP Xray pada node ini.')
    parser.add_argument('--aop-public', type=Path, help='Berkas publik 3-vps-public.pem untuk WS Cloudflare 443.')
    parser.add_argument('--json', action='store_true', help='Cetak JSON untuk otomasi atau pendaftaran node.')
    args = parser.parse_args()
    require(not args.no_xray_ip_lock or args.action in ('check-upgrade', 'upgrade'), 'IP_LOCK_OPTION_INVALID')
    require(args.aop_public is None or args.action in ('configure', 'quickstart', 'upgrade', 'check-upgrade'), 'AOP_OPTION_INVALID')
    human = sys.stdout.isatty() and not args.json
    require(sys.platform == 'linux' and os.geteuid() == 0, 'LINUX_ROOT_REQUIRED')
    require((3, 10) <= sys.version_info[:2] < (3, 13), 'PYTHON_310_TO_312_REQUIRED')
    require(isinstance(RELEASE, dict), 'USE_GENERATED_INSTALL_SH')
    legacy = any(os.path.lexists(p) for p in (LEGACY_STAGE, LEGACY_ROOT, Path('/root/wiralink-lab')))
    current = any(os.path.lexists(p) for p in (STAGE_PATH, NODE_ROOT_PATH))
    require(not legacy, 'EXISTING_STATE_INSPECT_STATUS')
    if args.action == 'quickstart' and (current or os.path.lexists(SETTINGS_PATH)):
        if args.json:
            raise ValueError('EXISTING_STATE_INSPECT_STATUS')
        stage = STAGE_PATH if current else None
        print(repeat_result(stage))
        return 1
    os.umask(0o077)
    if human:
        print('WiraLink | Memeriksa paket installer...', flush=True)
    root = bundle(RELEASE)
    if args.action in ('check-upgrade', 'upgrade'):
        require('--node-id' in sys.argv[2:], 'EXPECTED_NODE_ID_REQUIRED')
        status = upgrade_node(root, args.node_id, apply=args.action == 'upgrade', hybrid=args.hybrid,
                              aop_public=args.aop_public, no_xray_ip_lock=args.no_xray_ip_lock)
        print(json.dumps({'status': status, 'target': RELEASE['tag'], 'readyForSales': False}))
        return 0
    if args.action == 'configure':
        payload = configure(root, args)
        summary(payload) if human else print(json.dumps(payload))
        return 0
    if args.action == 'quickstart':
        return quickstart(root, RELEASE, args, human=human)
    if args.action == 'status':
        return run_status(root, human=human, node_root=NODE_ROOT_PATH)
    res = _run_install_py(root, [args.action, '--sha256', RELEASE['manifestSha256'], '--settings', str(SETTINGS_PATH)])
    render_result(res, human)
    return res.returncode


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as error:
        # Do not echo URLs with tokens, settings or subprocess output on failure.
        message = str(error)
        code = message if re.fullmatch('[A-Z_0-9]+', message) else type(error).__name__
        if sys.stdout.isatty() and '--json' not in sys.argv:
            summary({'status': 'unconfirmed', 'code': code})
        else:
            print(json.dumps({'status': 'unconfirmed', 'code': code, 'automaticReplayAllowed': False}), file=sys.stderr)
        raise SystemExit(1)
