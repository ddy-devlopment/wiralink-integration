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
LAB_ROOT_PATH = Path('/root/wiralink-lab')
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
    'EXISTING_ACCOUNTS': 'Akun VPN sudah ada. Installer ini mengharuskan node baru tanpa akun pelanggan.',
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
        print('Akun dan koneksi VPN: tidak diuji oleh installer.')
    if payload.get('readyForSales') is False:
        print('Penjualan: rilis ini khusus pengujian.')
    if status == 'activated':
        print('Berikutnya: cocokkan node di panel, buat akun uji, lalu coba sambungkan VPN.')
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


def node_registration_info(*, settings_path=None, lab_root=None, machine_id_path=None, host_pub_path=None):
    sp = Path(settings_path) if settings_path is not None else SETTINGS_PATH
    lr = Path(lab_root) if lab_root is not None else LAB_ROOT_PATH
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
            and manifest.get('readyForSales') is False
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


def run_status(root, *, runner=None, settings_path=None, lab_root=None, machine_id_path=None, host_pub_path=None, human=False):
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
        lab_root=lab_root,
        machine_id_path=machine_id_path,
        host_pub_path=host_pub_path,
    )
    if registration is not None and isinstance(payload, dict):
        payload['nodeRegistration'] = registration
    summary(payload) if human else print(json.dumps(payload))
    return result.returncode


def quickstart(root, release, args=None, *, settings_path=None, stage_path=None, lab_root=None,
               machine_id_path=None, host_pub_path=None, runner=None, unit_state_fn=None, detector=None, human=False):
    sp = Path(settings_path) if settings_path is not None else SETTINGS_PATH
    st = Path(stage_path) if stage_path is not None else STAGE_PATH
    lr = Path(lab_root) if lab_root is not None else LAB_ROOT_PATH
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
        lab_root=lr,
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

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('quickstart', 'configure', 'preflight', 'install', 'status'))
    parser.add_argument('--host', default=os.environ.get('WIRALINK_HOST', ''))
    parser.add_argument('--node-id', default=os.environ.get('WIRALINK_NODE_ID', ''))
    parser.add_argument('--backup-recipient', default=os.environ.get('WIRALINK_BACKUP_RECIPIENT', ''))
    parser.add_argument('--panel-ssh-key', default=os.environ.get('WIRALINK_PANEL_SSH_KEY', ''))
    parser.add_argument('--ensure-deps', action='store_true')
    parser.add_argument('--json', action='store_true', help='Cetak JSON untuk otomasi atau pendaftaran node.')
    args = parser.parse_args()
    human = sys.stdout.isatty() and not args.json
    require(sys.platform == 'linux' and os.geteuid() == 0, 'LINUX_ROOT_REQUIRED')
    require((3, 10) <= sys.version_info[:2] < (3, 13), 'PYTHON_310_TO_312_REQUIRED')
    require(isinstance(RELEASE, dict), 'USE_GENERATED_INSTALL_SH')
    legacy = any(os.path.lexists(p) for p in (LEGACY_STAGE, LEGACY_ROOT))
    current = any(os.path.lexists(p) for p in (STAGE_PATH, LAB_ROOT_PATH))
    if args.action == 'quickstart' and (legacy or current or os.path.lexists(SETTINGS_PATH)):
        if args.json:
            raise ValueError('EXISTING_STATE_INSPECT_STATUS')
        stage = LEGACY_STAGE if legacy and not current else STAGE_PATH if current and not legacy else None
        print(repeat_result(stage))
        return 1
    require(not legacy or args.action == 'status', 'EXISTING_STATE_INSPECT_STATUS')
    require(not (legacy and current), 'MULTIPLE_INSTALLATIONS_INSPECT')
    os.umask(0o077)
    if human:
        print('WiraLink | Memeriksa paket installer...', flush=True)
    root = bundle(RELEASE)
    if args.action == 'configure':
        payload = configure(root, args)
        summary(payload) if human else print(json.dumps(payload))
        return 0
    if args.action == 'quickstart':
        return quickstart(root, RELEASE, args, human=human)
    if args.action == 'status':
        return run_status(root, human=human, lab_root=LEGACY_ROOT if legacy else LAB_ROOT_PATH)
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
