"""Fresh node activation from a private, fully pinned stage (never OS installation).

No account creation, vendor installer, API listener or old account restoration.
This one-time release refuses an existing integration root. Later upgrades use
maintenance and explicit compatibility review, not a replay of this installer.
"""
import hashlib
import ast
import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import uuid

import vendor_maintenance_scheduler as maintenance

HOST = None  # Installation settings must supply a validated fresh target.
ROOT = Path('/root/wiralink-vpn')
STAGE = Path('/root/wiralink-integration-stage')
CRON = Path('/etc/cron.d/wiralink-fresh')
# The old job went through a vendor-owned executable which an update could replace.
LEGACY_SCHEDULE = b'''SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
* * * * * root /usr/bin/python3 /root/wiralink-vpn/quota_writer.py >/dev/null 2>&1
* * * * * root /usr/bin/python3 /root/wiralink-vpn/ssh_limiter.py >/dev/null 2>&1
* * * * * root /usr/bin/xp >/dev/null 2>&1
17 * * * * root /usr/bin/python3 /root/wiralink-vpn/backup_export.py --format-version 4 >/dev/null 2>&1
* * * * * root /usr/bin/python3 /root/wiralink-vpn/xray_limiter.py >/dev/null 2>&1
'''
SCHEDULE = LEGACY_SCHEDULE.replace(b'root /usr/bin/xp ',
    b'root /usr/bin/python3 -B /root/wiralink-vpn/vendor_dispatch.py /usr/bin/xp ')
CONFIG_SHA256 = None
WRITERS = {
    '/usr/bin/xp': '2d276e2d6234314eed4793ae732ee0a4390451bc518a58f9c55b945d16631b7f',
    '/usr/bin/cron_quota': '2a19c4534d8446d32cbf3cbbf5844b94944f788523b3b1db9e600936a3802abc',
    '/usr/bin/cron_limitip': '5352834796f989decf48d43226e232cefc1f6ae694c3c622e2b4d39852eeb233',
    '/usr/bin/limitsship': '61760c8816b4a4fec9ff8c21e549464d11868733cbca7a7f3c4ca432fdc36754',
    maintenance.AUTOCPU: maintenance.AUTOCPU_SHA256,
}
RECIPIENT_SHA256 = None  # Fresh settings supply the public recipient.
ENTRYPOINTS = ('bridge', 'vendor_dispatch', 'vendor_local_adapter', 'quota_writer',
               'ssh_limiter', 'backup_export', 'backup_restore', 'managed_expiry',
               'vendor_job_ownership', 'vendor_maintenance_scheduler', 'fresh_activation', 'hybrid_menu')


def require(ok, code):
    if not ok:
        raise ValueError('FRESH_RELEASE_' + code)


def protected(path, directory=False):
    for parent in reversed(path.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and
                (not info.st_mode & 0o022 or parent == Path('/run/lock') and
                 stat.S_IMODE(info.st_mode) == 0o1777), 'PATH_UNSAFE')
    info = path.lstat()
    require((stat.S_ISDIR(info.st_mode) if directory else
             stat.S_ISREG(info.st_mode) and info.st_nlink == 1) and
            info.st_uid == 0 and not info.st_mode & 0o022, 'PATH_UNSAFE')
    return info


def read(path):
    protected(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        require(os.fstat(stream.fileno()).st_size <= 2 * 1024 * 1024, 'FILE_TOO_LARGE')
        raw = stream.read(2 * 1024 * 1024 + 1)
    require(len(raw) <= 2 * 1024 * 1024, 'FILE_TOO_LARGE')
    return raw


def read_vendor_config(path):
    """The pinned vendor installs only this config tree as www-data (33:33).

    Keep its ownership intact. Executable code, state and every other path retain
    the root-owned guard; this exception cannot select another service directory.
    """
    require(path.name == 'config.json' and path.parent.name == 'xray' and
            path.parent.parent.name == 'etc', 'CONFIG_PATH_INVALID')
    protected(path.parent.parent, directory=True)
    parent = path.parent.lstat()
    before = path.lstat()
    require(stat.S_ISDIR(parent.st_mode) and stat.S_IMODE(parent.st_mode) == 0o755 and
            (parent.st_uid, parent.st_gid) in ((0, 0), (33, 33)), 'CONFIG_DIRECTORY_UNSAFE')
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
            stat.S_IMODE(before.st_mode) == 0o644 and
            (before.st_uid, before.st_gid) == (parent.st_uid, parent.st_gid), 'CONFIG_METADATA_UNSUPPORTED')
    def signature(value):
        return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid,
                value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        require(signature(os.fstat(stream.fileno())) == signature(before), 'CONFIG_CHANGED')
        raw = stream.read(2 * 1024 * 1024 + 1)
    require(len(raw) <= 2 * 1024 * 1024 and signature(path.lstat()) == signature(before)
            and signature(path.parent.lstat()) == signature(parent), 'CONFIG_CHANGED')
    return raw


def unique(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, 'DUPLICATE_KEY')
        result[name] = value
    return result


@contextmanager
def locked(path):
    import fcntl
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        protected(path)
        info = os.fstat(fd)
        require(info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o600,
                'LOCK_UNSAFE')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require((info.st_dev, info.st_ino) == (path.stat().st_dev, path.stat().st_ino), 'LOCK_CHANGED')
        yield
    finally:
        os.close(fd)


def dependencies(sources):
    require(all(name + '.py' in sources for name in ENTRYPOINTS) and
            'panel-entry.py' in sources, 'SOURCE_INCOMPLETE')
    for name, raw in sources.items():
        for node in ast.walk(ast.parse(raw, filename=name)):
            imports = ([a.name for a in node.names] if isinstance(node, ast.Import) else
                       [node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            for imported in imports:
                top = imported.split('.')[0]
                require(top in sys.stdlib_module_names or top == 'cryptography' or
                        top + '.py' in sources, 'DEPENDENCY_MISSING')


def native_preflight(source_dir):
    # Use exactly the scheduled interpreter, isolated from caller imports/PYTHONPATH.
    program = ('import sys,json;sys.path.insert(0,sys.argv[1]);'
               'from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey;'
               'from cryptography.hazmat.primitives.ciphers.aead import AESGCM;'
               'a=X25519PrivateKey.generate();b=X25519PrivateKey.generate();'
               'assert a.exchange(b.public_key())==b.exchange(a.public_key());'
               'k=AESGCM.generate_key(bit_length=256);c=AESGCM(k);n=bytes(12);'
               'assert c.decrypt(n,c.encrypt(n,b"probe",b"aad"),b"aad")==b"probe";'
               '[__import__(m) for m in ' + repr(ENTRYPOINTS) + '];'
               'import vendor_local_adapter as a;'
               'print(json.dumps(dict([(x+"_user.sh",s) for x,s in a.ENGINE_SHA256.items()]+'
               '[("create_"+x+".sh",s) for x,s in a.CREATE_SHA256.items()])))')
    result = subprocess.run(['/usr/bin/python3', '-I', '-B', '-c', program, str(source_dir)],
                            capture_output=True, timeout=30)
    require(result.returncode == 0, 'NATIVE_IMPORT_FAILED')
    return json.loads(result.stdout, object_pairs_hook=unique)


def writer_pins(cpu):
    cpu_pin = digest(cpu)
    require(cpu_pin in maintenance.AUTOCPU_PINS, 'VENDOR_CHANGED')
    return {**WRITERS, maintenance.AUTOCPU: cpu_pin}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, raw, mode=0o600):
    if isinstance(raw, dict):
        raw = json.dumps(raw, sort_keys=True).encode()
    if isinstance(raw, str):
        raw = raw.encode()
    temporary = path.with_name('.' + path.name + '.fresh-' + uuid.uuid4().hex)
    with temporary.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.chmod(mode)
    os.replace(temporary, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def remove(path):
    path.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def main(filesystem=Path('/'), *, stage_path=None, installation=None):
    require(installation is not None, 'FRESH_SETTINGS_REQUIRED')
    # Programmatic synthetic-filesystem seam only; CLI never accepts a root override.
    filesystem = Path(filesystem)
    def at(path):
        return filesystem / str(path).lstrip('/')
    root, stage = at(ROOT), at(stage_path or STAGE)
    fresh = installation is not None
    host = HOST
    if fresh:
        import fresh_vendor_profile as profile
        installation = profile.settings(installation)
        host = installation['host']
    os.umask(0o077)
    if os.geteuid() != 0 or os.path.lexists(root):
        raise ValueError('FRESH_RELEASE_REQUIRES_EMPTY_ROOT')
    addresses = json.loads(subprocess.check_output(['ip', '-j', 'address', 'show']))
    if host not in {a['local'] for interface in addresses for a in interface.get('addr_info', [])}:
        raise ValueError('FRESH_RELEASE_WRONG_HOST')
    config_raw = read_vendor_config(at('/etc/xray/config.json'))
    config_sha = digest(config_raw)
    if fresh:
        profile.validate_config(config_raw, installation.get('hybrid', False))
        logger_offset = profile.logger_offset()
    elif config_sha != CONFIG_SHA256:
        raise ValueError('FRESH_RELEASE_CONFIG_CHANGED')
    protected(stage, directory=True)
    require(stat.S_IMODE(stage.stat().st_mode) == 0o700, 'STAGE_NOT_PRIVATE')
    manifest = json.loads(read(stage / 'source-manifest.json'), object_pairs_hook=unique)
    if not isinstance(manifest, dict) or not manifest or any(
            not re.fullmatch(r'[a-z][a-z0-9_-]*\.py', name) or
            not isinstance(sha, str) or not re.fullmatch(r'[a-f0-9]{64}', sha)
            for name, sha in manifest.items()):
        raise ValueError('FRESH_RELEASE_SOURCE_INVALID')
    require({p.name for p in (stage / 'sources').iterdir()} == set(manifest), 'SOURCE_UNLISTED')
    sources = {}
    for name, sha in manifest.items():
        raw = read(stage / 'sources' / name)
        if digest(raw) != sha:
            raise ValueError('FRESH_RELEASE_SOURCE_CHANGED')
        compile(raw, name, 'exec')
        sources[name] = raw
    dependencies(sources)
    writers = writer_pins(read(at(maintenance.AUTOCPU)))
    for name, sha in writers.items():
        if digest(read(at(name))) != sha or os.path.lexists(at(name + '.wiralink-original')):
            raise ValueError('FRESH_RELEASE_VENDOR_CHANGED')
    cron = at(CRON)
    if os.path.lexists(cron):
        raise ValueError('FRESH_RELEASE_SCHEDULE_EXISTS')
    recipient = read(stage / 'backup-recipient.pub')
    public = base64.b64decode(recipient.strip(), validate=True)
    expected_recipient = (base64.b64decode(installation['backupRecipient'], validate=True) if fresh else None)
    if len(public) != 32 or (public != expected_recipient if fresh else digest(public) != RECIPIENT_SHA256):
        raise ValueError('FRESH_RELEASE_RECIPIENT_INVALID')
    # Verify staged raw engines against the adapter, without invoking vendor code.
    pins = native_preflight(stage / 'sources')
    require(set(pins) == {'lock_user.sh', 'unlock_user.sh', 'create_ssh.sh',
                         'create_vmess.sh', 'create_vless.sh', 'create_trojan.sh'}, 'ENGINE_INVALID')
    engines = {}
    for name, sha in pins.items():
        engines[name] = read(stage / 'vendor-engine' / name)
        if digest(engines[name]) != sha:
            raise ValueError('FRESH_RELEASE_ENGINE_CHANGED')
    # Fail before publication if imports changed stage contents or loaded bytecode.
    require(all(read(stage / 'sources' / name) == raw for name, raw in sources.items()), 'SOURCE_CHANGED')
    with locked(at('/run/lock/wiralink-vpn.lock')):
        require(not os.path.lexists(root) and not os.path.lexists(cron), 'ROOT_CHANGED')
        # Caller owns service bracketing. A stopped cron prevents a new stock job
        # racing the process scan/publication; detached jobs are checked below.
        state = subprocess.check_output(['systemctl', 'show', 'cron.service',
                                         '--property=ActiveState', '--value'], text=True).strip()
        require(state == 'inactive', 'CRON_NOT_QUIESCED')
        if fresh:
            for unit in ('atd.service', 'apisellvpn.service'):
                status = subprocess.check_output(['systemctl', 'show', unit,
                    '--property=ActiveState', '--value'], text=True, timeout=15).strip()
                require(status in ('inactive', 'failed'), 'OTHER_WRITER_ACTIVE')
        # No old stock writer may overlap initial wrapper publication.
        processes = subprocess.check_output(['ps', '-eo', 'args='], text=True)
        if any(re.search(r'(?<![\w-])' + re.escape(Path(name).name) + r'(?![\w-])', line)
               for name in WRITERS for line in processes.splitlines()):
            raise ValueError('FRESH_RELEASE_VENDOR_BUSY')
        # The pinned scheduler also launches detached maintenance and remote
        # payloads. Never kill or replay one whose completion is uncertain.
        require(not any(re.search(r'(?<![\w-])(?:fixhap|update\.sh|apiserver)(?![\w-])', line)
                        or maintenance.REMOTE_URL in line for line in processes.splitlines()), 'MAINTENANCE_BUSY')
        require(not subprocess.check_output(['atq'], text=True, timeout=30).strip(), 'PENDING_JOBS')
        if digest(read_vendor_config(at('/etc/xray/config.json'))) != config_sha:
            raise ValueError('FRESH_RELEASE_CONFIG_CHANGED')
        originals = {}
        for name, sha in writers.items():
            path = at(name)
            raw = read(path)
            require(digest(raw) == sha and not os.path.lexists(at(name + '.wiralink-original')), 'VENDOR_CHANGED')
            info = path.stat()
            require(info.st_gid == 0 and not os.listxattr(path), 'VENDOR_METADATA_UNSUPPORTED')
            originals[name] = (raw, stat.S_IMODE(info.st_mode))
        # All scheduler pins and cron-tool readback are checked before publication.
        maintenance.filtered_source(originals[maintenance.AUTOCPU][0])
        cpu_path = at(maintenance.CPU_CRON)
        cpu_raw = read(cpu_path)
        cpu_info = cpu_path.stat()
        require(digest(cpu_raw) == maintenance.CPU_CRON_SHA256 and cpu_info.st_gid == 0
                and not os.listxattr(cpu_path), 'CPU_CRON_CHANGED')
        root_cron_path = at(maintenance.ROOT_CRON)
        cron_original = maintenance.read_cron(root_cron_path)
        suspended = maintenance.suspended_cron(cron_original['raw'], fresh_install=fresh)
        require(maintenance.listed_cron() == maintenance.cron_body(cron_original['raw']), 'ROOT_CRON_TOOL_MISMATCH')
        proxy = target_files = hybrid = None
        if installation.get('hybrid'):
            from hybrid_install import Change
            hybrid = Change()
            counts = hybrid.prepare()
            require(counts == json.loads(read(stage / 'install-intent.json'))['vendorAccounts'], 'VENDOR_ACCOUNTS_CHANGED')
        if fresh:
            from fresh_install_support import ProxyChange, TargetFiles
            proxy = ProxyChange(filesystem)
            proxy.prepare(installation.get('aopPublicChain'))
            target_files = TargetFiles(filesystem, installation['panelSshPublicKey'])
            target_files.prepare()
            # Retain an encrypted baseline before changing any vendor/config file.
            # This is intentionally separate from post-install state-only backups.
            from fresh_baseline import seal
            files = {name: (raw, mode, at(name).stat().st_uid, at(name).stat().st_gid)
                     for name, (raw, mode) in originals.items()}
            files[maintenance.ROOT_CRON] = (cron_original['raw'], cron_original['mode'],
                                           cron_original['uid'], cron_original['gid'])
            files[maintenance.CPU_CRON] = (cpu_raw, stat.S_IMODE(cpu_info.st_mode), cpu_info.st_uid, cpu_info.st_gid)
            if hybrid:
                files.update({str(p): (data, stat.S_IMODE(p.stat().st_mode), 0, 0) for p, data in hybrid.before.items()})
            for name in proxy.paths:
                files[name] = (proxy.before[name], *proxy.metadata[name])
            for name in target_files.paths:
                info = target_files.at(name).stat()
                files[name] = (target_files.before[name], target_files.modes[name], info.st_uid, info.st_gid)
            config_info = at('/etc/xray/config.json').stat()
            files['/etc/xray/config.json'] = (config_raw, stat.S_IMODE(config_info.st_mode), config_info.st_uid, config_info.st_gid)
            identity = {'host': host, 'nodeId': installation['nodeId'],
                        'machineId': read(at('/etc/machine-id')).decode().strip()}
            sealed, baseline = seal(files, identity, public)
            require(not os.path.lexists(stage / 'baseline.encrypted.json') and
                    not os.path.lexists(stage / 'baseline-receipt.json'), 'BASELINE_EXISTS_INSPECT_STATUS')
            write(stage / 'baseline.encrypted.json', sealed)
            baseline['archiveSha256'] = digest(sealed)
            write(stage / 'baseline-receipt.json', baseline)
        root.mkdir(mode=0o700)
        (root / 'state').mkdir(mode=0o700)
        (root / 'vendor-engine').mkdir(mode=0o700)
        backup = root / 'release-originals'
        backup.mkdir(mode=0o700)
        changed = []
        cron_changed = False
        journal = {'version': 1, 'status': 'publishing', 'writers': {}, 'schedulers': {}, 'rollbackErrors': []}
        journal_path = root / 'fresh-release.json'
        policy = {'mutations': False}
        try:
            write(root / 'state/circuit-breaker.json', {'reason': 'FRESH_RELEASE_PUBLISHING'})
            # Every original and mode is durable before the first vendor replacement.
            for name, (raw, mode) in originals.items():
                write(backup / Path(name).name, raw, mode)
                journal['writers'][name] = {'sha256': digest(raw), 'mode': mode, 'phase': 'saved'}
            write(backup / 'root.crontab', cron_original['raw'], cron_original['mode'])
            write(backup / 'cpu_otm', cpu_raw, stat.S_IMODE(cpu_info.st_mode))
            journal['schedulers'] = {
                maintenance.ROOT_CRON: {k: cron_original[k] for k in ('uid', 'gid', 'mode')},
                maintenance.CPU_CRON: {'sha256': digest(cpu_raw), 'uid': cpu_info.st_uid,
                                       'gid': cpu_info.st_gid, 'mode': stat.S_IMODE(cpu_info.st_mode),
                                       'phase': 'retained', 'backup': 'release-originals/cpu_otm'}}
            journal['schedulers'][maintenance.ROOT_CRON].update(
                sha256=digest(cron_original['raw']), phase='saved', backup='release-originals/root.crontab')
            write(journal_path, journal)
            for name in manifest:
                write(root / name, sources[name])
            for name in pins:
                write(root / 'vendor-engine' / name, engines[name])
            write(root / 'source-manifest.json', manifest)
            write(root / 'backup-recipient.pub', recipient)
            write(root / 'state/managed-expiry-inventory.json', {'version': 1, 'generation': 0, 'entries': {}})
            write(root / 'state' / maintenance.STATE, maintenance.initial_status(writers[maintenance.AUTOCPU]))
            policy = {'host': host, 'machineId': read(at('/etc/machine-id')).decode().strip(),
                       'mutations': False, 'usernamePrefix': '',
                       'allowedActions': ['create', 'renew', 'suspend', 'resume', 'revoke'],
                      'managedExpiryEnabled': True, 'managedExpiryUnmanagedMode': 'retain',
                      'quotaCollectorExclusive': True,
                      'quotaEntitlements': {}, 'sshLimiterEntitlements': [],
                      'sshLimiterCoverage': 'direct-ssh-v1',
                      'vendorEngineDirectory': str(ROOT / 'vendor-engine'),
                       'vendorManifest': str(ROOT / 'vendor-manifest.json')}
            if fresh:
                from node_identity import PROFILE, validate
                policy.update(installationProfile=PROFILE, nodeId=installation['nodeId'],panelRecoveryEnabled=True,
                              installationId=str(uuid.uuid4()), xrayLimiterEntitlements=[],
                              xrayLimiterCoverage='accepted-source-window-v1',
                              xrayLimiterLogUtcOffsetMinutes=logger_offset)
                validate(policy, policy['machineId'])
                policy['allowedActions'].extend(['repair', 'unlock_ip'])
            write(root / 'policy.json', policy)
            enrolled = {'writers': {}}
            vendor_manifest = {}
            # Tool installation rewrites its generated header. Preserve exact
            # original bytes separately and manifest the actual installed inode.
            require(maintenance.read_cron(root_cron_path) == cron_original, 'ROOT_CRON_CHANGED')
            journal['schedulers'][maintenance.ROOT_CRON]['phase'] = 'suspend-intent'
            write(journal_path, journal)
            cron_changed = True
            installed = maintenance.install_cron(suspended, root_cron_path, cron_original)
            journal['schedulers'][maintenance.ROOT_CRON].update(
                phase='suspended', installedSha256=digest(installed['raw']))
            write(journal_path, journal)
            vendor_manifest[maintenance.ROOT_CRON] = digest(installed['raw'])
            vendor_manifest[maintenance.CPU_CRON] = digest(cpu_raw)
            vendor_manifest[str(ROOT / 'release-originals/root.crontab')] = digest(cron_original['raw'])
            vendor_manifest[str(ROOT / 'release-originals/cpu_otm')] = digest(cpu_raw)
            for name, sha in writers.items():
                path = at(name)
                original = read(path)
                if digest(original) != sha:
                    raise ValueError('FRESH_RELEASE_VENDOR_CHANGED')
                require(not os.path.lexists(at(name + '.wiralink-original')), 'SIDECAR_CHANGED')
                sidecar = at(name + '.wiralink-original')
                write(sidecar, original, 0o700)
                wrapper = f'#!/bin/bash\nexec /usr/bin/python3 {ROOT}/vendor_dispatch.py {name} "$@"\n'
                journal['writers'][name]['phase'] = 'replace-intent'
                write(journal_path, journal)
                changed.append(name)  # Intent precedes replace, including post-rename fsync failure.
                write(path, wrapper, 0o755)
                journal['writers'][name]['phase'] = 'wrapped'
                write(journal_path, journal)
                enrolled['writers'][name] = {'source': name + '.wiralink-original', 'sha256': sha}
                vendor_manifest[name] = digest(wrapper.encode())
                vendor_manifest[name + '.wiralink-original'] = sha
            vendor_manifest.update({str(ROOT / 'vendor-engine' / name): sha for name, sha in pins.items()})
            if hybrid:
                journal['hybrid'] = {'phase': 'intent', 'vendorAccounts': counts}
                write(journal_path, journal)
                hybrid.apply()
                vendor_manifest.update(hybrid.pins)
                policy.update(hybrid=True, xrayIpAutoLock=False)
                policy['allowedActions'].append('cleanup')
                journal['hybrid']['phase'] = 'installed'
            write(root / 'writer-enrollment.json', enrolled)
            write(root / 'vendor-manifest.json', vendor_manifest)
            if fresh:
                proxy.apply(backup, journal, lambda: write(journal_path, journal))
                target_files.apply(backup, journal, lambda: write(journal_path, journal))
                proxy.publish_policy(policy)
                write(root / 'installation.json', {'version': 1, 'profile': policy['installationProfile'],
                    'nodeId': policy['nodeId'], 'installationId': policy['installationId'],
                    'machineId': policy['machineId'], 'host': host, 'sourceManifestSha256': digest(read(root / 'source-manifest.json')),
                    'acceptance': 'pending', 'readyForSales': False})
            # Enable only once all ownership guards and roots are published.
            policy['mutations'] = True
            write(root / 'policy.json', policy)
            write(cron, SCHEDULE, 0o644)
            journal.update(status='activated', configSha256=config_sha,
                           sources=manifest, vendor=vendor_manifest)
            write(journal_path, journal)
            remove(root / 'state/circuit-breaker.json')
        except BaseException:
            errors = []
            def recover(label, action):
                try:
                    action()
                except BaseException:
                    errors.append(label)
            policy['mutations'] = False
            recover('policy', lambda: write(root / 'policy.json', policy))
            recover('schedule', lambda: remove(cron))
            # Fence dispatch even if disabling policy failed. Keep this on any failure.
            recover('fence', lambda: write(root / 'state/circuit-breaker.json',
                                           {'reason': 'FRESH_RELEASE_INTERRUPTED'}))
            if proxy is not None:
                recover('proxy', proxy.rollback)
            if target_files is not None:
                recover('target-files', target_files.rollback)
            if hybrid is not None and 'hybrid' in journal:
                recover('hybrid', hybrid.rollback)
            for name in reversed(changed):
                def restore(name=name):
                    raw, mode = originals[name]
                    current = read(at(name))
                    wrapper = f'#!/bin/bash\nexec /usr/bin/python3 {ROOT}/vendor_dispatch.py {name} "$@"\n'.encode()
                    require(current in (raw, wrapper), 'ROLLBACK_CONFLICT')
                    write(at(name), raw, mode)
                    require(read(at(name)) == raw and stat.S_IMODE(at(name).stat().st_mode) == mode,
                            'ROLLBACK_UNCONFIRMED')
                    journal['writers'][name]['phase'] = 'restored'
                recover(name, restore)
            if cron_changed:
                def restore_cron():
                    current = maintenance.read_cron(root_cron_path)
                    body = maintenance.cron_body(current['raw'])
                    require(body in (suspended, maintenance.cron_body(cron_original['raw'])), 'CRON_ROLLBACK_CONFLICT')
                    maintenance.install_cron(maintenance.cron_body(cron_original['raw']), root_cron_path, cron_original)
                    journal['schedulers'][maintenance.ROOT_CRON]['phase'] = 'restored'
                recover('root-crontab', restore_cron)
            journal.update(status='rollback-unconfirmed' if errors else 'rolled-back', rollbackErrors=errors)
            recover('journal', lambda: write(journal_path, journal))
            if errors:
                raise RuntimeError('FRESH_RELEASE_ROLLBACK_UNCONFIRMED') from None
            raise
    print(json.dumps({'status': 'activated', 'root': str(ROOT), 'accountsCreated': 0,
                      'sourceCount': len(manifest), 'writerCount': len(WRITERS)}))


if __name__ == '__main__':
    main()
