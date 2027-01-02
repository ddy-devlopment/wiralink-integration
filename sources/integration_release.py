"""Content-addressed, deterministic file release and its installed-file verifier."""
import ast
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tarfile

VERSION = 'v1.3.15'
HERE = Path(__file__).resolve().parent
ROOTS = ('integration_install.py', 'integration_release.py', 'fresh_release.py',
         'fresh_activation.py', 'fresh_vendor_profile.py', 'fresh_install_support.py',
         'bridge.py', 'panel-entry.py', 'vendor_dispatch.py', 'quota_writer.py',
         'ssh_limiter.py', 'xray_limiter.py', 'backup_export.py', 'hybrid_menu.py')
MAX_BYTES = 8 * 1024 * 1024


def require(ok, code):
    if not ok:
        raise ValueError('INTEGRATION_RELEASE_' + code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode() + b'\n'


def read(path):
    path = Path(path).absolute()
    for p in (path, *path.parents):
        info = p.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, 'st_file_attributes', 0) & 0x400, 'PATH_UNSAFE')
    before = path.stat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= MAX_BYTES, 'FILE_INVALID')
    raw = path.read_bytes()
    after = path.stat()
    require((before.st_size, before.st_mtime_ns, before.st_ino) == (after.st_size, after.st_mtime_ns, after.st_ino)
            and len(raw) == before.st_size, 'FILE_CHANGED')
    return raw


def closure():
    pending, result = list(ROOTS), {}
    while pending:
        name = pending.pop()
        if name in result:
            continue
        raw = read(HERE / name)
        tree = ast.parse(raw, filename=name)
        compile(tree, name, 'exec')
        result[name] = raw
        for node in ast.walk(tree):
            imports = [v.name for v in node.names] if isinstance(node, ast.Import) else (
                [node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            if isinstance(node, ast.ImportFrom):
                require(node.level == 0, 'RELATIVE_IMPORT_UNSUPPORTED')
            for imported in imports:
                top = imported.split('.')[0]
                if (HERE / (top + '.py')).is_file():
                    pending.append(top + '.py')
                else:
                    require(top in sys.stdlib_module_names or top in ('crypt', 'cryptography'), 'DEPENDENCY_MISSING')
    return result


def engine_pins():
    # Parse constants only: building the release works on non-Linux workstations.
    pins = {}
    for node in ast.parse(read(HERE / 'vendor_local_adapter.py')).body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in ('ENGINE_SHA256', 'CREATE_SHA256'):
                for action, digest in ast.literal_eval(node.value).items():
                    pins[('create_' + action + '.sh') if name == 'CREATE_SHA256' else action + '_user.sh'] = digest
    require(len(pins) == 6, 'ENGINE_SET_INVALID')
    return pins


def manifest_for(payload):
    return {'format': 'wiralink-integration-release-v1', 'installationProfile': 'fresh-vendor-v1',
            'installerImplemented': True, 'version': VERSION, 'readyForSales': False,
            'requirements': {'python': '>=3.10,<3.13', 'platform': 'Linux/systemd/root', 'cryptography': '>=3.4'},
            'files': {n: {'sha256': sha(raw), 'bytes': len(raw)} for n, raw in sorted(payload.items())}}


def build(engine_directory, output):
    payload = {'sources/' + n: raw for n, raw in closure().items()}
    for name, digest in engine_pins().items():
        raw = read(Path(engine_directory) / name)
        require(sha(raw) == digest, 'ENGINE_PIN_MISMATCH')
        require(b'BEGIN OPENSSH PRIVATE KEY' not in raw, 'PRIVATE_PAYLOAD_REFUSED')
        payload['vendor-engine/' + name] = raw
    payload['README.md'] = read(HERE.parent / 'README.md')
    payload['settings.example.json'] = canonical({'host': 'YOUR_VPS_IPV4', 'nodeId': 'NEW_NODE_UUID', 'hybrid': True,
        'backupRecipient': 'BASE64_X25519_PUBLIC_KEY', 'panelSshPublicKey': 'ssh-ed25519 PANEL_PUBLIC_KEY'})
    payload['install.py'] = b'''#!/usr/bin/env python3
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent/'sources'))
from integration_install import main
raise SystemExit(main())
'''
    manifest = manifest_for(payload)
    digest = sha(canonical(manifest))
    payload['manifest.json'] = canonical(manifest)
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode='wb', mtime=0, filename='') as compressed:
        with tarfile.open(fileobj=compressed, mode='w', format=tarfile.USTAR_FORMAT) as archive:
            for name, raw in sorted(payload.items()):
                item = tarfile.TarInfo('wiralink-integration/' + name)
                item.size, item.mode, item.mtime = len(raw), 0o644, 0
                archive.addfile(item, io.BytesIO(raw))
    target = Path(output)
    target.mkdir(parents=True, exist_ok=True)
    path = target / ('wiralink-integration-' + digest[:16] + '.tar.gz')
    raw = buffer.getvalue()
    with path.open('xb') as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    with path.with_suffix('.gz.sha256').open('x', encoding='utf-8', newline='\n') as out:
        out.write(sha(raw) + '  ' + path.name + '\n')
    with path.with_suffix('.manifest-sha256.txt').open('x', encoding='utf-8', newline='\n') as out:
        out.write(digest + '\n')
    return {'path': str(path), 'sha256': sha(raw), 'manifestSha256': digest, 'bytes': len(raw),
            'files': len(payload), 'version': VERSION, 'readyForSales': False}


def verify(directory, digest):
    root = Path(directory).absolute()
    require(isinstance(digest, str) and re.fullmatch('[a-f0-9]{64}', digest), 'TRUSTED_DIGEST_REQUIRED')
    raw = read(root / 'manifest.json')
    require(sha(raw) == digest, 'MANIFEST_CHANGED')
    manifest = json.loads(raw)
    require(manifest.get('format') == 'wiralink-integration-release-v1' and isinstance(manifest.get('files'), dict), 'MANIFEST_INVALID')
    found = set()
    for path in root.rglob('*'):
        info = path.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, 'st_file_attributes', 0) & 0x400, 'PATH_UNSAFE')
        if path.is_file():
            found.add(path.relative_to(root).as_posix())
    require(found == set(manifest['files']) | {'manifest.json'}, 'FILE_SET_CHANGED')
    for name, row in manifest['files'].items():
        require(isinstance(name, str) and not PurePosixPath(name).is_absolute() and
                all(re.fullmatch('[A-Za-z0-9_.-]+', part) and part not in ('.', '..') for part in name.split('/')), 'PATH_INVALID')
        data = read(root / name)
        require(row == {'sha256': sha(data), 'bytes': len(data)}, 'PAYLOAD_CHANGED')
    return manifest
