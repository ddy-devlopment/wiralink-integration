"""Node encrypted state export. V3 raw nested coverage is explicitly opt-in."""
import argparse
import base64
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import uuid
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from backup_restore import (CONTEXT, HOST, MAX_ENTRIES, MAX_FILE_BYTES, MAX_TOTAL_BYTES,
                            MAX_PAYLOAD_BYTES, allowed_path, context, load_json,
                            manifest_hash, open_directory, validate_payload)

ROOT = Path('/root/wiralink-vpn')
LOCK = Path('/run/lock/wiralink-vpn.lock')
MACHINE_ID = Path('/etc/machine-id')


def seal(raw, recipient, version=4):
    aad_context = context(version)
    if len(raw) > MAX_PAYLOAD_BYTES:
        raise ValueError('BACKUP_SIZE_INVALID')
    ephemeral = X25519PrivateKey.generate()
    public = ephemeral.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=aad_context).derive(ephemeral.exchange(X25519PublicKey.from_public_bytes(recipient)))
    nonce = os.urandom(12)
    encrypted = AESGCM(key).encrypt(nonce, raw, aad_context + public + recipient)
    return {'version': version, 'ephemeral': base64.b64encode(public).decode(), 'nonce': base64.b64encode(nonce).decode(), 'ciphertext': base64.b64encode(encrypted).decode(), 'recipientSha256': hashlib.sha256(recipient).hexdigest()}


def signature(metadata):
    return (metadata.st_dev, metadata.st_ino, metadata.st_mode, metadata.st_nlink,
            metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns)


def read_file(directory_fd, name, expected=None):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError('BACKUP_SOURCE_INVALID')
        if before.st_size > MAX_FILE_BYTES:
            raise ValueError('BACKUP_SIZE_INVALID')
        if expected is not None and signature(before) != expected:
            raise ValueError('BACKUP_SOURCE_CHANGED')
        raw = stream.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            raise ValueError('BACKUP_SIZE_INVALID')
        if len(raw) != before.st_size or signature(os.fstat(stream.fileno())) != signature(before):
            raise ValueError('BACKUP_SOURCE_CHANGED')
        return raw


def inventory(state_fd, version):
    files, directories, metadata = [], [], {}
    total = 0

    def walk(fd, prefix=''):
        nonlocal total
        metadata[prefix] = signature(os.fstat(fd))
        for leaf in sorted(os.listdir(fd)):
            name = prefix + '/' + leaf if prefix else leaf
            # V3 traverses only the explicit state roots shared with restore.
            if not prefix and not leaf.endswith('.json') and not (version in (3, 4) and allowed_path(leaf, directory=True)):
                continue
            info = os.stat(leaf, dir_fd=fd, follow_symlinks=False)
            is_dir = stat.S_ISDIR(info.st_mode)
            if not allowed_path(name, directory=is_dir) or (is_dir and version == 2):
                raise ValueError('BACKUP_PATH_INVALID')
            if stat.S_ISLNK(info.st_mode) or (not is_dir and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1)):
                raise ValueError('BACKUP_SOURCE_INVALID')
            metadata[name] = signature(info)
            if len(metadata) - 1 > MAX_ENTRIES:
                raise ValueError('BACKUP_SIZE_INVALID')
            if is_dir:
                directories.append(name)
                child = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    if signature(os.fstat(child)) != signature(info):
                        raise ValueError('BACKUP_SOURCE_CHANGED')
                    walk(child, name)
                finally:
                    os.close(child)
            else:
                total += info.st_size
                if info.st_size > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
                    raise ValueError('BACKUP_SIZE_INVALID')
                files.append(name)
    walk(state_fd)
    return files, directories, metadata


def collect(root=ROOT, version=4, *, paired=False):
    """Read-only source snapshot under the same exclusive flock as VPN writers."""
    context(version)
    root_fd = open_directory(root)
    lock_parent = None
    try:
        lock_parent = open_directory(LOCK.parent)
        lock_fd = os.open(LOCK.name, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=lock_parent)
        with os.fdopen(lock_fd, 'wb') as lock:
            if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode) or os.fstat(lock.fileno()).st_nlink != 1:
                raise ValueError('BACKUP_LOCK_INVALID')
            fcntl.flock(lock, fcntl.LOCK_EX)
            if signature(os.fstat(lock.fileno())) != signature(os.stat(LOCK.name, dir_fd=lock_parent, follow_symlinks=False)):
                raise ValueError('BACKUP_LOCK_INVALID')
            policy_raw = read_file(root_fd, 'policy.json')
            policy = load_json(policy_raw)
            machine_id = MACHINE_ID.read_text().strip()
            if version == 4:
                from node_identity import validate
                validate(policy, machine_id)
            elif policy.get('host') != HOST or policy.get('machineId') != machine_id or not machine_id:
                raise ValueError('BACKUP_SCOPE_INVALID')
            recipient = base64.b64decode(read_file(root_fd, 'backup-recipient.pub').strip(), validate=True)
            if len(recipient) != 32:
                raise ValueError('BACKUP_RECIPIENT_INVALID')
            state_fd = os.open('state', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
            try:
                names, directories, metadata = inventory(state_fd, version)
                records, files = {}, []
                for name in names:
                    parts = name.split('/')
                    fd = os.dup(state_fd)
                    try:
                        for part in parts[:-1]:
                            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                            os.close(fd)
                            fd = child
                        raw = read_file(fd, parts[-1], metadata[name])
                    finally:
                        os.close(fd)
                    if version == 2:
                        records[name] = load_json(raw)
                    else:
                        files.append({'path': name, 'size': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(), 'data': base64.b64encode(raw).decode()})
                if inventory(state_fd, version) != (names, directories, metadata) or signature(os.stat('state', dir_fd=root_fd, follow_symlinks=False)) != metadata[''] or read_file(root_fd, 'policy.json') != policy_raw:
                    raise ValueError('BACKUP_SOURCE_CHANGED')
            finally:
                os.close(state_fd)
            payload = {'version': version, 'host': HOST, 'machineId': machine_id, 'createdAt': dt.datetime.now(dt.timezone.utc).isoformat()}
            if version == 4:
                payload.update({k: policy[k] for k in ('host', 'nodeId', 'installationId', 'installationProfile')})
            if version == 2:
                payload['records'] = records
            else:
                payload.update(files=files, directories=directories, fileCount=len(files), totalBytes=sum(row['size'] for row in files), manifestSha256=manifest_hash(files, directories))
            validate_payload(payload, machine_id)
            if paired:
                if version != 4:
                    raise ValueError('BACKUP_SCOPE_INVALID')
                return seal_account_pair(payload, recipient)
            return payload, recipient
    finally:
        if lock_parent is not None:
            os.close(lock_parent)
        os.close(root_fd)


def seal_account_pair(payload, recipient, filesystem=Path('/')):
    """Called under collect's writer lock. No OS accounts or admin keys."""
    from fresh_baseline import seal as seal_pair
    from managed_expiry_inventory import FILENAME, PENDING, validate
    files = {'integration/'+name: data for name, data in validate_payload(payload, payload['machineId'])[0]}
    if 'integration/circuit-breaker.json' in files or 'integration/'+PENDING in files:
        raise ValueError('BACKUP_STATE_UNCONFIRMED')
    accounts = {k[len('integration/account-'):-5]: raw for k,raw in files.items()
                if k.startswith('integration/account-') and k.endswith('.json')}
    managed = validate(load_json(files['integration/'+FILENAME]), accounts)['managed']
    paths = {'etc/xray/.lock.db', 'etc/xray/config.json'}
    optional_usage = {}
    for eid in managed:
        account = load_json(accounts[eid])
        protocol, name = account['protocol'], account['username']
        paths.add(f'etc/{protocol}/.{protocol}.db')
        if account['access'] in ('active', 'resume'):
            paths.add(f'etc/kyt/limit/{protocol}/ip/{name}')
            if protocol != 'ssh':
                limit, usage = f'etc/{protocol}/{name}', f'etc/limit/{protocol}/{name}'
                paths.update((limit, usage))
                if account.get('quotaPeriodId') is None and f'integration/quota-{eid}.json' not in files:
                    optional_usage[usage] = limit

    def vendor(path):
        file = filesystem/path
        fd = open_directory(file.parent)
        try:
            return read_file(fd, file.name)
        except FileNotFoundError:
            if path not in optional_usage:
                raise
            return None
        finally:
            os.close(fd)

    total = payload['totalBytes']
    for path in sorted(paths):
        data = vendor(path)
        if data is None:
            continue
        total += len(data)
        if total > MAX_TOTAL_BYTES or len(files) >= MAX_ENTRIES:
            raise ValueError('BACKUP_SIZE_INVALID')
        files['vendor/'+path] = data
    # Newbie may omit the usage counter for an unlimited account. Preserve absence.
    for usage, limit in optional_usage.items():
        if 'vendor/'+usage not in files and files['vendor/'+limit].strip() != b'0':
            raise ValueError('BACKUP_USAGE_REQUIRED')
    if any(vendor(path) != files.get('vendor/'+path) for path in paths):
        raise ValueError('BACKUP_SOURCE_CHANGED')
    identity = {k:payload[k] for k in ('nodeId','host','machineId','installationId','createdAt')}
    identity.update(backupSetId=str(uuid.uuid4()), purpose='wiralink-account-pair-v1')
    raw, _ = seal_pair({k:(v,0o600,0,0) for k,v in files.items()}, identity, recipient)
    if len(raw) > MAX_PAYLOAD_BYTES:
        raise ValueError('BACKUP_SIZE_INVALID')
    return dict(status='encrypted', identity=identity, sha256=hashlib.sha256(raw).hexdigest(), archive=raw.decode())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--format-version', type=int, choices=(4,), default=4)
    args = parser.parse_args(argv)
    os.umask(0o077)
    payload, recipient = collect(ROOT, args.format_version)
    sealed = seal(json.dumps(payload, sort_keys=True).encode(), recipient, args.format_version)
    # Keep v3 invisible to the existing v2-only collector and restore drill.
    folder = 'encrypted-backups' if args.format_version == 2 else 'encrypted-backups-v' + str(args.format_version)
    root_fd = open_directory(ROOT)
    folder_fd = None
    try:
        try:
            os.mkdir(folder, mode=0o700, dir_fd=root_fd)
        except FileExistsError:
            pass
        folder_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
        os.fchmod(folder_fd, 0o700)
        name = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S') + '-' + os.urandom(6).hex() + '.json'
        raw = json.dumps(sealed, sort_keys=True).encode()
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder_fd)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(folder_fd)
        os.fsync(root_fd)
    finally:
        if folder_fd is not None:
            os.close(folder_fd)
        os.close(root_fd)
    print(json.dumps({'status': 'encrypted', 'file': name, 'records': len(payload['records']) if args.format_version == 2 else payload['fileCount'], 'sha256': hashlib.sha256(raw).hexdigest(), 'version': args.format_version, 'directory': folder, 'containsCustomerSecrets': True, 'plaintextFilesWritten': False, 'scope': 'wiralink_bridge_state', 'fullVpsBackup': False}))


if __name__ == '__main__':
    main()
