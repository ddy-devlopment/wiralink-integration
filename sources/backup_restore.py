"""Offline, bounded bridge-state recovery into a fresh private directory only."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HOST = None
CONTEXT = b'wiralink-integration-state-v4'
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_PAYLOAD_BYTES = 64 * 1024 * 1024
MAX_ENTRIES = 20000
MAX_DEPTH = 8
V3_STATE_DIRECTORIES = frozenset(('config-backups', 'quota-history', 'quota-reconciliation-history'))


def context(version):
    if type(version) is not int or version != 4:
        raise ValueError('BACKUP_VERSION_INVALID')
    return CONTEXT


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError('BACKUP_DUPLICATE_KEY')
        result[name] = value
    return result


def load_json(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def allowed_path(name, directory=False):
    if not isinstance(name, str) or len(name) > 1024:
        return False
    parts = name.split('/')
    if len(parts) > MAX_DEPTH or any(not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,254}', part) for part in parts):
        return False
    if directory:
        return parts[0] in V3_STATE_DIRECTORIES
    return (len(parts) == 1 and name.endswith('.json')) or (len(parts) > 1 and parts[0] in V3_STATE_DIRECTORIES)


def open_directory(path):
    """Walk every ancestor without following symlinks (including the destination parent)."""
    path = Path(path)
    if '..' in path.parts:
        raise ValueError('BACKUP_PATH_INVALID')
    fd = os.open('/' if path.is_absolute() else '.', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parts:
            if part in ('/', '.'):
                continue
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def manifest_hash(files, directories):
    metadata = {'directories': directories, 'files': [{k: row[k] for k in ('path', 'size', 'sha256')} for row in files]}
    return hashlib.sha256(json.dumps(metadata, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def validate_payload(payload, machine_id):
    if not isinstance(payload, dict) or type(payload.get('version')) is not int or payload.get('version') != 4 or payload.get('machineId') != machine_id or not isinstance(machine_id, str) or not machine_id:
        raise ValueError('BACKUP_SCOPE_INVALID')
    if payload['version'] == 4:
        from node_identity import validate
        validate(payload, machine_id)
    elif payload.get('host') != HOST:
        raise ValueError('BACKUP_SCOPE_INVALID')
    files, directories, total = [], [], 0
    if payload['version'] == 2:
        records = payload.get('records')
        if not isinstance(records, dict) or not records or len(records) > MAX_ENTRIES:
            raise ValueError('BACKUP_RECORDS_INVALID')
        for name, value in records.items():
            if not allowed_path(name) or '/' in name or not isinstance(value, dict):
                raise ValueError('BACKUP_RECORDS_INVALID')
            data = json.dumps(value, sort_keys=True).encode()
            if len(data) > MAX_FILE_BYTES:
                raise ValueError('BACKUP_SIZE_INVALID')
            total += len(data)
            if total > MAX_TOTAL_BYTES:
                raise ValueError('BACKUP_SIZE_INVALID')
            files.append((name, data))
    else:
        rows, directories = payload.get('files'), payload.get('directories')
        if not isinstance(rows, list) or not rows or not isinstance(directories, list) or len(rows) + len(directories) > MAX_ENTRIES:
            raise ValueError('BACKUP_RECORDS_INVALID')
        seen = set()
        for name in directories:
            if not allowed_path(name, directory=True) or name in seen:
                raise ValueError('BACKUP_PATH_INVALID')
            seen.add(name)
        directory_set = set(directories)
        for row in rows:
            if not isinstance(row, dict) or set(row) != {'path', 'size', 'sha256', 'data'}:
                raise ValueError('BACKUP_RECORDS_INVALID')
            name, size, encoded = row['path'], row['size'], row['data']
            if not allowed_path(name) or name in seen:
                raise ValueError('BACKUP_PATH_INVALID')
            seen.add(name)
            if type(size) is not int or not 0 <= size <= MAX_FILE_BYTES or not isinstance(encoded, str) or len(encoded) > 4 * ((MAX_FILE_BYTES + 2) // 3):
                raise ValueError('BACKUP_SIZE_INVALID')
            total += size
            if total > MAX_TOTAL_BYTES:
                raise ValueError('BACKUP_SIZE_INVALID')
            data = base64.b64decode(encoded, validate=True)
            if len(data) != size or hashlib.sha256(data).hexdigest() != row['sha256']:
                raise ValueError('BACKUP_HASH_INVALID')
            files.append((name, data))
        for name in seen:
            parent = name.rpartition('/')[0]
            if parent and parent not in directory_set:
                raise ValueError('BACKUP_PARENT_MISSING')
        if type(payload.get('fileCount')) is not int or payload['fileCount'] != len(rows) or type(payload.get('totalBytes')) is not int or payload['totalBytes'] != total or payload.get('manifestSha256') != manifest_hash(rows, directories):
            raise ValueError('BACKUP_MANIFEST_INVALID')
    if total > MAX_TOTAL_BYTES:
        raise ValueError('BACKUP_SIZE_INVALID')
    return files, directories


def decrypt(envelope, private_bytes):
    if not isinstance(envelope, dict):
        raise ValueError('BACKUP_ENVELOPE_INVALID')
    aad_context = context(envelope.get('version'))
    private = X25519PrivateKey.from_private_bytes(private_bytes)
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if envelope.get('recipientSha256') != hashlib.sha256(public).hexdigest():
        raise ValueError('BACKUP_RECIPIENT_MISMATCH')
    for name, bound in [('ephemeral', 44), ('nonce', 16), ('ciphertext', 4 * ((MAX_PAYLOAD_BYTES + 18) // 3))]:
        if not isinstance(envelope.get(name), str) or len(envelope[name]) > bound:
            raise ValueError('BACKUP_SIZE_INVALID')
    ephemeral, nonce, ciphertext = [base64.b64decode(envelope[k], validate=True) for k in ['ephemeral', 'nonce', 'ciphertext']]
    if len(ephemeral) != 32 or len(nonce) != 12 or not 16 <= len(ciphertext) <= MAX_PAYLOAD_BYTES + 16:
        raise ValueError('BACKUP_ENVELOPE_INVALID')
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=aad_context).derive(private.exchange(X25519PublicKey.from_public_bytes(ephemeral)))
    payload = load_json(AESGCM(key).decrypt(nonce, ciphertext, aad_context + ephemeral + public))
    if not isinstance(payload, dict) or payload.get('version') != envelope['version']:
        raise ValueError('BACKUP_SCOPE_INVALID')
    validate_payload(payload, payload.get('machineId'))
    return payload


def restore(payload, destination, machine_id):
    # Fully validate before creating the immutable destination. No cleanup on failure:
    # even an empty interrupted directory is quarantined and cannot be reused.
    files, directories = validate_payload(payload, machine_id)
    root = Path(destination)
    if root.name in ('', '.', '..'):
        raise ValueError('BACKUP_PATH_INVALID')
    parent_fd = open_directory(root.parent)
    fds = {}
    try:
        os.mkdir(root.name, mode=0o700, dir_fd=parent_fd)
        fds[''] = os.open(root.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
        os.fchmod(fds[''], 0o700)
        os.fsync(parent_fd)
        for name in sorted(directories, key=lambda value: (value.count('/'), value)):
            parent, _, leaf = name.rpartition('/')
            os.mkdir(leaf, mode=0o700, dir_fd=fds[parent])
            fd = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fds[parent])
            fds[name] = fd
            os.fchmod(fd, 0o700)
        for name, data in files:
            parent, _, leaf = name.rpartition('/')
            fd = os.open(leaf, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fds[parent])
            with os.fdopen(fd, 'w+b') as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
                stream.seek(0)
                if stream.read(MAX_FILE_BYTES + 1) != data:
                    raise ValueError('BACKUP_RESTORE_UNCONFIRMED')
        for fd in reversed(list(fds.values())):
            os.fsync(fd)
    finally:
        for fd in fds.values():
            os.close(fd)
        os.close(parent_fd)
    return {'status': 'restored', 'records': len(files), 'scope': 'wiralink_bridge_state', 'version': payload['version'], 'containsCustomerSecrets': True, 'fullVpsBackup': False}
