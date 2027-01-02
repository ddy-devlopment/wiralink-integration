#!/usr/bin/env python3
"""Root-only SSH-stdin bridge. No listener, credential URLs, or customer log output.

Receipts and account recovery data are mode 0600 under a mode 0700 directory.
The installer must serialize legacy scripts/cron with the same flock.
"""
import datetime as dt
from contextlib import contextmanager, nullcontext
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import socket
import time
from recovery_guard import guard, validate_snapshot, RecoveryConflict
from vendor_guard import verify_vendor_manifest
from restriction_state import restrict, authorize_resume, terminal, active_reasons, clear_reasons
from ssh_access import shadow_hash, fingerprint, owned_lock
from create_guard import occupied_suffixes
import ssh_sessions
import activation_validity

BASE = Path('/usr/bin/api-serversellvpn')
STATE = Path('/var/lib/wiralink-vpn')
CONFIG = Path('/etc/xray/config.json')
POLICY = Path('/etc/wiralink-vpn/policy.json')
LOCK = '/run/lock/wiralink-vpn.lock'
_LOCK_FD = None
MARKERS = {'ssh': '#ssh#', 'vmess': '###', 'vless': '#&', 'trojan': '#!'}
SUFFIX = {'ssh': 'SSH', 'vmess': 'VM', 'vless': 'VL', 'trojan': 'TR'}
WIB = dt.timezone(dt.timedelta(hours=7))


def require(ok):
    if not ok:
        raise ValueError('POSTCONDITION_UNCONFIRMED')


def save(path, value):
    tmp = path.with_name(path.name + '.' + secrets.token_hex(6))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(tmp, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


CREATE_FAILURE_CODES = {
    'vendor_dispatch': 'CREATE_VENDOR_DISPATCH_UNCONFIRMED',
    'output_persistence': 'CREATE_OUTPUT_PERSISTENCE_UNCONFIRMED',
    'output_identity': 'CREATE_OUTPUT_IDENTITY_UNCONFIRMED',
    'observation': 'CREATE_OBSERVATION_UNCONFIRMED',
    'presence': 'CREATE_ACCOUNT_NOT_PRESENT',
    'expiry': 'CREATE_EXPIRY_MISMATCH',
    'readiness': 'CREATE_SERVICE_READINESS_UNCONFIRMED',
    'ip_limit': 'CREATE_IP_LIMIT_UNCONFIRMED',
    'quota_limit': 'CREATE_QUOTA_LIMIT_UNCONFIRMED',
    'snapshot_capture': 'CREATE_SNAPSHOT_CAPTURE_UNCONFIRMED',
    'snapshot_persistence': 'CREATE_SNAPSHOT_PERSISTENCE_UNCONFIRMED',
}


class CreatePostconditionError(ValueError):
    pass


class CreateDiagnostics:
    """Fixed-vocabulary evidence only; never serialize target or exception data.

    A checking record survives abrupt termination. Confirmed stages are evidence
    of checks only, not a successful command receipt or permission to replay.
    """
    def __init__(self, account_path, command_id):
        require(isinstance(command_id, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,100}', command_id))
        self.path = account_path.parent / ('create-diagnostic-' + command_id + '.json')
        self.command_id = command_id
        self.confirmed = []

    def record(self, stage, status, code=None):
        value = {'version': 1, 'commandId': self.command_id, 'stage': stage,
                 'status': status, 'confirmedStages': list(self.confirmed),
                 'at': dt.datetime.now(dt.timezone.utc).isoformat()}
        if code is not None:
            value['code'] = code
        try:
            save(self.path, value)
        except Exception:
            # A previous durable checkpoint remains useful if storage fails.
            raise CreatePostconditionError('CREATE_DIAGNOSTIC_PERSISTENCE_UNCONFIRMED') from None

    @contextmanager
    def stage(self, stage):
        code = CREATE_FAILURE_CODES[stage]
        self.record(stage, 'checking')
        try:
            yield
        except Exception:
            self.record(stage, 'failed', code)
            raise CreatePostconditionError(code) from None
        self.confirmed.append(stage)
        self.record(stage, 'confirmed')


def run(args, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, timeout=125, **kwargs)
    require(result.returncode == 0)
    return result.stdout


@contextmanager
def mutation_lock(*, blocking=True):
    global _LOCK_FD
    # /run is empty on boot. Cron and the installer must create the same private lock.
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, 'r+b') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX if blocking else fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(os.path.samestat(os.fstat(fd), os.lstat(LOCK)))
        previous = _LOCK_FD
        _LOCK_FD = lock.fileno()
        try:
            yield
        finally:
            _LOCK_FD = previous


def run_vendor(args, **kwargs):
    writer_guard()
    # Match vendor_dispatch.acquire's inode verification and descriptor protocol.
    # Never trust an environment variable to identify the bridge's held lock.
    require(_LOCK_FD is not None)
    own, wanted = os.fstat(_LOCK_FD), os.stat(LOCK)
    require((own.st_dev, own.st_ino) == (wanted.st_dev, wanted.st_ino))
    fcntl.flock(_LOCK_FD, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return run(args, pass_fds=(_LOCK_FD,), env={**os.environ, 'WIRALINK_LOCK_FD': str(_LOCK_FD)}, **kwargs)


def vendor_runner(args, _fence_intent=None, **kwargs):
    """Adapter runner keeps its clean environment and inherits our proven lock."""
    writer_guard()
    require(_LOCK_FD is not None)
    own, wanted = os.fstat(_LOCK_FD), os.stat(LOCK)
    require((own.st_dev, own.st_ino) == (wanted.st_dev, wanted.st_ino))
    fcntl.flock(_LOCK_FD, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if _fence_intent is not None:
        from hybrid_jobs import checkpoint
        checkpoint()
        require(not (STATE / 'circuit-breaker.json').exists())
        save(STATE / 'circuit-breaker.json', _fence_intent)
    return subprocess.run(args, pass_fds=(_LOCK_FD,), **kwargs)


def vendor_engine():
    policy = json.loads(POLICY.read_text()) if POLICY.exists() else {}
    directory = policy.get('vendorEngineDirectory')
    if directory is not None:
        require(isinstance(directory, str) and directory.startswith('/') and '\x00' not in directory)
    return directory, policy


def vendor_lock_row(account):
    path = Path('/etc/xray/.lock.db')
    from vendor_local_adapter import check_lock_db
    check_lock_db(path)
    lines = path.read_text().splitlines(keepends=True)
    username = account['username']
    matches = []
    for index, line in enumerate(lines):
        words = line.split()
        if len(words) > 1 and words[0] in MARKERS.values() and words[1] == username:
            require(words == [MARKERS[account['protocol']], username, account['expiry'], account['data']['uuid']])
            matches.append(index)
    require(len(matches) <= 1)
    return path, lines, matches


def vendor_access(action, account, reason, directory):
    """Verify the complete predicted config, preserving exact saved blocks."""
    from vendor_local_adapter import transition
    from recovery_guard import fields
    protocol, username = account['protocol'], account['username']
    before = CONFIG.read_text() if protocol != 'ssh' else None
    expected = None
    fence = STATE / 'circuit-breaker.json'
    intent = {'reason': 'VENDOR_ACCESS_UNCONFIRMED', 'generation': secrets.token_hex(16)}
    def precheck(operation, snapshot):
        nonlocal expected
        guard(snapshot, CONFIG, allow_locked=operation == 'unlock')
        if protocol == 'ssh':
            require(observed(protocol, username)['present'])
            require(owned_lock(snapshot) if operation == 'unlock' else not shadow_hash(username).startswith(('!', '*')))
            return True
        path, rows, matches = vendor_lock_row(snapshot)
        require(bool(matches) == (operation == 'unlock'))
        require(service_ok() and CONFIG.read_text() == before)
        if operation == 'lock':
            require(account_blocks(protocol, username) == snapshot['blocks'])
            expected = before
            for block in snapshot['blocks']:
                # Vendor sed's range must end on this immediate client line.
                require(block['entry'].startswith('},{') and block['marker'] + block['entry'] in expected)
                require(block['entry'].split(' ')[1].split('"')[1] == snapshot['data']['uuid'])
                expected = expected.replace(block['marker'] + block['entry'], '', 1)
        else:
            require(snapshot.get('vendorLockOwned') is True and not observed(protocol, username)['present'])
            anchors = {'vmess': ['#vmess', '#vmessgrpc', '#vmesshttpupgrade', '#vmesxhttp'],
                       'vless': ['#vless', '#vlessgrpc', '#vlesshttpupgrade', '#vlessxhttp'],
                       'trojan': ['#trojanws', '#trojangrpc', '#trojanhttpupgrade', '#trojanxhttp']}[protocol]
            require(sorted(b['anchor'] for b in snapshot['blocks']) == sorted(anchors))
            client = {'password' if protocol == 'trojan' else 'id': snapshot['data']['uuid'], 'email': username}
            if protocol == 'vmess':
                client['alterId'] = 0
            lines = before.splitlines(keepends=True)
            for block in snapshot['blocks']:
                require(fields(block['entry']) == client)
                indexes = [i for i, line in enumerate(lines) if line.rstrip('\n') == block['anchor']]
                require(len(indexes) == 1)
                key = 'password' if protocol == 'trojan' else 'id'
                entry = '},{"' + key + '": "' + snapshot['data']['uuid'] + '",'
                entry += '"alterId": 0,' if protocol == 'vmess' else ''
                entry += '"email": "' + username + '"\n'
                lines[indexes[0] + 1:indexes[0] + 1] = [block['marker'], entry]
            expected = ''.join(lines)
        require(not fence.exists())
        return True
    def verify(operation, snapshot):
        if protocol == 'ssh':
            guard(snapshot, CONFIG, allow_locked=operation == 'lock')
            return observed(protocol, username)['present'] and (owned_lock(snapshot) if operation == 'lock' else not shadow_hash(username).startswith(('!', '*')))
        require(CONFIG.read_text() == expected and service_ok())
        guard(snapshot, CONFIG, allow_locked=operation == 'lock')
        _, _, matches = vendor_lock_row(snapshot)
        require(bool(matches) == (operation == 'lock'))
        require(observed(protocol, username)['present'] == (operation == 'unlock'))
        require(json.loads(fence.read_text()) == intent)
        fence.unlink()
        sync_directory(fence.parent)
        return True
    return transition(action, account, reason=reason, precheck=precheck, verify=verify,
                      runner=lambda args, **kwargs: vendor_runner(args, _fence_intent=intent if protocol != 'ssh' else None, **kwargs),
                      engine_dir=Path(directory), lock_db=Path('/etc/xray/.lock.db'))


def renew_vendor_lock(account, expiry):
    path, lines, matches = vendor_lock_row(account)
    require(account.get('vendorLockOwned') is True and len(matches) == 1)
    lines[matches[0]] = f'{MARKERS[account["protocol"]]} {account["username"]} {expiry} {account["data"]["uuid"]}\n'
    temporary = path.with_name('.wiralink-lock-' + secrets.token_hex(6))
    with temporary.open('w') as stream:
        stream.write(''.join(lines))
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temporary, path.stat().st_mode & 0o777)
    os.replace(temporary, path)
    sync_directory(path.parent)


def sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def service_ok():
    if subprocess.run(['systemctl', 'is-active', '--quiet', 'xray.service'], timeout=5).returncode != 0:
        return False
    # systemd's active state precedes listener readiness on this legacy layout.
    # Read configured TCP inbounds instead of assuming a vendor's port numbers.
    try:
        config = json.loads('\n'.join(line for line in CONFIG.read_text().splitlines() if not line.lstrip().startswith(('#', '//'))))
        ports = [(inbound.get('listen', '127.0.0.1'), inbound['port']) for inbound in config['inbounds'] if isinstance(inbound.get('port'), int) and inbound.get('streamSettings', {}).get('network', 'tcp') != 'kcp']
        deadline = time.monotonic() + 45
        pending = ports
        while pending:
            remaining = []
            for host, port in pending:
                try:
                    with socket.create_connection(('127.0.0.1' if host == '0.0.0.0' else host, port), timeout=0.5):
                        pass
                except OSError:
                    remaining.append((host, port))
            if not remaining:
                return True
            if time.monotonic() >= deadline:
                return False
            pending = remaining
            time.sleep(0.2)
        return bool(ports)
    except (ValueError, KeyError, OSError):
        return False


def blocks(protocol, username):
    lines = CONFIG.read_text().splitlines(keepends=True)
    found = []
    for index, line in enumerate(lines):
        words = line.split()
        if len(words) == 3 and words[:2] == [MARKERS[protocol], username]:
            require(index + 1 < len(lines))
            entry = lines[index + 1]
            require(entry.lstrip().startswith('},{') and re.search(r'"email"\s*:\s*"' + re.escape(username) + r'"', entry))
            found.append((index, line, entry))
    return lines, found


def observed(protocol, username):
    if protocol == 'ssh':
        rows = [s.split(':') for s in Path('/etc/shadow').read_text().splitlines() if s.split(':')[0] == username]
        return {'present': bool(rows), 'expiry': (dt.date(1970, 1, 1) + dt.timedelta(days=int(rows[0][7]))).isoformat() if rows and rows[0][7] else None}
    _, found = blocks(protocol, username)
    dates = {line.split()[2] for _, line, _ in found}
    require(len(dates) <= 1)
    return {'present': bool(found), 'expiry': next(iter(dates), None), 'count': len(found)}


def edit_config(protocol, username, action, expiry=None, saved_blocks=None):
    from xray_loaded_config import legacy_writer_guard
    legacy_writer_guard(STATE)
    fence = STATE / 'circuit-breaker.json'
    require(not fence.exists())
    require(service_ok())
    lines, found = blocks(protocol, username)
    original = ''.join(lines)
    if action == 'expiry':
        require(bool(found))
        for index, _, _ in found:
            lines[index] = f'{MARKERS[protocol]} {username} {expiry}\n'
    elif action == 'remove':
        remove = {i for index, _, _ in found for i in (index, index + 1)}
        lines = [line for i, line in enumerate(lines) if i not in remove]
    elif action == 'restore':
        require(not found and saved_blocks)
        # Each saved block retains its exact inbound section anchor, not an old full config.
        for block in saved_blocks:
            anchor = block['anchor']
            indexes = [i for i, line in enumerate(lines) if line.strip() == anchor]
            require(len(indexes) == 1)
            index = indexes[0] + 1
            lines[index:index] = [block['marker'], block['entry']]
    publish_config(original, ''.join(lines))


def publish_config(original, candidate):
    fence = STATE / 'circuit-breaker.json'
    if candidate == original:
        return
    writer_guard()
    require(service_ok())
    # Validate before replacing the live file; keep owner/mode and rollback only our write.
    tmp = CONFIG.with_name('.wiralink-' + secrets.token_hex(6) + '.json')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(candidate)
        run(['/usr/local/bin/xray', 'run', '-test', '-config', str(tmp)])
        previous = CONFIG.read_text()
        require(previous == original)
        from hybrid_jobs import checkpoint
        checkpoint()
        metadata = CONFIG.stat()
        os.chmod(tmp, metadata.st_mode & 0o777)
        os.chown(tmp, metadata.st_uid, metadata.st_gid)
        with tmp.open('r') as stream:
            os.fsync(stream.fileno())
        backup_dir = STATE / 'config-backups'
        backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        save(backup_dir / (hashlib.sha256(original.encode()).hexdigest() + '.json'), {'content': original, 'mode': metadata.st_mode & 0o777, 'uid': metadata.st_uid, 'gid': metadata.st_gid})
        # Persist intent before publishing config: SIGKILL/power loss cannot skip
        # the fence. All uncertain exits retain it for explicit reconciliation.
        intent = {'reason': 'XRAY_RESTART_UNCONFIRMED', 'generation': secrets.token_hex(16),
                  'previousHash': hashlib.sha256(original.encode()).hexdigest(),
                  'candidateHash': hashlib.sha256(candidate.encode()).hexdigest(),
                  'at': dt.datetime.now(dt.timezone.utc).isoformat()}
        require(not fence.exists())
        save(fence, intent)
        os.replace(tmp, CONFIG)
        sync_directory(CONFIG.parent)
        result = subprocess.run(['systemctl', 'restart', 'xray.service'], capture_output=True, timeout=60)
        if result.returncode or not service_ok():
            # Do not roll back another writer's change. Fence this node first.
            require(json.loads(fence.read_text()) == intent)
            save(fence, dict(intent, reason='XRAY_RESTART_FAILED'))
            require(CONFIG.read_text() == candidate)
            with tmp.open('w') as stream:
                stream.write(previous)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(tmp, metadata.st_mode & 0o777)
            os.chown(tmp, metadata.st_uid, metadata.st_gid)
            os.replace(tmp, CONFIG)
            sync_directory(CONFIG.parent)
            subprocess.run(['systemctl', 'restart', 'xray.service'], capture_output=True, timeout=60)
            raise ValueError('XRAY_RESTART_FAILED')
        # Only this healthy, exact config generation may clear its own fence.
        require(CONFIG.read_text() == candidate)
        require(json.loads(fence.read_text()) == intent)
        fence.unlink()
        sync_directory(fence.parent)
    finally:
        tmp.unlink(missing_ok=True)


def account_blocks(protocol, username):
    lines, found = blocks(protocol, username)
    result = []
    for index, marker, entry in found:
        # Inbound insertion anchors are single #name lines, not per-account markers.
        anchors = [s.strip() for s in lines[:index] if re.fullmatch(r'#[a-zA-Z0-9_-]+', s.strip())]
        require(bool(anchors))
        result.append({'anchor': anchors[-1], 'marker': marker, 'entry': entry})
    return result


def exact_db_cleanup(protocol, username):
    for path in [Path('/etc') / protocol / ('.' + protocol + '.db'), Path('/etc/xray/.userall.db')]:
        if path.exists():
            with path.open('r+') as stream:
                lines = stream.readlines()
                kept = [s for s in lines if not (len(s.split()) >= 2 and s.split()[0] in MARKERS.values() and s.split()[1] == username)]
                stream.seek(0)
                stream.writelines(kept)
                stream.truncate()


def cutoff(protocol, target):
    instant = dt.datetime.fromisoformat(target.replace('Z', '+00:00'))
    require(instant.tzinfo is not None and instant > dt.datetime.now(dt.timezone.utc))
    # SSH shadow is UTC-day based; Xray cron uses WIB midnight.
    local = instant.astimezone(dt.timezone.utc if protocol == 'ssh' else WIB)
    date = local.date()
    if local.time() != dt.time():
        date += dt.timedelta(days=1)
    return date.isoformat()


def update_db(protocol, username, expiry, ip, quota, account):
    path = Path('/etc') / protocol / ('.' + protocol + '.db')
    if protocol == 'ssh':
        row = f'#ssh# {username} {account["data"]["password"]} {expiry} {ip}\n'
    else:
        # Vendor vless/trojan DBs also use ###, unlike their config markers.
        row = f'### {username} {expiry} {account["data"]["uuid"]} {quota} {ip}\n'
    with path.open('r+' if path.exists() else 'w+') as stream:
        lines = stream.readlines()
        kept = [s for s in lines if not (len(s.split()) >= 2 and s.split()[1] == username and s.split()[0] in MARKERS.values())]
        stream.seek(0)
        stream.writelines(kept + [row])
        stream.truncate()


def restore_ssh(account, expiry):
    username = account['username']
    guard(account, CONFIG)
    if not observed('ssh', username)['present']:
        # Only bridge-owned identities and original passwords can reach recovery.
        if subprocess.run(['getent', 'group', username], capture_output=True).returncode:
            run(['groupadd', username])
        run(['useradd', '-e', expiry, '-s', '/bin/false', '-M', '-g', username, username])
        run(['chpasswd'], input=username + ':' + account['data']['password'] + '\n')
    else:
        run(['usermod', '-e', expiry, username])


def verify_limits(protocol, username, ip, quota, diagnostics=None):
    with diagnostics.stage('ip_limit') if diagnostics else nullcontext():
        require((Path('/etc/kyt/limit') / protocol / 'ip' / username).read_text().strip() == str(ip))
    if protocol != 'ssh':
        with diagnostics.stage('quota_limit') if diagnostics else nullcontext():
            quota_file = Path('/etc') / protocol / username
            # Vendor create represents unlimited by omitting the limit file. This is
            # only evaluated after exact identity/config existence has been verified.
            require((quota == 0 and not quota_file.exists()) or (quota_file.exists() and int(quota_file.read_text().strip()) == quota * 1024 ** 3))


def parse_output(output):
    def get(label):
        match = re.search(r'(?:^|\n)\s*' + label + r'\s*:\s*([^\r\n]+)', output)
        return match[1].strip() if match else ''
    data = {key: get(label) for key, label in {
        'username': 'Remark', 'password': 'Password', 'ip_limit': 'Limit Ip',
        'domain': 'Domain', 'uuid': 'Key', 'quota': 'Limit Quota', 'expired': 'Expiry in',
    }.items()}
    for protocol in ['vmess', 'vless', 'trojan']:
        for field, label in [('tls_link', 'Link TLS'), ('nontls_link1' if protocol == 'trojan' else 'nontls_link', 'Link WS'), ('tls_link_cdn', 'Link TLS CDN'), ('nontls_link1_cdn' if protocol == 'trojan' else 'nontls_link_cdn', 'Link WS CDN'), ('grpc_link', 'Link GRPC')]:
            data[protocol + '_' + field] = get(label)
    return data


def require_nonterminal(request, account, restriction):
    if request['action'] != 'revoke' and ((account and account.get('access') == 'revoke') or terminal(restriction)):
        raise ValueError('ENTITLEMENT_REVOKED')


_quota_create_owner = None


def writer_guard():
    if _quota_create_owner is not None:
        from quota_create_enrollment import owned_guard
        owned_guard(sys.modules[__name__])
    else:
        from xray_loaded_config import legacy_writer_guard
        legacy_writer_guard(STATE)


def ip_unlock_plan(request, account_path):
    """Read-only preflight inside the same mutation lock as the vendor call."""
    writer_guard()
    engine, policy = vendor_engine()
    require(engine and policy.get('nodeId') == request['nodeId'] and 'unlock_ip' in policy['allowedActions'])
    require(set(request) == {'version', 'action', 'nodeId', 'commandId', 'entitlementId', 'protocol',
                             'username', 'restrictionGeneration', 'quotaBytes'})
    account = json.loads(account_path.read_text())
    path = account_path.with_name('restriction-' + account_path.name)
    current = json.loads(path.read_text())
    now = dt.datetime.now(dt.timezone.utc)
    protocol, username = request['protocol'], request['username']
    require(account['protocol'] == protocol and account['username'] == username and account['access'] == 'suspend')
    require(not terminal(current) and current['phase'] == 'confirmed' and current['reason'] == 'ip_limit'
            and active_reasons(current) == {'ip_limit'} and isinstance(request['restrictionGeneration'], str)
            and request['restrictionGeneration'] and current['generation'] == request['restrictionGeneration'])
    require(now < activation_validity.instant(account['entitlementExpiresAt']) and
            now < activation_validity.instant(current['expiresAt']) and
            now < activation_validity.instant(current.get('ipUnlockAt') or current['unlockAt']))
    guard(account, CONFIG, allow_locked=True)
    require(service_ok() and type(request['quotaBytes']) is int and request['quotaBytes'] >= 0)
    if protocol == 'ssh':
        require(owned_lock(account) and observed(protocol, username) == {'present': True, 'expiry': account['expiry']})
    else:
        from quota_writer import read_limit
        require(account.get('vendorLockOwned') is True and not observed(protocol, username)['present'])
        require(len(vendor_lock_row(account)[2]) == 1)
        limit = read_limit(account)
        require(limit == request['quotaBytes'])
        if limit:
            from quota_accounting import validate_checkpoint, checkpoint_identity
            eid = request['entitlementId']
            require(policy.get('quotaCollectorExclusive') is True and policy['quotaEntitlements'][eid] == username)
            ledger = json.loads((account_path.parent / ('quota-' + eid + '.json')).read_bytes())
            validate_checkpoint(ledger, identity=checkpoint_identity(eid, account), period_id=account['quotaPeriodId'])
            require(ledger['status'] == 'confirmed' and ledger['usedBytes'] < limit)
        else:
            require(not account.get('quotaPeriodId'))
    return engine, account, path, current


def unlock_ip(request, account_path, receipt_path, digest):
    # A stale click is a terminal no-op. Store the answer for receipt-only recovery.
    result = dict(status='success', verified=True, action='unlock_ip', commandId=request['commandId'],
                  nodeId=request['nodeId'], entitlementId=request['entitlementId'],
                  restrictionGeneration=request['restrictionGeneration'], applied=False)
    try:
        engine, account, path, current = ip_unlock_plan(request, account_path)
    except (ValueError, OSError, KeyError, TypeError, RecoveryConflict):
        save(receipt_path, {'hash': digest, 'status': 'succeeded', 'result': result})
        return result
    target = clear_reasons(current, ['ip_limit'])
    save(receipt_path, {'hash': digest, 'status': 'dispatching'})
    save(path, dict(current, phase='applying', transition='unlock_ip', commandId=request['commandId']))
    vendor_access('unlock', account, 'ip_limit', engine)
    account.pop('sshLockFingerprint' if account['protocol'] == 'ssh' else 'vendorLockOwned', None)
    account['access'] = 'active'
    guard(account, CONFIG)
    require(observed(account['protocol'], account['username'])['present'])
    save(account_path, account)
    at = dt.datetime.now(dt.timezone.utc).isoformat()
    save(path, dict(target, phase='confirmed', confirmedAt=at, transition='unlock_ip', commandId=request['commandId']))
    result.update(applied=True, restrictions=[], restrictionPhase='confirmed', access='normal', unlockedAt=at)
    save(receipt_path, {'hash': digest, 'status': 'succeeded', 'result': result})
    return result


def preflight(request, account_path):
    """Read-only deterministic validation for the receipt path, under the held lock.

    execute() repeats these exact checks after main() publishes the dispatching
    receipt. A check that fails here would otherwise leave a pending receipt
    with no transition to verify, blocking the managed node queue.
    Only pre-dispatch validation is mirrored: once execute()'s first mutation
    begins, a failure is genuinely ambiguous and must keep the dispatching fence.

    Keep in sync with execute()/execute_account() create/renew branches. Any new
    deterministic pre-mutation check added there must appear here too, or
    deterministically rejected commands will fence the node again.
    """
    writer_guard()
    action = request['action']
    if action == 'suspend':
        # Another writer (notably local expiry) may already own the transition.
        # Leave a receipt miss so the panel can check that writer's actual result.
        restriction = account_path.with_name('restriction-' + account_path.name)
        if restriction.exists() and json.loads(restriction.read_text()).get('phase') != 'confirmed':
            raise ValueError('RESTRICTION_UNCONFIRMED')
    if action not in ('create', 'renew'):
        return
    restriction_path = account_path.with_name('restriction-' + account_path.name)
    current = json.loads(restriction_path.read_text()) if restriction_path.exists() else None
    account = json.loads(account_path.read_text()) if account_path.exists() else None
    require_nonterminal(request, account, current)
    now = dt.datetime.now(dt.timezone.utc)
    if activation_validity.relative(request):
        if action == 'renew':
            previous = account or request.get('snapshot')
            require(previous is not None)
            if activation_validity.instant(previous.get('entitlementExpiresAt')) > now:
                raise ValueError('ACTIVATION_RENEWAL_REQUIRES_EXPIRED_ACCOUNT')
        # The checkout date is only an estimate; validate the same provisional
        # vendor deadline execute() will use after this recomputation.
        request = dict(request, targetExpiresAt=activation_validity.receipt(request, now)['expiresAt'])
    protocol, username = request['protocol'], request['username']
    if action == 'create':
        require(account is None and re.fullmatch(r'(?!Trial-)[A-Za-z0-9_][A-Za-z0-9_.-]{2,19}', username))
        from quota_reset import initial_progress, prepare_create
        initial_progress(request)
        prepare_create(request, account_path, POLICY)
        expiry = cutoff(protocol, request['targetExpiresAt'])
        days = (dt.date.fromisoformat(expiry) - dt.datetime.now(WIB).date()).days
        require(1 <= days <= 366)
        ip, quota = request['ipLimit'], request['quotaGiB']
        require(type(ip) is int and 0 <= ip <= 2147483647 and type(quota) is int and 0 <= quota <= 8388607)
        require(protocol != 'ssh' or quota == 0)
        if protocol == 'ssh':
            require(re.fullmatch(r'[A-Za-z0-9@#$!_-]{6,32}', request.get('password', '')))
        script = BASE / ('create_' + protocol + '.sh.wiralink-original')
        used = occupied_suffixes(protocol, username)
        require(vendor_engine()[0] is not None or (script.is_file() and not used))
        return used
    # Renew: mirror execute()'s transition validation and execute_account()'s
    # renewal gate up to their first mutations (restriction intent / quota reset).
    if current:
        require(current.get('phase') == 'confirmed')
    target_restriction = None
    if current is not None:
        require(account_path.is_file())
        account = json.loads(account_path.read_text())
        require(account['username'] == username and account['protocol'] == protocol)
        engine, _ = vendor_engine()
        guard(account, CONFIG, allow_locked=((account['protocol'] == 'ssh' and owned_lock(account))
                                             or bool(engine and account.get('vendorLockOwned'))))
        if current and current.get('phase') != 'confirmed':
            raise ValueError('RESTRICTION_UNCONFIRMED')
        expiry = dt.datetime.fromisoformat(request['targetExpiresAt'].replace('Z', '+00:00'))
        require(expiry.tzinfo is not None and expiry > now)
        target_restriction = clear_reasons(current, ['expiry', 'quota'] if request.get('resetUsage') is True else ['expiry'], expiry)
    if account is not None and request.get('snapshot'):
        local_identity = validate_snapshot(account)
        supplied_identity = validate_snapshot(request['snapshot'])
        if local_identity != supplied_identity:
            raise RecoveryConflict('RECOVERY_DATA_MISMATCH')
    if account is None and request.get('snapshot'):
        account = request.get('snapshot')
        validate_snapshot(account)
        require(account['username'] == username and account['protocol'] == protocol)
        require(account.get('access') not in ['revoke', 'suspend'])
    require(account and account['username'] == username and account['protocol'] == protocol)
    own_ssh_lock = protocol == 'ssh' and bool(account.get('sshLockFingerprint')) and owned_lock(account)
    engine, _ = vendor_engine()
    guard(account, CONFIG, allow_locked=own_ssh_lock or bool(engine and account.get('vendorLockOwned')))
    require(account['access'] != 'revoke')
    if target_restriction is None:
        target_restriction = clear_reasons(current, ['expiry'])
    if account.get('access') == 'suspend' and not active_reasons(current):
        raise ValueError('RESTRICTION_UNCONFIRMED')
    from quota_reset import prepare_renewal
    quota_plan = prepare_renewal(request, account, account_path, POLICY)
    if request.get('resetUsage') is True:
        target_restriction = clear_reasons(target_restriction, ['quota'])
    held = bool(active_reasons(target_restriction))
    expiry = cutoff(protocol, request['targetExpiresAt'])
    require(expiry >= account['expiry'])
    require((dt.date.fromisoformat(expiry) - dt.datetime.now(WIB).date()).days <= 366)
    ip, quota = request['ipLimit'], request['quotaGiB']
    require(type(ip) is int and 0 <= ip <= 2147483647 and type(quota) is int and 0 <= quota <= 8388607)
    require(protocol != 'ssh' or quota == 0)
    if protocol != 'ssh' and quota > 0 and 'baseline' not in (quota_plan or {}):
        if quota_plan is None:
            require(observed(protocol, username)['present'])
            require(account['expiry'] > dt.datetime.now(WIB).date().isoformat())
        usage_path = Path('/etc/limit') / protocol / username
        require(usage_path.is_file() and re.fullmatch(r'\d+', usage_path.read_text().strip()))
        if quota_plan is not None and not request.get('resetUsage'):
            current_limit = Path('/etc') / protocol / username
            require(current_limit.is_file() and current_limit.read_text().strip() == str(quota * 1024 ** 3))


def execute(request, account_path, *, used_suffixes=None):
    """Persist restriction intent before access changes; crashes never imply unlock."""
    writer_guard()
    action = request['action']
    restriction_path = account_path.with_name('restriction-' + account_path.name)
    current = json.loads(restriction_path.read_text()) if restriction_path.exists() else None
    account = json.loads(account_path.read_text()) if account_path.exists() else None
    require_nonterminal(request, account, current)
    now = dt.datetime.now(dt.timezone.utc)
    activation_relative = activation_validity.relative(request)
    if activation_relative:
        if action == 'renew':
            previous = account or request.get('snapshot')
            require(previous is not None)
            if activation_validity.instant(previous.get('entitlementExpiresAt')) > now:
                raise ValueError('ACTIVATION_RENEWAL_REQUIRES_EXPIRED_ACCOUNT')
        # The checkout date is only an estimate. Keep the original request intact
        # for durable receipt hashing and use a fresh provisional vendor deadline.
        request = dict(request, targetExpiresAt=activation_validity.receipt(request, now)['expiresAt'])
    if action in ['repair', 'restore', 'renew'] and current:
        require(current.get('phase') == 'confirmed')
        if current['status'] == 'locked':
            require(action == 'renew')
    if action == 'resume':
        authorize_resume(current, now, request.get('restrictionGeneration'), request.get('automatic') is True)
        if request.get('automatic') is True:
            account = json.loads(account_path.read_text())
            entitlement_expiry = dt.datetime.fromisoformat(account.get('entitlementExpiresAt', '').replace('Z', '+00:00'))
            require(entitlement_expiry.tzinfo is not None and now < entitlement_expiry)
    transition = action in ['suspend', 'resume', 'revoke'] or (action == 'renew' and current is not None)
    target = None
    if transition:
        require(account_path.is_file())
        account = json.loads(account_path.read_text())
        require(account['username'] == request['username'] and account['protocol'] == request['protocol'])
        engine, _ = vendor_engine()
        guard(account, CONFIG, allow_locked=action in ['suspend', 'revoke'] or (action in ['resume', 'renew'] and
              ((account['protocol'] == 'ssh' and owned_lock(account)) or bool(engine and account.get('vendorLockOwned')))))
        if current and current.get('phase') != 'confirmed':
            raise ValueError('RESTRICTION_UNCONFIRMED')
        if action in ['suspend', 'revoke']:
            reason = 'revoke' if action == 'revoke' else request.get('reason', 'admin')
            require(reason in (['revoke'] if action == 'revoke' else ['admin', 'expiry', 'quota', 'ip_limit']))
            expiry = dt.datetime.fromisoformat(account['expiry']).replace(tzinfo=dt.timezone.utc if account['protocol'] == 'ssh' else WIB)
            if account.get('entitlementExpiresAt'):
                entitlement_expiry = dt.datetime.fromisoformat(account['entitlementExpiresAt'].replace('Z', '+00:00'))
                require(entitlement_expiry.tzinfo is not None)
                expiry = min(expiry, entitlement_expiry)
            current = dict(restrict(current, reason, now, expiry))
        elif action == 'resume':
            current = dict(current or {'generation': secrets.token_hex(16), 'reason': 'admin', 'status': 'locked', 'unlockAt': None})
            target = clear_reasons(current, ['ip_limit'] if request.get('automatic') is True else ['admin'])
            expiry = dt.datetime.fromisoformat(account.get('entitlementExpiresAt', account['expiry']).replace('Z', '+00:00'))
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=dt.timezone.utc if account['protocol'] == 'ssh' else WIB)
            if now >= expiry:
                target = restrict(target, 'expiry', now, expiry)
        else:
            expiry = dt.datetime.fromisoformat(request['targetExpiresAt'].replace('Z', '+00:00'))
            require(expiry.tzinfo is not None and expiry > now)
            target = clear_reasons(current, ['expiry', 'quota'] if request.get('resetUsage') is True else ['expiry'], expiry)
        current.update(phase='applying', commandId=request.get('commandId'), transition=action)
        save(restriction_path, current)
    result = execute_account(request, account_path, target_restriction=target, used_suffixes=used_suffixes)
    if activation_relative:
        complete_activation(request, account_path, result)
    if transition:
        if target is not None:
            current = dict(target, commandId=request.get('commandId'), transition=action)
        if activation_relative:
            current['expiresAt'] = result['expiresAt']
        current.update(phase='confirmed', confirmedAt=dt.datetime.now(dt.timezone.utc).isoformat())
        save(restriction_path, current)
        result.update(restrictions=sorted(active_reasons(current)), restrictionPhase=current['phase'])
    if action in ('create','renew') and result.get('snapshot'):
        result['observation'] = fulfillment_evidence(request,account_path,result['snapshot'],current)
    return result

def fulfillment_evidence(request,path,account,current):
    """Freeze the verified generation inside the same command receipt."""
    from quota_reconciliation import state_fingerprint
    from quota_accounting import validate_checkpoint, checkpoint_identity
    holds=sorted(active_reasons(current))
    require(not current or current.get('phase')=='confirmed')
    require(account['access']==('suspend' if holds else 'active'))
    reason={'admin':'ADMIN_SUSPEND','quota':'QUOTA_EXHAUSTED','ip_limit':'IP_LIMIT_EXCEEDED'}
    evidence=dict(status='success',observedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
                  present=not holds or account['protocol']=='ssh',expiry=account['expiry'],
                  access='locked' if holds else 'normal',reason=reason[current['reason']] if holds else None,
                  restrictions=holds,restrictionConfirmed=True,recovery='complete',
                  unlockAt=current.get('ipUnlockAt') if 'ip_limit' in holds else None)
    if account.get('quotaPeriodId'):
        eid=request['entitlementId']
        raw=(path.parent/('quota-'+eid+'.json')).read_bytes()
        ledger=json.loads(raw)
        validate_checkpoint(ledger,identity=checkpoint_identity(eid,account),period_id=account['quotaPeriodId'])
        require(ledger['status']=='confirmed')
        evidence.update(usedBytes=ledger['usedBytes'],quotaPeriodId=ledger['periodId'],quotaCheckpoint=ledger,
                        quotaStateFingerprint=state_fingerprint(raw),quotaCheckpointStatus='confirmed')
    return evidence


def complete_activation(request, account_path, result):
    """Confirm validity after vendor work; outer command receipt owns retry safety."""
    require(result.get('status') == 'success' and result.get('verified') is True)
    account = json.loads(account_path.read_text())
    protocol, username = account['protocol'], account['username']
    validity = activation_validity.receipt(request, dt.datetime.now(dt.timezone.utc))
    expiry = cutoff(protocol, validity['expiresAt'])
    require(expiry >= account['expiry'])
    # Usually the provisional and final provider dates match. A slow operation
    # crossing midnight must still grant the full duration without recreating the
    # identity, reapplying purchased-day progress or resetting quota again.
    if expiry != account['expiry']:
        held = account.get('access') in ('suspend', 'expired')
        if protocol == 'ssh':
            run(['usermod', '-e', expiry, username])
            require(observed(protocol, username).get('expiry') == expiry)
            if held:
                require(owned_lock(account))
        else:
            if account.get('vendorLockOwned'):
                renew_vendor_lock(account, expiry)
            if held:
                require(not observed(protocol, username)['present'])
            else:
                edit_config(protocol, username, 'expiry', expiry=expiry)
                require(observed(protocol, username).get('expiry') == expiry)
            for block in account['blocks']:
                block['marker'] = f'{MARKERS[protocol]} {username} {expiry}\n'
        engine, _ = vendor_engine()
        ip = request['ipLimit']
        update_db(protocol, username, expiry, ip, request['quotaGiB'], account)
    account.update(expiry=expiry, entitlementExpiresAt=validity['expiresAt'],
                   activatedAt=validity['activatedAt'])
    if request['action'] == 'create':
        account['data']['expired'] = expiry
    save(account_path, account)
    result.update(validity, providerExpiryDate=expiry)
    result['response']['data']['expired'] = expiry
    if 'snapshot' in result:
        result['snapshot'] = account


def execute_account(request, account_path, target_restriction=None, *, used_suffixes=None):
    writer_guard()
    action, protocol, username = request['action'], request['protocol'], request['username']
    engine, local_policy = vendor_engine()
    account = json.loads(account_path.read_text()) if account_path.exists() else None
    restriction_path = account_path.with_name('restriction-' + account_path.name)
    restriction = json.loads(restriction_path.read_text()) if restriction_path.exists() else None
    require_nonterminal(request, account, restriction)
    if action == 'reconcileQuota':
        # main() applies machine/action policy and durable command receipt. Only
        # the deployment administrator exposes this action, never customer resume.
        require(account and account['username'] == username and account['protocol'] == protocol and protocol != 'ssh')
        guard(account, CONFIG, allow_locked=bool(account.get('vendorLockOwned')))
        from quota_reconciliation import plan_reconciliation, state_fingerprint
        ledger_path = account_path.parent / ('quota-' + request['entitlementId'] + '.json')
        before = ledger_path.read_bytes() if ledger_path.exists() else None
        plan = plan_reconciliation(request['entitlementId'], account, existing_raw=before,
                                   expected_fingerprint=request.get('expectedStateFingerprint'),
                                   chosen_checkpoint=request.get('checkpoint'), chosen_source=request.get('checkpointSource'))
        history = account_path.parent / 'quota-reconciliation-history'
        history.mkdir(mode=0o700, parents=True, exist_ok=True)
        plan_path = history / (request['commandId'] + '.json')
        require(not plan_path.exists())
        save(plan_path, dict(plan, commandId=request['commandId'], phase='applying'))
        require(state_fingerprint(ledger_path.read_bytes() if ledger_path.exists() else None) == plan['expectedFingerprint'])
        save(ledger_path, plan['checkpoint'])
        projection = Path('/etc/limit') / protocol / username
        projection.parent.mkdir(parents=True, exist_ok=True)
        save(projection, plan['checkpoint']['usedBytes'])
        save(plan_path, dict(plan, commandId=request['commandId'], phase='confirmed'))
        return {'status': 'success', 'verified': True, 'access': account.get('access'),
                'restrictions': sorted(active_reasons(restriction)), 'checkpoint': plan['checkpoint'],
                'quotaPeriodId': plan['periodId'], 'usedBytes': plan['checkpoint']['usedBytes']}
    if account is not None and request.get('snapshot'):
        local_identity = validate_snapshot(account)
        supplied_identity = validate_snapshot(request['snapshot'])
        if local_identity != supplied_identity:
            raise RecoveryConflict('RECOVERY_DATA_MISMATCH')
    if action in ['restore', 'repair', 'renew'] and account is None and request.get('snapshot'):
        account = request.get('snapshot')
        validate_snapshot(account)
        require(account['username'] == username and account['protocol'] == protocol)
        require(account.get('access') not in ['revoke', 'suspend'])
    if action in ['restore', 'repair']:
        require(account and account['username'] == username and account['protocol'] == protocol)
        require(account.get('access') not in ['revoke', 'suspend'])
        guard(account, CONFIG)
        expiry = cutoff(protocol, request['targetExpiresAt'])
        ip = request.get('ipLimit')
        require(type(ip) is int and 0 <= ip <= 2147483647)
        # Restore does not silently recreate traffic accounting for limited Xray.
        require(protocol == 'ssh' or request.get('quotaGiB') == 0)
        if protocol != 'ssh':
            quota_path = Path('/etc') / protocol / username
            if quota_path.exists():
                require(quota_path.read_text().strip() == '0')
        if protocol == 'ssh':
            current = observed(protocol, username)
            if not current['present'] or not current['expiry'] or current['expiry'] < expiry:
                restore_ssh(account, expiry)
        elif not observed(protocol, username)['present']:
            for block in account['blocks']:
                block['marker'] = f'{MARKERS[protocol]} {username} {expiry}\n'
            edit_config(protocol, username, 'restore', saved_blocks=account['blocks'])
        elif observed(protocol, username)['expiry'] < expiry:
            edit_config(protocol, username, 'expiry', expiry=expiry)
        require(observed(protocol, username)['present'])
        if protocol != 'ssh':
            account['blocks'] = account_blocks(protocol, username)
        account.update(expiry=observed(protocol, username)['expiry'], access='active', entitlementExpiresAt=request['targetExpiresAt'])
        limit_path = Path('/etc/kyt/limit') / protocol / 'ip' / username
        limit_path.parent.mkdir(parents=True, exist_ok=True)
        limit_path.write_text(str(ip))
        update_db(protocol, username, account['expiry'], ip, 0, account)
        verify_limits(protocol, username, ip, 0)
        save(account_path, account)
        return {'status': 'success', 'verified': True, 'access': 'repair', 'providerExpiryDate': account['expiry']}
    if action == 'create':
        require(account is None and re.fullmatch(r'(?!Trial-)[A-Za-z0-9_][A-Za-z0-9_.-]{2,19}', username))
        from quota_reset import initial_progress, prepare_create, initialize_create
        progress = initial_progress(request)
        quota_create = prepare_create(request, account_path, POLICY)
        require(used_suffixes is not None and (engine or not used_suffixes))
        expiry = cutoff(protocol, request['targetExpiresAt'])
        days = (dt.date.fromisoformat(expiry) - dt.datetime.now(WIB).date()).days
        require(1 <= days <= 366)
        ip, quota = request['ipLimit'], request['quotaGiB']
        require(type(ip) is int and 0 <= ip <= 2147483647 and type(quota) is int and 0 <= quota <= 8388607)
        require(protocol != 'ssh' or quota == 0)
        args = [username, str(days), str(ip), str(quota)]
        if protocol == 'ssh':
            require(re.fullmatch(r'[A-Za-z0-9@#$!_-]{6,32}', request.get('password', '')))
            args = [username, request['password'], str(ip), str(days)]
        # Original vendor script is serialized by the bridge lock; installed wrapper is bypassed.
        script = BASE / ('create_' + protocol + '.sh.wiralink-original')
        require(engine is not None or script.is_file())
        save(account_path.with_name('create-intent-' + account_path.name), {'protocol': protocol, 'requestedUsername': username, 'commandId': request['commandId'], 'status': 'dispatching'})
        diagnostics = CreateDiagnostics(account_path, request['commandId'])
        with diagnostics.stage('vendor_dispatch'):
            if engine:
                from vendor_local_adapter import run_create
                if protocol != 'ssh' and local_policy.get('hybrid'):
                    from hybrid_jobs import checkpoint
                    checkpoint()
                output = run_create(protocol, username, used_suffixes=used_suffixes, days=days, ip_limit=max(ip, 1),
                                    ip=local_policy.get('host'), password=request.get('password') if protocol == 'ssh' else None,
                                    quota_gib=quota, runner=vendor_runner, engine_dir=Path(engine),
                                    lock_db=Path('/etc/xray/.lock.db')).stdout
            else:
                output = run_vendor(['/bin/bash', str(script), *args], cwd=str(BASE))
        with diagnostics.stage('output_persistence'):
            save(account_path.with_name('create-output-' + account_path.name), {'commandId': request['commandId'], 'output': output})
        with diagnostics.stage('output_identity'):
            data = parse_output(output)
            remote = data['username']
            require(re.fullmatch(re.escape(username + SUFFIX[protocol]) + r'[0-9]{3}', remote)
                    and remote[-3:] not in used_suffixes)
        with diagnostics.stage('observation'):
            state = observed(protocol, remote)
        with diagnostics.stage('presence'):
            require(state['present'])
        with diagnostics.stage('expiry'):
            require(state['expiry'] == expiry)
        with diagnostics.stage('readiness'):
            require(service_ok())
        if engine:
            # Vendor requires a positive dispatch argument; managed policy owns
            # the optional/unlimited projection after the actual create.
            (Path('/etc/kyt/limit') / protocol / 'ip' / remote).write_text(str(ip))
            if protocol != 'ssh':
                (Path('/etc') / protocol / remote).write_text(str(quota * 1024 ** 3))
        verify_limits(protocol, remote, ip, quota, diagnostics=diagnostics)
        # Report the verified managed projection, not the vendor's positive-only
        # dispatch argument (historical IP0 snapshots remain supported).
        data['ip_limit'] = str(ip)
        data['expired'] = expiry
        account = {'protocol': protocol, 'username': remote, 'expiry': expiry, 'data': data, 'access': 'active', 'entitlementExpiresAt': request['targetExpiresAt']}
        account.update(progress)
        with diagnostics.stage('snapshot_capture'):
            if protocol != 'ssh':
                account['blocks'] = account_blocks(protocol, remote)
                require(len(account['blocks']) == state['count'] and state['count'] > 0)
        with diagnostics.stage('snapshot_persistence'):
            save(account_path, account)
        if quota_create is not None:
            from quota_stats import sample
            initialize_create(quota_create, account, account_path, save, sample)
        if engine:
            update_db(protocol, remote, expiry, ip, quota, account)
        if protocol == 'ssh' and ip > 0 and local_policy.get('sshLimiterCoverage') in ('openssh22', 'direct-ssh-v1'):
            policy = json.loads(POLICY.read_text())
            ids = policy.setdefault('sshLimiterEntitlements', [])
            require(isinstance(ids, list) and request['entitlementId'] not in ids)
            ids.append(request['entitlementId'])
            save(POLICY, policy)
        if protocol != 'ssh' and ip > 0 and local_policy.get('xrayLimiterCoverage') == 'accepted-source-window-v1':
            policy = json.loads(POLICY.read_text())
            ids = policy.setdefault('xrayLimiterEntitlements', [])
            require(isinstance(ids, list) and request['entitlementId'] not in ids)
            ids.append(request['entitlementId'])
            save(POLICY, policy)
        return {'status': 'success', 'verified': True, 'providerExpiryDate': expiry, 'snapshot': account, 'response': {'status': 'success', 'data': data}}

    require(account and account['username'] == username and account['protocol'] == protocol)
    # Identity validation applies to all mutations, including delete/suspend.
    # A different credential under the same username is never our account.
    own_ssh_lock = protocol == 'ssh' and bool(account.get('sshLockFingerprint')) and owned_lock(account)
    guard(account, CONFIG, allow_locked=action in ['suspend', 'revoke'] or (action in ['resume', 'renew'] and (own_ssh_lock or bool(engine and account.get('vendorLockOwned')))))
    if action == 'renew':
        require(account['access'] != 'revoke')
        if target_restriction is None:
            target_restriction = clear_reasons(restriction, ['expiry'])
        # Old suspend records without a reason must never become an unlock.
        if account.get('access') == 'suspend' and not active_reasons(restriction):
            raise ValueError('RESTRICTION_UNCONFIRMED')
        from quota_reset import prepare_renewal, commit_reset
        quota_plan = prepare_renewal(request, account, account_path, POLICY)
        if request.get('resetUsage') is True:
            target_restriction = clear_reasons(target_restriction, ['quota'])
        held = bool(active_reasons(target_restriction))
        expiry = cutoff(protocol, request['targetExpiresAt'])
        require(expiry >= account['expiry'])
        require((dt.date.fromisoformat(expiry) - dt.datetime.now(WIB).date()).days <= 366)
        ip, quota = request['ipLimit'], request['quotaGiB']
        require(type(ip) is int and 0 <= ip <= 2147483647 and type(quota) is int and 0 <= quota <= 8388607)
        require(protocol != 'ssh' or quota == 0)
        if protocol != 'ssh' and quota > 0 and 'baseline' not in (quota_plan or {}):
            # Suspended/expired identities may renew only from a bound durable
            # checkpoint; legacy active accounts retain their strict counter gate.
            if quota_plan is None:
                require(observed(protocol, username)['present'])
                require(account['expiry'] > dt.datetime.now(WIB).date().isoformat())
            usage_path = Path('/etc/limit') / protocol / username
            require(usage_path.is_file() and re.fullmatch(r'\d+', usage_path.read_text().strip()))
            if quota_plan is not None and not request.get('resetUsage'):
                current_limit = Path('/etc') / protocol / username
                require(current_limit.is_file() and current_limit.read_text().strip() == str(quota * 1024 ** 3))
        if quota_plan is not None:
            # The quota period must be durable before any access can be enabled.
            # A later failure leaves the command/restriction intent unconfirmed.
            commit_reset(quota_plan, account, account_path, save)
            if quota_plan['reset'] and local_policy.get('hybrid'):
                # Subsequent pre-restart samples must bind to the newly durable period.
                save(account_path, account)
        if protocol == 'ssh':
            if held:
                require(observed(protocol, username)['present'] and own_ssh_lock)
                run(['usermod', '-e', expiry, username])
                require(owned_lock(account))
            elif own_ssh_lock:
                if engine:
                    vendor_access('unlock', account, 'expiry', engine)
                else:
                    run(['usermod', '-U', username])
                account.pop('sshLockFingerprint', None)
                restore_ssh(account, expiry)
            else:
                restore_ssh(account, expiry)
        else:
            if account.get('vendorLockOwned'):
                require(bool(engine))
                renew_vendor_lock(account, expiry)
                account['expiry'] = expiry
                for block in account['blocks']:
                    block['marker'] = f'{MARKERS[protocol]} {username} {expiry}\n'
            if held:
                require(not observed(protocol, username)['present'] and account.get('blocks'))
                for block in account['blocks']:
                    block['marker'] = f'{MARKERS[protocol]} {username} {expiry}\n'
            elif not observed(protocol, username)['present']:
                require(account.get('blocks'))
                for block in account['blocks']:
                    block['marker'] = f'{MARKERS[protocol]} {username} {expiry}\n'
                if engine and account.get('vendorLockOwned'):
                    vendor_access('unlock', account, 'expiry', engine)
                    account.pop('vendorLockOwned', None)
                else:
                    edit_config(protocol, username, 'restore', saved_blocks=account['blocks'])
            else:
                edit_config(protocol, username, 'expiry', expiry=expiry)
            quota_file = Path('/etc') / protocol / username
            if quota == 0 and not engine and not account.get('quotaPeriodId'):
                quota_file.unlink(missing_ok=True)
            else:
                quota_file.write_text(str(quota * 1024 ** 3))
        limit_path = Path('/etc/kyt/limit') / protocol / 'ip' / username
        limit_path.parent.mkdir(parents=True, exist_ok=True)
        limit_path.write_text(str(ip))
        if not held or protocol == 'ssh':
            require(observed(protocol, username)['expiry'] == expiry)
        else:
            require(not observed(protocol, username)['present'])
        verify_limits(protocol, username, ip, quota)
        update_db(protocol, username, expiry, ip, quota, account)
        if protocol != 'ssh':
            if not held and not engine:
                account['blocks'] = account_blocks(protocol, username)
            elif engine:
                for block in account['blocks']:
                    block['marker'] = f'{MARKERS[protocol]} {username} {expiry}\n'
        account.update(expiry=expiry, access='suspend' if held else 'active', entitlementExpiresAt=request['targetExpiresAt'])
        save(account_path, account)
        if protocol == 'ssh' and engine and local_policy.get('sshLimiterCoverage') in ('openssh22', 'direct-ssh-v1'):
            policy = json.loads(POLICY.read_text())
            ids = policy.setdefault('sshLimiterEntitlements', [])
            require(isinstance(ids, list))
            identity = request['entitlementId']
            policy['sshLimiterEntitlements'] = [value for value in ids if value != identity] + ([identity] if ip > 0 else [])
            save(POLICY, policy)
        if protocol != 'ssh' and engine and local_policy.get('xrayLimiterCoverage') == 'accepted-source-window-v1':
            policy = json.loads(POLICY.read_text())
            ids = policy.setdefault('xrayLimiterEntitlements', [])
            require(isinstance(ids, list))
            identity = request['entitlementId']
            # Keep enrollment on IP0 renewal so an outstanding IP hold can expire.
            policy['xrayLimiterEntitlements'] = list(dict.fromkeys(ids + ([identity] if ip > 0 else [])))
            save(POLICY, policy)
        data = {'username': username, 'expired': expiry, 'ip_limit': str(ip), 'quota': str(quota) + ' GB'}
        return {'status': 'success', 'verified': True, 'providerExpiryDate': expiry,
                'snapshot': account, 'restrictions': sorted(active_reasons(target_restriction)),
                'quotaReset': bool(request.get('resetUsage')), 'quotaPeriodId': account.get('quotaPeriodId'),
                'quotaSwitch': 'quotaSwitch' in request,
                'quotaProgressDays': account.get('quotaProgressDays'),
                'response': {'status': 'success', 'data': data}}

    require(action in ['suspend', 'resume', 'revoke'])
    held_resume = action == 'resume' and bool(active_reasons(target_restriction or restriction))
    if action in ['suspend', 'revoke'] or held_resume:
        require(action == 'revoke' or account['access'] != 'revoke')
        if protocol == 'ssh':
            # Revoke promises a retained identity, not successful deletion or
            # recreation of an identity already missing from the node.
            if action == 'revoke':
                require(observed(protocol, username)['present'])
            if observed(protocol, username)['present']:
                before = shadow_hash(username)
                # Never claim a pre-existing vendor/administrator password lock.
                require(not before.startswith(('!', '*')) or own_ssh_lock)
                account['sshLockFingerprint'] = fingerprint(before if own_ssh_lock else '!' + before)
                save(account_path, account)
                if engine and not own_ssh_lock:
                    vendor_access('lock', account, request.get('reason', 'revoke' if action == 'revoke' else 'admin'), engine)
                else:
                    run(['usermod', '-L', username])
                require(owned_lock(account))
                # Verified session teardown, never a blanket pkill. Attribution
                # comes from the trusted session observer (ps/ss/auth-log/starttime,
                # UID-independent) and each signal is pinned to its process via
                # pidfd; any unverifiable state raises and the bridge reconciles
                # instead of guessing. Zero sessions needs a clean report, not an
                # empty UID scan.
                teardown = getattr(ssh_sessions, 'terminate_ssh_sessions', None)
                if not callable(teardown):
                    # A node whose packaged ssh_sessions predates the verified
                    # teardown cannot close sessions safely; reconcile rather
                    # than skip or guess.
                    raise ValueError('SSH_SESSION_TEARDOWN_UNSUPPORTED')
                teardown(username, root=Path('/'))
        elif observed(protocol, username)['present']:
            account['blocks'] = account_blocks(protocol, username)
            save(account_path, account)
            if engine:
                vendor_access('lock', account, request.get('reason', 'revoke' if action == 'revoke' else 'admin'), engine)
                account['vendorLockOwned'] = True
            else:
                edit_config(protocol, username, 'remove')
        require(protocol == 'ssh' or not observed(protocol, username)['present'])
    elif action == 'resume':
        require(account['access'] != 'revoke' and account['expiry'] > dt.datetime.now(WIB).date().isoformat())
        if protocol == 'ssh':
            if account.get('sshLockFingerprint'):
                require(own_ssh_lock)
                if engine:
                    vendor_access('unlock', account, 'admin', engine)
                else:
                    run(['usermod', '-U', username])
                account.pop('sshLockFingerprint', None)
            restore_ssh(account, account['expiry'])
        elif not observed(protocol, username)['present']:
            if engine and account.get('vendorLockOwned'):
                vendor_access('unlock', account, 'admin', engine)
                account.pop('vendorLockOwned', None)
            else:
                edit_config(protocol, username, 'restore', saved_blocks=account.get('blocks'))
        require(observed(protocol, username)['present'])
    # Revoke shares access disablement, never vendor deletion/DB cleanup. The
    # existing account snapshot is the sole credential/block recovery record;
    # Only a separately authorized expiry cleanup may remove those artifacts.
    account['access'] = ('expired' if 'expiry' in active_reasons(target_restriction or restriction)
                         else 'suspend') if held_resume else ('expired' if action == 'suspend' and request.get('reason') == 'expiry' else action)
    save(account_path, account)
    return {'status': 'success', 'verified': True, 'access': action}


def cpu_ticks(proc):
    try:
        with (proc / 'stat').open() as stream:
            # guest and guest_nice already contribute to user/nice.
            fields = stream.readline().split()
            if not fields or fields[0] != 'cpu':
                return None
            ticks = [int(v) for v in fields[1:9]]
        return sum(ticks), ticks[3] + ticks[4]
    except (OSError, ValueError, IndexError):
        return None


def server_resources(start, proc=Path('/proc')):
    """Aggregate counters only. A missing counter must not fail a health check."""
    result = {}
    end = cpu_ticks(proc)
    if start and end:
        elapsed, idle = end[0] - start[0], end[1] - start[1]
        if elapsed > 0 and 0 <= idle <= elapsed:
            result['cpuPercent'] = round(100 * (elapsed - idle) / elapsed, 1)
    try:
        mem = {k: int(v) * 1024 for k, v, *_ in map(str.split, (proc / 'meminfo').read_text().splitlines())
               if k in ('MemTotal:', 'MemAvailable:')}
        total, available = mem['MemTotal:'], mem['MemAvailable:']
        if total > 0 and 0 <= available <= total:
            result['ram'] = {'used': total - available, 'total': total}
    except (OSError, KeyError, ValueError):
        pass
    try:
        disk = os.statvfs('/')
        if disk.f_blocks and disk.f_frsize:
            result['disk'] = {'used': (disk.f_blocks - disk.f_bfree) * disk.f_frsize,
                              'total': disk.f_blocks * disk.f_frsize}
    except OSError:
        pass
    try:
        net = proc / 'sys/net/netfilter'
        count = int((net / 'nf_conntrack_count').read_text())
        limit = int((net / 'nf_conntrack_max').read_text())
        if count >= 0 and limit > 0:
            result['conntrack'] = {'used': count, 'total': limit}
    except (OSError, ValueError):
        pass
    return result


def read_or_sample_telemetry():
    latest = Path('/var/lib/wiralink-vpn-telemetry/latest.json')
    if latest.is_file():
        try:
            cached = json.loads(latest.read_text())
            if isinstance(cached, dict) and cached.get('version') == 1:
                checked = dt.datetime.fromisoformat(str(cached['checkedAt']).replace('Z', '+00:00'))
                if (dt.datetime.now(dt.timezone.utc) - checked).total_seconds() <= 180:
                    return cached
        except Exception:
            pass
    at = dt.datetime.now(dt.timezone.utc).isoformat()
    for target in ('1.1.1.1', '8.8.8.8'):
        try:
            proc = subprocess.run(
                ['/usr/bin/ping', '-n', '-c', '2', '-W', '2', '-w', '4', target],
                capture_output=True, text=True, timeout=6,
                env={**os.environ, 'LC_ALL': 'C'},
            )
            match = re.search(r'(?:rtt|round-trip).*?=\s*[\d.]+/([\d.]+)/', proc.stdout)
            loss = re.search(r'(\d+(?:\.\d+)?)% packet loss', proc.stdout)
            if match and loss:
                ms, pct = float(match[1]), float(loss[1])
                if 0 <= ms <= 60000 and 0 <= pct < 100:
                    return {'version': 1, 'status': 'ok', 'target': target, 'checkedAt': at,
                            'latencyMs': round(ms, 2), 'packetLossPercent': pct}
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass
    return {'version': 1, 'status': 'unreachable', 'target': '8.8.8.8',
            'checkedAt': at, 'latencyMs': None, 'packetLossPercent': 100}


def connection_domain():
    # Same source as the vendor's account renderer. Never return arbitrary file contents.
    try:
        value = CONFIG.with_name('domain').read_text(encoding='ascii').strip().lower()
    except (OSError, UnicodeError):
        return None
    if (len(value) <= 253 and '.' in value and not value.replace('.', '').isdigit()
            and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in value.split('.'))):
        return value
    return None


def update_registration(paths, request, machine, local):
    from node_identity import validate
    host = request['host']
    require(host in local and request['machineId'] == machine)
    records = []
    for path in paths:
        parent = path.parent.stat()
        require(path.parent.resolve() == path.parent and parent.st_uid == 0 and not parent.st_mode & 0o022)
        info = path.lstat()
        require(path.is_file() and not path.is_symlink() and info.st_nlink == 1 and info.st_uid == 0 and not info.st_mode & 0o022)
        data = json.loads(path.read_text())
        require(data['nodeId'] == request['nodeId'] and data['host'] in (host, request['previousHost']))
        for key in ('machineId', 'installationId'):
            require(data.get(key, request[key]) == request[key])
        records.append(data)
    installation, policy = records[-2:]
    require(policy['mutations'] is True and 'replacementSelection' not in policy)
    require(all(installation[k] == policy[k] == request[k] for k in ('machineId', 'installationId')))
    validate(policy, machine)
    validate(dict(policy, host=host), machine)
    # Policy is the commit point. A retry can finish a partial settings update.
    for path, data in zip(paths, records):
        if data['host'] != host:
            save(path, dict(data, host=host))
        require(json.loads(path.read_text()) == dict(data, host=host))


def revocation_evidence(account, snapshot, result):
    protocol, name, credential = validate_snapshot(account)
    require((protocol, name, credential) == validate_snapshot(snapshot))
    confirmed = result.get('restrictionPhase') == 'confirmed' and 'revoke' in result['restrictions']
    if confirmed and result['access'] == 'locked' and result.get('recovery') == 'complete':
        if protocol == 'ssh' and result['present'] and result['expiry'] == account['expiry'] and owned_lock(account):
            return 'owned_lock'
        if protocol != 'ssh' and not result['present'] and account.get('vendorLockOwned') is True:
            require(len(vendor_lock_row(account)[2]) == 1 and guard(account, CONFIG, allow_locked=True) == 'absent')
            return 'owned_lock'
    if result['access'] == 'locked_unknown' and not result['present'] and protocol != 'ssh' and not account.get('vendorLockOwned'):
        if confirmed:
            require(len(vendor_lock_row(account)[2]) == 1 and guard(account, CONFIG, allow_locked=True) == 'absent')
            return 'external_lock_absent'
    if not result['present'] or result['access'] not in ('normal', 'locked') or result.get('recovery') != 'complete':
        return None
    require(guard(account, CONFIG) == 'present' and result['expiry'] == account['expiry'])
    if protocol == 'ssh':
        require(result['expiry'] > dt.datetime.now(WIB).date().isoformat() and not shadow_hash(name).startswith(('!', '*')))
    else:
        config = json.loads('\n'.join(s for s in CONFIG.read_text().splitlines() if not s.lstrip().startswith(('#', '//'))))
        key = 'password' if protocol == 'trojan' else 'id'
        tags = [i.get('tag') for i in config['inbounds'] if i.get('protocol') == protocol and any(
            c.get('email') == name and c.get(key) == credential for c in i['settings']['clients'])]
        require(0 < len(tags) == len(account['blocks']) == len(set(tags)) <= 12)
        for tag in tags:
            require(isinstance(tag, str) and re.fullmatch(r'[A-Za-z0-9._-]{1,128}', tag))
            output = subprocess.run(['/usr/local/bin/xray','api','inbounduser','--server=127.0.0.1:10000','-tag='+tag,'-email='+name],
                                    capture_output=True, timeout=3, check=True)
            users = json.loads(output.stdout)['users']
            require(len(users) == 1 and users[0]['email'] == name and users[0]['account'][key] == credential)
    return 'open'


def main():
    os.umask(0o077)
    require(os.geteuid() == 0)
    raw = sys.stdin.buffer.read(65537)
    require(len(raw) <= 65536)
    request = json.loads(raw)
    require(request.get('version') == 1)
    if request.get('action') == 'updateRegistration':
        require(set(request) == {'version','action','host','previousHost','nodeId','machineId','installationId'})
        require(POLICY == Path('/root/wiralink-vpn/policy.json') and STATE == POLICY.parent/'state')
        with mutation_lock():
            require(not (STATE/'circuit-breaker.json').exists())
            policy = json.loads(POLICY.read_text())
            verify_vendor_manifest(Path(policy['vendorManifest']))
            addresses = json.loads(subprocess.check_output(['ip','-j','-4','address','show','scope','global'],timeout=5))
            update_registration([Path('/root/integration-settings.json'),Path('/root/wiralink-integration-stage/settings.json'),
                                 POLICY.parent/'installation.json',POLICY],request,Path('/etc/machine-id').read_text().strip(),
                                {a['local'] for i in addresses for a in i.get('addr_info', [])})
            return {'status':'success','version':1,'host':request['host']}
    if request.get('action') == 'account-backup':
        from backup_export import collect
        require(set(request) == {'version', 'action', 'nodeId'} and STATE == POLICY.parent/'state')
        require(json.loads(POLICY.read_bytes())['nodeId'] == request['nodeId'])
        try:
            backup = collect(POLICY.parent, 4, paired=True)
        except ValueError as error:
            if str(error) == 'BACKUP_USAGE_REQUIRED':
                return {'status': 'needs_reconciliation', 'code': 'BACKUP_USAGE_REQUIRED'}
            raise
        require(backup['identity']['nodeId'] == request['nodeId'])
        return backup
    if request.get('action') == 'capabilities':
        return {'status': 'success', 'version': 1, 'extendedNames': True, 'absoluteExpiry': True, 'activationValidity': True, 'quotaPolicyVersion': 2, 'quotaSwitch': True, 'exactUserDelete': True, 'receiptLookup': True, 'credentialStdin': True, 'observation': True, 'recoverySnapshot': True, 'automaticCleanup': False}
    if request.get('action') == 'dispatchPolicy':
        # Read-only readiness evidence; never include credentials or account state.
        with mutation_lock():
            policy = json.loads(POLICY.read_text())
            from node_identity import require_runtime
            machine = Path('/etc/machine-id').read_text().strip()
            host = require_runtime(policy, machine)
            require(policy.get('mutations') is True and not (STATE / 'circuit-breaker.json').exists())
            verify_vendor_manifest(Path(policy['vendorManifest']))
            from xray_loaded_config import legacy_writer_guard
            legacy_writer_guard(STATE)
            actions = [action for action in ('create', 'renew', 'repair', 'revoke', 'suspend', 'resume')
                       if action in policy.get('allowedActions', [])]
            extra = {'connectionDomain': connection_domain(), 'registrationUpdate': True, 'revocationCheck': True, 'extendedNames': True}
            if policy.get('hybrid') and 'cleanup' in policy.get('allowedActions', []):
                extra['expiryCleanup'] = True
                extra['cleanupV2'] = True
            if 'unlock_ip' in policy.get('allowedActions', []):
                extra['unlockIp'] = True
            if 'reconcileQuota' in policy.get('allowedActions', []):
                extra['reconcileQuota'] = True
            if policy.get('quotaCollectorExclusive') is True:
                extra['quotaPolicyVersion'] = 2
            if policy.get('panelRecoveryEnabled') and 'replacementSelection' not in policy:
                from replacement_restore import panel_status, hybrid_unmanaged_only
                extra['panelRecovery'] = panel_status(sys.modules[__name__],policy)
                if extra['panelRecovery'] == 'occupied' and policy.get('hybrid') is True:
                    extra['hybridUnmanagedOnly'] = hybrid_unmanaged_only(STATE, policy)
                extra['panelFenceEvidence'] = True
                if 'panelSelectionHash' in policy:
                    extra['replacementSelectionHash'] = policy['panelSelectionHash']
                    actions.append('replacement-restore')
            if policy.get('replacementRestoreEnabled') is True and 'replacement-restore' in policy.get('allowedActions', []):
                from replacement_batch import verified_selection
                extra['replacementSelectionHash'] = verified_selection(policy, POLICY.parent, STATE)
                actions.append('replacement-restore')
            return {'status': 'success', 'version': 1, 'host': host, 'machineId': machine,
                    'nodeId': policy['nodeId'], 'installationId': policy['installationId'],
                    'actions': actions, **extra}
    if request.get('action') == 'telemetry':
        return read_or_sample_telemetry()
    if request.get('action') == 'health':
        start = cpu_ticks(Path('/proc'))
        since = time.monotonic()
        services = {name: subprocess.run(['systemctl', 'is-active', '--quiet', name], timeout=5).returncode == 0 for name in ['ssh', 'dropbear', 'xray', 'nginx', 'haproxy', 'apisellvpn', 'slowdns']}
        xray = all(services[name] for name in ['xray', 'nginx', 'haproxy'])
        time.sleep(max(0, 0.2 - (time.monotonic() - since)))
        return {'status': 'success', 'version': 1, 'absoluteExpiry': True, 'receiptLookup': True,
                'resources': server_resources(start), 'services': services,
                'protocols': {'ssh': services['ssh'], 'vmess': xray, 'vless': xray, 'trojan': xray}}
    if request.get('action') == 'receipt':
        require(re.fullmatch(r'[A-Za-z0-9_-]{1,100}', request['commandId']))
        path = STATE / ('command-' + request['commandId'] + '.json')
        if not path.exists():
            return {'status': 'unknown'}
        receipt = json.loads(path.read_text())
        if 'expectedSuspend' in request:
            from managed_expiry_enrollment import request_hash
            expected = request['expectedSuspend']
            require(expected['action'] == 'suspend' and expected['protocol'] == 'ssh'
                    and expected['commandId'] == request['commandId'] and receipt['hash'] == request_hash(expected))
        return receipt['result'] if receipt['status'] == 'succeeded' else {'status': 'needs_reconciliation'}
    if request.get('action') in ['observe', 'snapshot']:
        require(request.get('protocol') in MARKERS and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{2,31}', request.get('username', '')))
        require(re.fullmatch(r'[A-Za-z0-9_-]{1,100}', request.get('entitlementId', '')))
        account_path = STATE / ('account-' + request['entitlementId'] + '.json')
        account = json.loads(account_path.read_text()) if account_path.exists() else request.get('snapshot')
        require(account and account['username'] == request['username'] and account['protocol'] == request['protocol'])
        if request['action'] == 'snapshot':
            validate_snapshot(account)
            guard(account, CONFIG, allow_locked=True)
            return {'status': 'success', 'snapshot': account}
        result = observed(request['protocol'], request['username'])
        result.update(status='success', observedAt=dt.datetime.now(dt.timezone.utc).isoformat(), access='normal' if result['present'] else 'missing_remote', reason=None, unlockAt=None, recovery='unverified', restrictions=[])
        try:
            guard(account, CONFIG, allow_locked=(account['protocol'] == 'ssh' and bool(account.get('sshLockFingerprint')) and owned_lock(account)) or bool(account.get('vendorLockOwned')))
            result['recovery'] = 'complete'
        except RecoveryConflict as error:
            result['access'] = 'locked_unknown' if str(error) == 'REMOTE_RESTRICTION_PRESENT' else 'identity_conflict'
            result['reason'] = str(error)
        if result['access'] in ['normal', 'missing_remote'] and account.get('access') in ['suspend', 'expired', 'revoke']:
            result.update(access='locked', reason={'suspend': 'ADMIN_SUSPEND', 'expired': 'ENTITLEMENT_EXPIRED', 'revoke': 'ENTITLEMENT_REVOKED'}[account['access']])
        restriction_path = account_path.with_name('restriction-' + account_path.name)
        if restriction_path.exists():
            restriction = json.loads(restriction_path.read_text())
            result.update(restrictions=sorted(active_reasons(restriction)),
                          restrictionPhase=restriction.get('phase'),
                          restrictionGeneration=restriction.get('generation'))
            if restriction.get('phase') != 'confirmed':
                result.update(access='needs_reconciliation', reason='RESTRICTION_UNCONFIRMED')
            elif restriction['status'] == 'locked' and result['access'] in ['normal', 'missing_remote', 'locked']:
                revoked = terminal(restriction) or account.get('access') == 'revoke'
                result.update(access='locked', reason='ENTITLEMENT_REVOKED' if revoked else {'admin': 'ADMIN_SUSPEND', 'expiry': 'ENTITLEMENT_EXPIRED', 'quota': 'QUOTA_EXHAUSTED', 'ip_limit': 'IP_LIMIT_EXCEEDED'}[restriction['reason']], unlockAt=None if revoked else restriction.get('ipUnlockAt') or restriction.get('unlockAt'))
        if request['protocol'] != 'ssh' and result['access'] == 'normal':
            quota = Path('/etc') / request['protocol'] / request['username']
            usage = Path('/etc/limit') / request['protocol'] / request['username']
            if quota.exists() and usage.exists():
                try:
                    limit, used = int(quota.read_text().strip()), int(usage.read_text().strip())
                    if limit > 0 and used >= limit:
                        result.update(access='quota_exhausted', reason='QUOTA_EXHAUSTED')
                except ValueError:
                    result.update(access='unknown', reason='QUOTA_COUNTER_UNCONFIRMED')
        if request['protocol'] != 'ssh':
            ledger_path = STATE / ('quota-' + request['entitlementId'] + '.json')
            if ledger_path.exists() or account.get('quotaPeriodId'):
                try:
                    from quota_reset import identity
                    from quota_accounting import validate_checkpoint
                    ledger = json.loads(ledger_path.read_text())
                    require(bool(account.get('quotaPeriodId')))
                    validate_checkpoint(ledger, identity=identity(request['entitlementId'], account),
                                        period_id=account['quotaPeriodId'])
                    result.update(usedBytes=ledger['usedBytes'], quotaPeriodId=ledger['periodId'],
                                  quotaCheckpointStatus=ledger['status'],
                                  quotaCheckpoint=ledger)
                except (ValueError, OSError, TypeError, KeyError):
                    result.update(quotaCheckpointStatus='needs_reconciliation')
                from quota_reconciliation import state_fingerprint
                result['quotaStateFingerprint'] = state_fingerprint(ledger_path.read_bytes() if ledger_path.exists() else None)
                if result['access'] == 'normal':
                    try:
                        scan = json.loads((STATE / 'quota-last-run.json').read_text())
                        if any(e.get('entitlementId') == request['entitlementId'] and e.get('reason') != 'QUOTA_STATS_MISSING'
                               for e in scan.get('errors', [])):
                            result['reason'] = 'QUOTA_COUNTER_UNCONFIRMED'
                    except (OSError, ValueError, TypeError, AttributeError):
                        pass
            if 'quotaProgressDays' in account:
                result['quotaProgressDays'] = account['quotaProgressDays']
        policy = json.loads(POLICY.read_text()) if POLICY.exists() else {}
        if policy.get('vendorManifest'):
            try:
                verify_vendor_manifest(Path(policy['vendorManifest']))
            except ValueError:
                result.update(access='needs_reconciliation', reason='VENDOR_VERSION_CHANGED')
        if (STATE / 'circuit-breaker.json').exists():
            result.update(access='needs_reconciliation', reason='NODE_CIRCUIT_BREAKER')
        if not service_ok():
            result['access'] = 'unknown'
            result['reason'] = 'SERVICE_UNHEALTHY'
        if (request['protocol'] == 'ssh' and result['reason'] == 'RESTRICTION_UNCONFIRMED'
                and result['recovery'] == 'complete' and result['present'] and result.get('restrictionPhase') == 'applying'):
            from expired_cleanup import ssh_expiry_hold
            proof = ssh_expiry_hold(sys.modules[__name__], request['entitlementId'], account, restriction)
            if proof:
                result['sshExpiryHold'] = proof
        if (not restriction_path.exists() and account.get('access') == 'active'
                and result['access'] == 'normal' and result['recovery'] == 'complete'):
            result['restrictionConfirmed'] = True
        if request.get('verifyRevocation') is True and result['access'] in ('locked','locked_unknown','normal','missing_remote'):
            try:
                require(account_path.exists() and request.get('snapshot'))
                proof = revocation_evidence(account, request['snapshot'], result)
                if proof:
                    result['revocationEvidence'] = proof
                elif result['access'] != 'locked_unknown':
                    result.update(access='needs_reconciliation', reason='REVOCATION_UNCONFIRMED')
            except (ValueError, OSError, TypeError, KeyError, AttributeError, RecoveryConflict, subprocess.SubprocessError):
                result.update(access='needs_reconciliation', reason='REVOCATION_UNCONFIRMED')
        return result
    require(request.get('protocol') in MARKERS)
    for key in ['commandId', 'entitlementId']:
        require(re.fullmatch(r'[A-Za-z0-9_-]{1,100}', request[key]))
    require(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{2,31}', request['username']))
    # New bridge builds are read-only unless this exact machine is explicitly
    # enrolled. The old production bridge is never updated by lab tooling.
    policy = json.loads(POLICY.read_text()) if POLICY.exists() else {}
    require(policy.get('mutations') is True and policy.get('machineId') == Path('/etc/machine-id').read_text().strip())
    from node_identity import validate
    validate(policy, Path('/etc/machine-id').read_text().strip())
    require(not policy.get('usernamePrefix') or request['username'].startswith(policy['usernamePrefix']))
    if request['action'] == 'checkCleanup':
        # A separate read request can never fall through to a deletion, even on old nodes.
        from expired_cleanup import cleanup
        with mutation_lock():
            require('cleanup' in policy.get('allowedActions', []))
            cleanup(sys.modules[__name__], dict(request, action='cleanup'), verify_only=True)
            return dict(status='success', verified=True, action='checkCleanup', commandId=request['commandId'],
                        entitlementId=request['entitlementId'], nodeId=request['nodeId'], installationId=request['installationId'],
                        restrictionGeneration=request['restrictionGeneration'])
    require(request['action'] in policy.get('allowedActions', []) or (request['action']=='replacement-restore' and 'recovery' in request and policy.get('panelRecoveryEnabled') is True))
    if policy.get('vendorManifest'):
        verify_vendor_manifest(Path(policy['vendorManifest']))
    if request['action'] == 'replacement-restore':
        with mutation_lock():
            from replacement_restore import handle_restore
            request_digest = hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()
            return handle_restore(sys.modules[__name__], request, request_hash=request_digest)
    require('quotaEnrollment' in request or not (STATE / 'circuit-breaker.json').exists())
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    with mutation_lock():
        if request['action'] == 'unlock_ip':
            require('quotaEnrollment' not in request and policy['nodeId'] == request['nodeId'])
        if 'quotaEnrollment' in request:
            import quota_create_enrollment
            return quota_create_enrollment.handle(sys.modules[__name__], request)
        from xray_loaded_config import legacy_writer_guard
        legacy_writer_guard(STATE)
        # A previous holder may have fenced the node while this request waited.
        require(not (STATE / 'circuit-breaker.json').exists())
        if policy.get('vendorManifest'):
            verify_vendor_manifest(Path(policy['vendorManifest']))
        from managed_expiry_enrollment import check_mutation, create as enrolled_create
        if request['action'] == 'cleanup':
            from expired_cleanup import cleanup
            return cleanup(sys.modules[__name__], request)
        managed = check_mutation(policy, STATE, _LOCK_FD, request)
        if 'quotaSwitch' in request:
            require(managed and request['action'] == 'renew')
        if managed and request['action'] == 'create':
            return enrolled_create(
                policy, STATE, _LOCK_FD, request,
                lambda used: execute(request, STATE / ('account-' + request['entitlementId'] + '.json'), used_suffixes=used))
        receipt_path = STATE / ('command-' + request['commandId'] + '.json')
        digest = hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()
        if receipt_path.exists():
            receipt = json.loads(receipt_path.read_text())
            require(receipt['hash'] == digest and receipt['status'] == 'succeeded')
            return receipt['result']
        account_path = STATE / ('account-' + request['entitlementId'] + '.json')
        if request['action'] == 'unlock_ip':
            return unlock_ip(request, account_path, receipt_path, digest)
        # Reject deterministic conflicts before publishing a dispatch marker.
        if 'reapplyRevocation' in request:
            require(request['action'] == 'revoke' and request['reapplyRevocation'] == policy['installationId'] and service_ok())
            account = json.loads(account_path.read_text())
            require(account['username'] == request['username'] and account['protocol'] == request['protocol'])
            restriction = STATE / ('restriction-' + account_path.name)
            require(not restriction.exists() or json.loads(restriction.read_text()).get('phase') == 'confirmed')
            require(request['protocol'] == 'ssh' or vendor_engine()[0])
            state = observed(request['protocol'], request['username'])
            require(revocation_evidence(account, request['snapshot'], dict(state, access='normal', recovery='complete')) == 'open')
        used = preflight(request, account_path)
        if (managed and policy.get('hybrid') and request['action'] == 'suspend'
                and request['protocol'] == 'ssh' and request.get('reason') == 'expiry'):
            from expired_cleanup import completed_local_expiry
            result = completed_local_expiry(sys.modules[__name__], request, account_path)
            if result is not None:
                save(receipt_path, {'hash': digest, 'status': 'succeeded', 'result': result})
                return result
        if request['action'] == 'renew' and request.get('resetUsage') is True and policy.get('hybrid'):
            from hybrid_jobs import checkpoint
            checkpoint()
        save(receipt_path, {'hash': digest, 'status': 'dispatching'})
        result = execute(request, account_path, used_suffixes=used)
        if 'reapplyRevocation' in request:
            after = json.loads(account_path.read_text())
            state = observed(request['protocol'], request['username'])
            require(service_ok() and guard(after, CONFIG, allow_locked=True) == ('present' if request['protocol']=='ssh' else 'absent'))
            proof = revocation_evidence(after, request['snapshot'], dict(result, **state, access='locked', recovery='complete'))
            require(proof == 'owned_lock')
            result['revocationEvidence'] = proof
        save(receipt_path, {'hash': digest, 'status': 'succeeded', 'result': result})
        return result


if __name__ == '__main__':
    try:
        print(json.dumps(main()))
    except Exception:
        # A persisted dispatch marker intentionally blocks uncertain command replay.
        print(json.dumps({'status': 'needs_reconciliation', 'code': 'REMOTE_STATE_UNCONFIRMED'}))
