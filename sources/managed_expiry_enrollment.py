"""Opt-in create enrollment under the bridge's already-held exclusive flock.

No vendor commands, lock acquisition, inventory bootstrap or automatic replay.
The create callback performs existing bridge checks and persists its account. A
durable pending record fences every cooperating mutation until metadata commits.
"""
import copy
import json
import os
from pathlib import Path
import re
import secrets
import stat

import managed_expiry_inventory as inventory
from recovery_guard import validate_snapshot
from activation_validity import confirmed_expiry
from create_guard import vacant_namespace

LOCK = Path('/run/lock/wiralink-vpn.lock')
MAX_RECORD = 4 * 1024 * 1024


def require(ok, code):
    if not ok:
        raise ValueError('MANAGED_ENROLLMENT_' + code)


def enabled(policy):
    value = policy.get('managedExpiryEnabled', False)
    require(type(value) is bool, 'ENABLE_FLAG_INVALID')
    return value


def assert_held_lock(fd):
    """Verify the shared inode and this open description's Linux WRITE flock."""
    require(type(fd) is int and fd >= 0, 'LOCK_REQUIRED')
    own, named = os.fstat(fd), os.stat(LOCK, follow_symlinks=False)
    require(stat.S_ISREG(own.st_mode) and own.st_uid == 0 and not own.st_mode & 0o022
            and stat.S_ISREG(named.st_mode)
            and (own.st_dev, own.st_ino) == (named.st_dev, named.st_ino), 'LOCK_REQUIRED')
    rows = Path('/proc/self/fdinfo/' + str(fd)).read_text().splitlines()
    require(any(len(p) >= 9 and p[2:5] == ['FLOCK', 'ADVISORY', 'WRITE']
                and p[6].rsplit(':', 1)[-1] == str(own.st_ino) and p[7:9] == ['0', 'EOF']
                for p in (row.split() for row in rows) if p and p[0] == 'lock:'), 'LOCK_REQUIRED')


def read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == 0
                and not before.st_mode & 0o022 and before.st_size <= MAX_RECORD, 'FILE_UNSAFE')
        raw = os.read(fd, MAX_RECORD + 1)
        after = os.fstat(fd)
        require(len(raw) == before.st_size and
                (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'FILE_CHANGED')
        return raw
    finally:
        os.close(fd)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path, value):
    """Durable atomic replacement. Pending is published before any vendor work."""
    tmp = path.with_name('.' + path.name + '.' + secrets.token_hex(8))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(inventory.canonical(value))
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(tmp, path)
    sync_directory(path.parent)


def request_hash(request):
    # Match bridge command receipts exactly; canonical inventory encoding differs.
    return inventory.digest(json.dumps(request, sort_keys=True).encode())


def request_identity(request):
    for field in ('commandId', 'entitlementId'):
        require(isinstance(request.get(field), str)
                and re.fullmatch(r'[A-Za-z0-9_-]{1,100}', request[field]), 'REQUEST_INVALID')
    require(request.get('protocol') in inventory.PROTOCOLS, 'REQUEST_INVALID')
    return request['entitlementId'], request['commandId']


def load(state):
    require(state.is_dir() and not state.is_symlink(), 'STATE_REQUIRED')
    raw = read(state / inventory.FILENAME)  # Missing authority is never bootstrapped.
    current = json.loads(raw)
    paths = list(state.glob('account-*.json'))
    require(len(paths) <= inventory.MAX_ACCOUNTS, 'INVENTORY_BOUND')
    accounts = {p.name[len('account-'):-5]: read(p) for p in paths}
    inventory.validate(current, accounts)
    return raw, current, accounts


def check_mutation(policy, state, lock_fd, request):
    """Call inside the lock, before ANY mutation or cached command-success return.

    Stable managed identities may renew/change expiry without inventory rewrites.
    Retired/unknown identities cannot be mutated. Unknown accounts still fence the
    full expiry scan; an explicitly isolated record need not block other customers.
    """
    if not enabled(policy):
        return False
    assert_held_lock(lock_fd)
    require('managedExpiryEntitlements' not in policy, 'LEGACY_ENROLLMENT_PRESENT')
    require(not os.path.lexists(state / inventory.PENDING), 'PENDING')
    _, current, _ = load(state)
    identity, _ = request_identity(request)
    if 'managedExpiryHistorySha256' in policy or os.path.lexists(state / 'managed-expiry-history.json'):
        import managed_expiry_history as history
        scope = history.load(policy, state, current)
        history.check_request(scope, request)
        history.check_commands(scope, state)
    if request.get('action') != 'create':
        entry = current['entries'].get(identity)
        require(entry == {'state': 'managed', 'protocol': request['protocol'],
                          'username': request.get('username')}, 'IDENTITY_NOT_MANAGED')
    return True


def completion_path(state, command):
    return state / ('managed-expiry-completion-' + command + '.json')


def create(policy, state, lock_fd, request, dispatch):
    """Own enabled create's command receipts. dispatch() calls bridge.execute once.

    Disabled mode simply delegates; the bridge keeps its original receipt path.
    The caller must keep lock_fd locked throughout dispatch and commit.
    """
    if not check_mutation(policy, state, lock_fd, request):
        return dispatch()
    require(request.get('action') == 'create', 'REQUEST_INVALID')
    identity, command = request_identity(request)
    before, current, accounts = load(state)
    command_path = state / ('command-' + command + '.json')
    completion = completion_path(state, command)
    # Retry after full completion is a receipt lookup, never a create replay.
    if os.path.lexists(command_path):
        receipt = json.loads(read(command_path))
        require(receipt.get('hash') == request_hash(request) and receipt.get('status') == 'succeeded'
                and os.path.lexists(completion), 'COMMAND_UNCONFIRMED')
        done = json.loads(read(completion))
        entry = current['entries'].get(identity)
        require(done.get('status') == 'completed' and done.get('requestSha256') == request_hash(request)
                and done.get('resultSha256') == inventory.digest(inventory.canonical(receipt.get('result')))
                and entry == done.get('entry') and done.get('entitlementId') == identity, 'COMPLETION_CHANGED')
        return receipt['result']
    require(not os.path.lexists(completion), 'COMPLETION_EXISTS')
    require(identity not in current['entries'] and identity not in accounts, 'IDENTITY_RESERVED')
    inventory.assert_create_namespace(current, request['protocol'], request.get('username'))
    # Complete read-only preflight before publishing the node-wide fence. The
    # dispatch callback repeats these checks inside bridge.execute() only after
    # the pending marker and dispatching receipt exist; a deterministic rejection
    # there would leave that fence blocking every unrelated mutation forever.
    require(len(current['entries']) < inventory.MAX_ACCOUNTS and len(accounts) < inventory.MAX_ACCOUNTS, 'INVENTORY_BOUND')
    vacant_namespace(request['protocol'], request['username'])
    intent = {'version': 1, 'phase': 'dispatching', 'commandId': command, 'entitlementId': identity,
              'protocol': request['protocol'], 'requestedUsername': request['username'],
              'requestSha256': request_hash(request), 'beforeSha256': inventory.digest(before),
              'beforeGeneration': current['generation'],
              'historySha256': policy.get('managedExpiryHistorySha256')}
    write(state / inventory.PENDING, intent)
    write(command_path, {'hash': request_hash(request), 'status': 'dispatching'})
    result = dispatch()
    assert_held_lock(lock_fd)
    require(json.loads(read(state / inventory.PENDING)) == intent, 'PENDING_CHANGED')
    account_raw = read(state / ('account-' + identity + '.json'))
    account = json.loads(account_raw)
    protocol, username, _secret = validate_snapshot(account)
    require(isinstance(result, dict) and result.get('status') == 'success' and result.get('verified') is True
            and result.get('snapshot') == account, 'CREATE_UNCONFIRMED')
    require(protocol == request['protocol'] and re.fullmatch(
        re.escape(request['username'] + inventory.SUFFIX[protocol]) + r'\d{3}', username), 'IDENTITY_CHANGED')
    require(account.get('entitlementExpiresAt') == confirmed_expiry(request, result)
            and isinstance(account.get('entitlementExpiresAt'), str), 'EXPIRY_CHANGED')
    if 'managedExpiryHistorySha256' in policy:
        # Scope was verified before pending publication; pin it again without
        # treating this create's own pending marker as a completed transaction.
        import managed_expiry_history as history
        scope_raw = read(state / history.FILENAME)
        require(inventory.digest(scope_raw) == policy[history.POLICY_KEY], 'HISTORY_CHANGED')
        scope = json.loads(scope_raw)
        history.assert_name(scope, protocol, username)
        history.assert_credential(scope, account)
    after = copy.deepcopy(current)
    after['generation'] += 1
    after['entries'][identity] = {'state': 'managed', 'protocol': protocol, 'username': username}
    accounts[identity] = account_raw
    inventory.validate(after, accounts)
    intent.update(phase='verified', accountSha256=inventory.digest(account_raw), after=after,
                  afterSha256=inventory.digest(inventory.canonical(after)), result=result)
    write(state / inventory.PENDING, intent)
    return _finish(state, lock_fd, request, intent, policy)


def _finish(state, lock_fd, request, intent, policy):
    """Commit only metadata for an already verified result. Never invoke vendor."""
    assert_held_lock(lock_fd)
    require(json.loads(read(state / inventory.PENDING)) == intent and intent.get('phase') == 'verified'
            and intent.get('requestSha256') == request_hash(request), 'PENDING_CHANGED')
    identity, command = request_identity(request)
    require(intent.get('entitlementId') == identity and intent.get('commandId') == command, 'PENDING_CHANGED')
    account_raw = read(state / ('account-' + identity + '.json'))
    require(inventory.digest(account_raw) == intent['accountSha256']
            and json.loads(account_raw) == intent['result'].get('snapshot'), 'ACCOUNT_CHANGED')
    after = intent['after']
    require(inventory.digest(inventory.canonical(after)) == intent['afterSha256']
            and after['generation'] == intent['beforeGeneration'] + 1, 'CAS_CHANGED')
    # Includes the new account even when inventory publication was interrupted.
    accounts = {p.name[len('account-'):-5]: read(p) for p in state.glob('account-*.json')}
    inventory.validate(after, accounts)
    require(intent.get('historySha256') == policy.get('managedExpiryHistorySha256'), 'HISTORY_CHANGED')
    if 'managedExpiryHistorySha256' in policy or os.path.lexists(state / 'managed-expiry-history.json'):
        import managed_expiry_history as history
        scope = history.load(policy, state, after, pending=intent)
        history.check_request(scope, request)
        # Only this verified create's exact dispatching receipt may remain
        # uncertain while its metadata is committed. All other new work fences.
        own = inventory.canonical({'hash': intent['requestSha256'], 'status': 'dispatching'})
        history.check_commands(scope, state, {'command-' + command + '.json': inventory.digest(own)})
    raw = read(state / inventory.FILENAME)
    already_published = inventory.digest(raw) == intent['afterSha256']
    require(already_published or (inventory.digest(raw) == intent['beforeSha256']
            and json.loads(raw)['generation'] == intent['beforeGeneration']), 'CAS_CHANGED')
    command_path = state / ('command-' + command + '.json')
    receipt = json.loads(read(command_path))
    succeeded = {'hash': intent['requestSha256'], 'status': 'succeeded', 'result': intent['result']}
    require(receipt == {'hash': intent['requestSha256'], 'status': 'dispatching'} or receipt == succeeded,
            'COMMAND_UNCONFIRMED')
    done = {'version': 1, 'status': 'completed', 'entitlementId': identity, 'commandId': command,
            'requestSha256': intent['requestSha256'], 'beforeSha256': intent['beforeSha256'],
            'beforeGeneration': intent['beforeGeneration'], 'afterSha256': intent['afterSha256'],
            'afterGeneration': after['generation'], 'accountSha256': intent['accountSha256'],
            'entry': after['entries'][identity], 'resultSha256': inventory.digest(inventory.canonical(intent['result']))}
    completed = completion_path(state, command)
    if os.path.lexists(completed):
        require(json.loads(read(completed)) == done, 'COMPLETION_CHANGED')
    if not already_published:
        write(state / inventory.FILENAME, after)
    write(completed, done)
    write(command_path, succeeded)
    assert_held_lock(lock_fd)
    (state / inventory.PENDING).unlink()
    sync_directory(state)
    return intent['result']


def recover_create(policy, state, lock_fd, request, verify):
    """Explicit commit recovery with fresh read-only identity/service verification.

    verify(request, snapshot) must return exactly True after the same live checks
    as create (identity, credentials, expiry, limits, readiness). Dispatching-only
    intent is ambiguous and cannot be completed here, even if an account exists.
    """
    require(enabled(policy), 'DISABLED')
    assert_held_lock(lock_fd)
    intent = json.loads(read(state / inventory.PENDING))
    require(intent.get('phase') == 'verified' and request.get('action') == 'create'
            and intent.get('requestSha256') == request_hash(request), 'RECOVERY_UNCONFIRMED')
    # Give the verifier a copy; it must not alter persisted evidence.
    require(verify(copy.deepcopy(request), copy.deepcopy(intent['result']['snapshot'])) is True, 'RECOVERY_UNCONFIRMED')
    return _finish(state, lock_fd, request, intent, policy)
