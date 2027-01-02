"""Pinned xp exclusion + retained managed expiry; called with dispatcher flock held.

No standalone entrypoint, vendor invocation, automatic enrollment or lock acquisition.
Missing enrollment/snapshots fence xp rather than classifying an unknown as unmanaged.
"""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

import managed_expiry_inventory as inventory
from node_identity import require_runtime

XP_SHA256 = '2d276e2d6234314eed4793ae732ee0a4390451bc518a58f9c55b945d16631b7f'
NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{2,31}')
IDENTITY = re.compile(r'[A-Za-z0-9_-]{1,100}')
PROTOCOLS = ('ssh', 'vmess', 'vless', 'trojan')
XRAY_LOOP = 'for user in "${data[@]}"; do'
SSH_NAME = '    username=$(echo "$tuserval" | cut -f1 -d: | tr -d \' \')'


def require(value, reason):
    if not value:
        raise ValueError('MANAGED_EXPIRY_' + reason)


def legacy_source(source, names):
    """Insert exact shell cases only; all unmanaged vendor statements are retained."""
    require(hashlib.sha256(source).hexdigest() == XP_SHA256, 'VENDOR_VERSION_CHANGED')
    require(all(isinstance(n, str) and NAME.fullmatch(n) for n in names), 'NAME_INVALID')
    text = source.decode('utf-8')
    require(text.count(XRAY_LOOP) == 3 and text.count(SSH_NAME) == 1, 'VENDOR_LAYOUT_CHANGED')
    if not names:
        return text
    # Names are shell-literal alphanumeric/underscore patterns, never prefixes.
    patterns = '|'.join(sorted(set(names)))
    text = text.replace(XRAY_LOOP, XRAY_LOOP + '\n    case "$user" in ' + patterns + ') continue ;; esac')
    return text.replace(SSH_NAME, SSH_NAME + '\n    case "$username" in ' + patterns + ') continue ;; esac')


def instant(value):
    require(isinstance(value, str), 'EXPIRY_INVALID')
    result = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
    require(result.tzinfo is not None, 'EXPIRY_INVALID')
    return result


def read_record(path):
    require(path.is_file() and not path.is_symlink(), 'SNAPSHOT_REQUIRED')
    return path.read_bytes()


def enrolled(policy, state):
    """One authoritative file; unknown records and interrupted enrollment fence xp.

    The old policy map is deliberately not a fallback or a second authority.
    Deployment must migrate it under the same lock as create and expiry.
    """
    require(state.is_dir(), 'STATE_REQUIRED')
    require('managedExpiryEntitlements' not in policy, 'LEGACY_ENROLLMENT_PRESENT')
    require(not os.path.lexists(state / inventory.PENDING), 'PENDING_INVENTORY')
    current = json.loads(read_record(state / inventory.FILENAME))
    paths = {p.name: p for p in state.glob('account-*.json')}
    require(len(paths) <= inventory.MAX_ACCOUNTS, 'INVENTORY_BOUND')
    accounts = {name[len('account-'):-5]: read_record(path) for name, path in paths.items()}
    checked = inventory.validate(current, accounts)
    history = None
    if 'managedExpiryHistorySha256' in policy or os.path.lexists(state / 'managed-expiry-history.json'):
        import managed_expiry_history
        history = managed_expiry_history.load(policy, state, current)
    require(history is not None or not checked['retained'], 'RETAINED_UNKNOWN')
    fixtures = {entry['tombstone']['fixturePath']: read_record(state / entry['tombstone']['fixturePath'])
                for entry in current['entries'].values() if entry['state'] == 'retired_fixture'}
    retired = inventory.retired_snapshots(current, accounts, fixtures)
    retained_records = {}
    if history is not None:
        retained_records.update({n: h for n, h in history['records'].items() if n.startswith('command-')})
    for identity in checked['retired']:
        for name, expected in current['entries'][identity]['tombstone'].get('retainedRecords', {}).items():
            require(inventory.digest(read_record(state / name)) == expected, 'RETIRED_RECORD_CHANGED')
            require(name not in retained_records or retained_records[name] == expected, 'RETIRED_RECORD_CHANGED')
            retained_records[name] = expected
    managed = [(identity, paths['account-' + identity + '.json'], json.loads(accounts[identity]))
               for identity in checked['managed']]
    return managed, retired, checked['reservedNames'], retained_records


def verify_retired_absence(account, config, root=Path('/')):
    """Fresh read-only absence + reuse checks; a tombstone is never enough.

    root is a synthetic filesystem seam for offline tests. Production uses /.
    No fixture cleanup, NSS edits, account deletion or evidence repair occurs here.
    """
    from recovery_guard import guard, validate_snapshot
    protocol, username, secret = validate_snapshot(account)
    require(guard(account, config, root=root) == 'absent', 'RETIRED_IDENTITY_PRESENT')
    token = re.compile(r'(?<![A-Za-z0-9_.-])' + re.escape(username) + r'(?![A-Za-z0-9_.-])')
    require(not token.search(read_record(config).decode()), 'RETIRED_IDENTITY_PRESENT')
    for database in ('passwd', 'shadow', 'group'):
        text = read_record(root / 'etc' / database).decode()
        require(not any(line.split(':')[0] == username for line in text.splitlines()), 'RETIRED_IDENTITY_PRESENT')
    if root == Path('/'):
        for database in ('passwd', 'group'):
            lookup = subprocess.run(['getent', database, username], capture_output=True, timeout=10)
            require(lookup.returncode == 2, 'RETIRED_NSS_UNCONFIRMED')
    for rel in ['etc/xray/.userall.db', 'etc/xray/.lock.db'] + [f'etc/{p}/.{p}.db' for p in PROTOCOLS]:
        path = root / rel
        if os.path.lexists(path):
            text = read_record(path).decode()
            require(not token.search(text), 'RETIRED_IDENTITY_PRESENT')
            if protocol != 'ssh':
                require(not any(secret in row.split() for row in text.splitlines()), 'RETIRED_CREDENTIAL_REUSED')
    for other in PROTOCOLS:
        for rel in (f'etc/{other}/{username}', f'etc/limit/{other}/{username}',
                    f'etc/kyt/limit/{other}/ip/{username}', f'etc/kyt/{other}/ip/{username}',
                    f'var/www/html/{other}-{username}.txt'):
            require(not os.path.lexists(root / rel), 'RETIRED_ARTIFACT_PRESENT')


def validate_vendor_names(config, shadow, managed):
    # The pinned shell uses unescaped names in sed/grep and SSH DB deletion uses
    # a prefix. Refuse collateral deletion rather than changing unmanaged behavior.
    for line in config.read_text().splitlines():
        fields = line.split()
        if fields and fields[0] in ('###', '#&', '#!'):
            require(len(fields) == 3 and re.fullmatch(r'[A-Za-z0-9_]{3,32}', fields[1]), 'VENDOR_NAME_UNSAFE')
    for line in shadow.read_text().splitlines():
        fields = line.split(':')
        require(len(fields) == 9, 'SHADOW_INVALID')
        if fields[7]:
            name = fields[0]
            require(re.fullmatch(r'[A-Za-z0-9_]+', name) and fields[7].isdigit(), 'VENDOR_NAME_UNSAFE')
            require(name in managed or not any(n.startswith(name) for n in managed), 'VENDOR_PREFIX_COLLISION')


def confirmed_suspension(result):
    """Accept additive bridge metadata while retaining the access confirmation."""
    if not (isinstance(result, dict) and result.get('status') == 'success'
            and result.get('verified') is True and result.get('access') == 'suspend'):
        return False
    if 'restrictions' in result or 'restrictionPhase' in result:
        reasons = result.get('restrictions')
        return (result.get('restrictionPhase') == 'confirmed' and isinstance(reasons, list)
                and all(isinstance(reason, str) for reason in reasons)
                and 'expiry' in reasons and set(reasons) <= {'admin', 'expiry', 'quota', 'ip_limit'})
    return True  # Historical minimal receipts still require current state checks.


def expiry_command_id(identity, account):
    fields = [identity, account['protocol'], account['username'], account['expiry'], account['entitlementExpiresAt']]
    return 'expiry-' + hashlib.sha256(json.dumps(fields).encode()).hexdigest()


def prepare(source, policy, state, config, shadow, machine_id, now, bridge):
    """Validate entire inventory first; returns script + exact suspension plan."""
    require_runtime(policy, machine_id)
    require(policy.get('mutations') is True and 'suspend' in policy.get('allowedActions', []), 'POLICY_REQUIRED')
    require(now.tzinfo is not None, 'CLOCK_INVALID')
    require(not os.path.lexists(state / 'circuit-breaker.json'), 'NODE_FENCED')
    accounts, retired, names, retained_records = enrolled(policy, state)
    pending = set()
    for receipt in state.glob('command-*.json'):
        raw = read_record(receipt)
        if json.loads(raw).get('status') != 'succeeded' and inventory.digest(raw) != retained_records.get(receipt.name):
            pending.add(receipt.name[len('command-'):-5])
    isolated = set()
    if pending:
        require(policy.get('hybrid') is True, 'PENDING_COMMAND')
        from expired_cleanup import isolated_ssh_locks
        isolated = {eid for _, _, _, eid in isolated_ssh_locks(bridge, pending).values()}
    filtered = legacy_source(source, names)
    unmanaged_mode = policy.get('managedExpiryUnmanagedMode', 'retain')
    require(unmanaged_mode in ('retain', 'vendor'), 'UNMANAGED_POLICY_INVALID')
    if unmanaged_mode == 'vendor':
        validate_vendor_names(config, shadow, set(names))
    else:
        # Retention is the default even for names outside the panel inventory.
        # Running the destructive original vendor expiry requires explicit scope.
        filtered = ': # managed expiry complete; unmanaged accounts retained\n'
    for snapshot in retired.values():
        verify_retired_absence(snapshot, config)
    plan = []
    for identity, path, account in accounts:
        if identity in isolated:
            continue
        protocol, username, _secret = bridge.validate_snapshot(account)
        require(account.get('access') in ('active', 'resume', 'suspend', 'expired', 'revoke'), 'ACCESS_INVALID')
        expiry = instant(account.get('entitlementExpiresAt'))
        require(isinstance(account.get('expiry'), str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}', account['expiry']), 'EXPIRY_INVALID')
        provider = dt.datetime.combine(dt.date.fromisoformat(account['expiry']), dt.time(),
                                       dt.timezone.utc if protocol == 'ssh' else dt.timezone(dt.timedelta(hours=7)))
        deadline = min(expiry, provider)
        restriction_path = path.with_name('restriction-' + path.name)
        restriction = json.loads(restriction_path.read_text()) if restriction_path.exists() else None
        if restriction:
            require(restriction.get('phase') == 'confirmed' and restriction.get('status') in ('locked', 'unlocked'), 'RESTRICTION_UNCONFIRMED')
        presence = bridge.guard(account, config, allow_locked=True)
        observed = bridge.observed(protocol, username)
        require(observed.get('present') == (presence == 'present'), 'OBSERVATION_CHANGED')
        if presence == 'present':
            require(observed.get('expiry') == account['expiry'], 'PROVIDER_EXPIRY_CHANGED')
        locked = bool(restriction and restriction['status'] == 'locked')
        require((account['access'] in ('suspend', 'expired', 'revoke')) == locked, 'ACCESS_RECORD_CHANGED')
        if protocol == 'ssh':
            require(presence == 'present', 'SSH_ACCOUNT_MISSING')
            owned = bridge.owned_lock(account)
            require(owned if locked else not bridge.shadow_hash(username).startswith(('!', '*')), 'SSH_LOCK_UNCONFIRMED')
        else:
            require((presence == 'absent') == locked, 'XRAY_ACCESS_UNCONFIRMED')
        terminal = account['access'] == 'revoke' or bridge.terminal(restriction)
        if terminal:
            require(locked and account['access'] == 'revoke' and bridge.terminal(restriction), 'TERMINAL_UNCONFIRMED')
            continue
        if now < deadline:
            continue
        # Deterministic per sale expiry: an ambiguous attempt is never replayed.
        request = {'version': 1, 'action': 'suspend', 'reason': 'expiry', 'commandId': expiry_command_id(identity, account),
                   'entitlementId': identity, 'protocol': protocol, 'username': username}
        digest = hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()
        receipt = state / ('command-' + request['commandId'] + '.json')
        if receipt.exists():
            previous = json.loads(receipt.read_text())
            require(previous.get('hash') == digest and previous.get('status') == 'succeeded'
                    and confirmed_suspension(previous.get('result'))
                    and locked and restriction.get('reason') == 'expiry', 'RECEIPT_UNCONFIRMED')
            continue
        if locked and restriction.get('reason') == 'expiry':
            continue  # Existing expiry may also carry admin/quota reasons.
        plan.append((path, account, restriction, receipt, request, digest))
    return filtered, plan


def enforce(plan, bridge):
    for path, account, restriction, receipt, request, digest in plan:
        require(json.loads(path.read_text()) == account and not receipt.exists(), 'PLAN_CHANGED')
        restriction_path = path.with_name('restriction-' + path.name)
        current = json.loads(restriction_path.read_text()) if restriction_path.exists() else None
        require(current == restriction, 'PLAN_CHANGED')
        bridge.save(receipt, {'hash': digest, 'status': 'dispatching'})
        try:
            result = bridge.execute(request, path)  # already locked: do not call bridge.main().
        except ValueError as error:
            # A session check may fail after login is locked. Verify that exact
            # transition before proceeding; the pending receipt stays unresolved.
            if account['protocol'] != 'ssh' or not re.fullmatch('SSH_[A-Z_]+_UNCONFIRMED', str(error)):
                raise
            from expired_cleanup import isolated_ssh_locks
            isolated_ssh_locks(bridge, {request['commandId']})
            continue
        require(confirmed_suspension(result), 'SUSPENSION_UNCONFIRMED')
        after = json.loads(path.read_text())
        require(all(after.get(k) == account.get(k) for k in ('username', 'protocol', 'data', 'expiry', 'entitlementExpiresAt')), 'RETENTION_UNCONFIRMED')
        confirmed = json.loads(restriction_path.read_text())
        require(confirmed.get('phase') == 'confirmed' and confirmed.get('status') == 'locked'
                and confirmed.get('reason') == 'expiry', 'SUSPENSION_UNCONFIRMED')
        if restriction and restriction.get('status') == 'locked':
            prior = set(restriction.get('reasons', [restriction['reason']]))
            require(prior <= set(confirmed.get('reasons', [confirmed['reason']])), 'RESTRICTION_REASON_LOST')
        if 'restrictions' in result:
            require(set(result['restrictions']) == set(confirmed.get('reasons', [confirmed['reason']])),
                    'SUSPENSION_UNCONFIRMED')
        require(bridge.owned_lock(after) if account['protocol'] == 'ssh'
                else not bridge.observed(account['protocol'], account['username'])['present'], 'ACCESS_UNCONFIRMED')
        bridge.save(receipt, {'hash': digest, 'status': 'succeeded', 'result': result})


def dispatch_source(source, root, fd):
    """Production boundary: caller holds inode-verified flock for entire bash exec."""
    import bridge
    from vendor_guard import verify_vendor_manifest
    from xray_loaded_config import legacy_writer_guard
    own, wanted = os.fstat(fd), os.stat('/run/lock/wiralink-vpn.lock')
    require((own.st_dev, own.st_ino) == (wanted.st_dev, wanted.st_ino), 'LOCK_REQUIRED')
    bridge.STATE, bridge.POLICY = root / 'state', root / 'policy.json'
    bridge._LOCK_FD = fd
    legacy_writer_guard(bridge.STATE)
    policy = json.loads(bridge.POLICY.read_text())
    verify_vendor_manifest(Path(policy['vendorManifest']))
    script, plan = prepare(source, policy, bridge.STATE, bridge.CONFIG, Path('/etc/shadow'),
                           Path('/etc/machine-id').read_text().strip(), dt.datetime.now(dt.timezone.utc), bridge)
    enforce(plan, bridge)
    # Verify resulting identities/access before handing control to destructive
    # unmanaged code; this read-only pass must produce no unfulfilled transitions.
    _verified_script, remaining = prepare(source, policy, bridge.STATE, bridge.CONFIG, Path('/etc/shadow'),
                                         Path('/etc/machine-id').read_text().strip(), dt.datetime.now(dt.timezone.utc), bridge)
    require(not remaining, 'EXPIRY_BOUNDARY_CHANGED')
    return script
