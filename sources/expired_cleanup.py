"""Finalize proven SSH locks and remove expired panel identities under the writer lock."""
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess

import fresh_release as fs
import hybrid_accounts as vendor
import managed_expiry_enrollment as enrollment
import managed_expiry_inventory as inventory
from managed_expiry import expiry_command_id, instant, verify_retired_absence
from node_identity import require_runtime
from restriction_state import active_reasons, restrict, terminal
from ssh_sessions import require_no_sessions


def require(ok):
    if not ok:
        raise ValueError('EXPIRY_PROOF_REQUIRED')


def read(path):
    return json.loads(enrollment.read(path), object_pairs_hook=fs.unique)


def policy_for(bridge):
    enrollment.assert_held_lock(bridge._LOCK_FD)
    policy = read(bridge.POLICY)
    require_runtime(policy, Path('/etc/machine-id').read_text().strip())
    require(policy['mutations'] is True and policy.get('hybrid') is True and
            not any(k in policy for k in ('replacementSelection', 'panelSelectionHash', 'managedExpiryHistorySha256'))
            and not os.path.lexists(bridge.STATE / 'circuit-breaker.json'))
    bridge.verify_vendor_manifest(Path(policy['vendorManifest']))
    from xray_loaded_config import legacy_writer_guard
    legacy_writer_guard(bridge.STATE)
    return policy


def verify_ssh_login_lock(bridge, account):
    name = account['username']
    require(account['protocol'] == 'ssh' and bridge.owned_lock(account) and
            bridge.guard(account, bridge.CONFIG, allow_locked=True) == 'present' and
            bridge.observed('ssh', name) == {'present': True, 'expiry': account['expiry']})
    users = [line.split(':') for line in fs.read(Path('/etc/passwd')).decode().splitlines()]
    user, = [u for u in users if u[0] == name]
    require(1000 <= int(user[2]) < 65534 and sum(u[2] == user[2] for u in users) == 1 and
            user[5:] == ['/home/' + name, '/bin/false'] and not os.path.lexists(user[5]))


def locked_ssh(bridge, account):
    verify_ssh_login_lock(bridge, account)
    require_no_sessions(account['username'])
    require(bridge.owned_lock(account))


def completed_local_expiry(bridge, request, path):
    """Panel arrived after local SSH expiry. Recheck the result under the same writer lock."""
    restriction = path.with_name('restriction-' + path.name)
    if not restriction.exists():
        return None
    lock = read(restriction)
    if lock.get('reason') != 'expiry' or not str(lock.get('commandId')).startswith('expiry-'):
        return None
    account = read(path)
    command = expiry_command_id(request['entitlementId'], account)
    require(lock['commandId'] == command and lock['transition'] == 'suspend' and lock['phase'] == 'confirmed'
            and lock['generation'] and active_reasons(lock) == {'expiry'} and account['access'] == 'expired'
            and account['username'] == request['username'] and instant(lock['expiresAt']) == instant(account['entitlementExpiresAt'])
            and instant(lock['expiresAt']) <= dt.datetime.now(dt.timezone.utc))
    receipt = read(bridge.STATE / ('command-' + command + '.json'))
    require(receipt['status'] == 'succeeded' and receipt['hash'] == enrollment.request_hash(dict(request, commandId=command)))
    result = receipt['result']
    require(result['status'] == 'success' and result['verified'] is True and result['access'] == 'suspend'
            and result['restrictionPhase'] == 'confirmed' and result['restrictions'] == ['expiry'])
    locked_ssh(bridge, account)
    return result


def pending_ssh(bridge, eid, command, following_revoke=False):
    policy = policy_for(bridge)
    state = bridge.STATE
    require(all(re.fullmatch(r'[A-Za-z0-9_-]{1,100}', v) for v in (eid, command)))
    path = state / ('account-' + eid + '.json')
    restriction = state / ('restriction-' + path.name)
    receipt = state / ('command-' + command + '.json')
    account, lock, pending = read(path), read(restriction), read(receipt)
    now = dt.datetime.now(dt.timezone.utc)
    expiry = instant(account['entitlementExpiresAt'])
    require(lock['generation'] and lock['status'] == 'locked' and instant(lock['expiresAt']) == expiry)
    if following_revoke:
        # Owner-reviewed legacy pair: the preceding expiry must already be proven.
        prior = read(state / ('command-' + lock['commandId'] + '.json'))
        require(account['access'] == 'expired' and lock['phase'] == 'confirmed' and active_reasons(lock) == {'expiry'}
                and prior['status'] == 'succeeded' and prior['result']['access'] == 'suspend'
                and prior['result']['verified'] is True and expiry <= now)
        lock = dict(restrict(lock, 'revoke', now, expiry), transition='revoke', commandId=command)
    else:
        require(lock['commandId'] == command and lock['phase'] in ('applying', 'confirmed'))
    action = lock['transition']
    reason = lock['reason'] if action == 'suspend' else 'admin'
    if command.startswith('expiry-'):
        require(reason == 'expiry' and command == expiry_command_id(eid, account))
    require((action == 'suspend' and active_reasons(lock) == {reason} and not terminal(lock)
             and ((reason == 'expiry' and expiry <= now) or reason == 'admin'))
            or (action == 'revoke' and active_reasons(lock) in ({'revoke'}, {'expiry', 'revoke'}) and terminal(lock)))
    req = dict(version=1, action=action, commandId=command, entitlementId=eid, username=account['username'],
               protocol='ssh', reason=reason)
    require(action in policy['allowedActions'] and enrollment.check_mutation(policy, state, bridge._LOCK_FD, req))
    require(pending['status'] == 'dispatching' and pending['hash'] == enrollment.request_hash(req))
    return policy, account, lock, pending


def isolated_ssh_locks(bridge, pending):
    """Only verified SSH suspends may be skipped. Unknown writes still fence the node."""
    isolated = {}
    for path in bridge.STATE.glob('restriction-account-*.json'):
        lock = read(path)
        command = lock.get('commandId')
        if command not in pending:
            continue
        eid = path.name[len('restriction-account-'):-5]
        policy, account, current, _ = pending_ssh(bridge, eid, command)
        require(current == lock and lock['phase'] == 'applying' and lock['transition'] == 'suspend'
                and account['access'] in ('active', 'resume') and command not in isolated)
        verify_ssh_login_lock(bridge, account)
        isolated[command] = policy, account, lock, eid
    require(isolated.keys() == pending)
    return isolated


def ssh_expiry_hold(bridge, eid, observed, restriction):
    """Only the SSH login lock is proven. Session closure and final receipt remain unresolved."""
    try:
        with bridge.mutation_lock(blocking=False):
            command = restriction['commandId']
            pending = {p.name[8:-5] for p in bridge.STATE.glob('command-*.json') if read(p)['status'] != 'succeeded'}
            policy, account, lock, identity = isolated_ssh_locks(bridge, pending)[command]
            require(account == observed and lock == restriction and identity == eid)
            return dict(nodeId=policy['nodeId'], installationId=policy['installationId'], entitlementId=eid,
                        generation=lock['generation'], commandId=command, expiresAt=account['entitlementExpiresAt'])
    except (ValueError, OSError, KeyError, TypeError):
        return None


def confirm_ssh(bridge, eid, command, *, following_revoke=False, verify_only=False):
    """Read postconditions only. Never relock, terminate a process or replay a command."""
    _, account, lock, pending = pending_ssh(bridge, eid, command, following_revoke)
    path = bridge.STATE / ('account-' + eid + '.json')
    restriction = bridge.STATE / ('restriction-' + path.name)
    receipt = bridge.STATE / ('command-' + command + '.json')
    action = lock['transition']
    locked_ssh(bridge, account)
    if verify_only:
        return
    account['access'] = 'expired' if action == 'suspend' and lock['reason'] == 'expiry' else action
    lock.update(phase='confirmed', confirmedAt=dt.datetime.now(dt.timezone.utc).isoformat())
    bridge.save(path, account)
    bridge.save(restriction, lock)
    require(read(path) == account and read(restriction) == lock and bridge.owned_lock(account))
    result = dict(status='success', verified=True, access=action, restrictionPhase='confirmed',
                  restrictions=sorted(active_reasons(lock)))
    bridge.save(receipt, dict(hash=pending['hash'], status='succeeded', result=result))
    return result


def eligible(req, account, lock, now):
    deadline = instant(req['expiresAt'])
    actual = instant(account['entitlementExpiresAt'])
    mode = req.get('cleanupMode')
    require(mode in (None, 'revoked', 'expired') and (deadline <= now or mode == 'revoked'))
    require(req['restrictionGeneration'] == lock['generation'] and lock['generation']
            and lock['phase'] == 'confirmed' and lock['status'] == 'locked' and instant(lock['expiresAt']) == actual)
    reasons = active_reasons(lock)
    if terminal(lock):
        require(mode != 'expired' and account['access'] == 'revoke' and lock['reason'] == 'revoke' and 'revoke' in reasons)
        require(mode == 'revoked' or reasons <= {'revoke','expiry'})
    else:
        require(mode != 'revoked' and account['access'] == 'expired' and lock['reason'] == 'expiry' and 'expiry' in reasons)
        require(reasons <= ({'expiry','quota','ip_limit'} if mode == 'expired' else {'expiry'}))
    if req['category'] == 'trial':
        start = instant(account['activatedAt'])
        require(terminal(lock) and start < deadline <= actual and actual == start + dt.timedelta(days=1))
    else:
        require(deadline == actual and (req['category'] == 'free' or
                (req['category'] == 'paid' and (mode == 'revoked' or now > actual + dt.timedelta(days=30)))))


def cleanup(bridge, req, *, verify_only=False):
    policy = policy_for(bridge)
    state = bridge.STATE
    eid, command = enrollment.request_identity(req)
    require(set(req) - {'cleanupMode'} == {'version','action','commandId','entitlementId','protocol','username','category',
                         'nodeId','installationId','restrictionGeneration','expiresAt'} and
            req['action'] == 'cleanup' and req['version'] == 1 and req['nodeId'] == policy['nodeId'] and
            req['installationId'] == policy['installationId'] and 'revoke' in policy['allowedActions'] and
            (verify_only or 'cleanup' in policy['allowedActions']))
    receipt = state / ('command-' + command + '.json')
    digest = enrollment.request_hash(req)
    if os.path.lexists(receipt):
        previous = read(receipt)
        require(not verify_only and previous['hash'] == digest and previous['status'] == 'succeeded')
        return previous['result']
    require(enrollment.check_mutation(policy, state, bridge._LOCK_FD, req))
    require(all(read(p)['status'] == 'succeeded' for p in state.glob('command-*.json')))
    _, current, accounts = enrollment.load(state)
    path = state / ('account-' + eid + '.json')
    restriction = state / ('restriction-' + path.name)
    account, lock = read(path), read(restriction)
    eligible(req, account, lock, dt.datetime.now(dt.timezone.utc))
    proto, name, secret = bridge.validate_snapshot(account)
    require((proto, name) == (req['protocol'], req['username']))
    db, ip, cap, usage = vendor.paths(proto, name)
    matches = [l.split() for l in vendor.read_db(db).splitlines() if l.split()[1:2] == [name]]
    ssh = proto == 'ssh'
    token = '#ssh#' if ssh else '###'
    require(len(matches) == 1 and matches[0][:4] == [token, name, *([secret, account['expiry']] if ssh else [account['expiry'], secret])])
    # Refuse ambiguous ownership before removing anything; never edit other account history.
    word = re.compile(r'(?<![A-Za-z0-9_.-])' + re.escape(name) + r'(?![A-Za-z0-9_.-])')
    require(not word.search(bridge.CONFIG.read_text()))
    for source in [vendor.LOCK_DB, vendor.HISTORY, *(vendor.paths(p, name)[0] for p in bridge.MARKERS)]:
        if not os.path.lexists(source):
            continue
        for line in vendor.read_db(source).splitlines():
            fields = line.split()
            if (source == db and fields[:2] == [token, name]) or (not ssh and source == vendor.LOCK_DB and fields[:2] == [bridge.MARKERS[proto], name]):
                continue
            require(not word.search(line) and (ssh or secret not in fields))
    files = [ip, restriction, path]
    if ssh:
        require(name not in [l.split()[1] for l in vendor.read_db(vendor.LOCK_DB).splitlines() if len(l.split())>1])
        require(eid not in policy['quotaEntitlements'] and eid not in policy['xrayLimiterEntitlements'])
    else:
        require(eid not in policy['sshLimiterEntitlements'] and account.get('vendorLockOwned') is True
                and bridge.guard(account, bridge.CONFIG, allow_locked=True) == 'absent'
                and len(bridge.vendor_lock_row(account)[2]) == 1)
        files.append(cap)
        if os.path.lexists(usage):
            files.append(usage)
        ledger = state / ('quota-' + eid + '.json')
        if account.get('quotaPeriodId') or os.path.lexists(ledger) or eid in policy['quotaEntitlements']:
            from quota_reset import identity
            from quota_accounting import validate_checkpoint
            checkpoint = read(ledger)
            validate_checkpoint(checkpoint, identity=identity(eid, account), period_id=account['quotaPeriodId'])
            require(checkpoint['status'] == 'confirmed' and policy['quotaEntitlements'].pop(eid) == name)
            files.append(ledger)
    for kind in ('sshLimiterEntitlements','xrayLimiterEntitlements'):
        if eid in policy[kind]:
            policy[kind].remove(eid)
            require(eid not in policy[kind])
    intent = state / ('create-intent-' + path.name)
    if os.path.lexists(intent):
        created = read(intent)['commandId']
        require(re.fullmatch(r'[A-Za-z0-9_-]{1,100}', created))
        completion = enrollment.completion_path(state, created)
        done = read(completion)
        require(done['entitlementId'] == eid and done['entry'] == current['entries'][eid])
        files.extend([intent, completion, state / ('create-output-' + path.name)])
    for other in (state / ('xray-ip-evidence-' + eid + '.json'), state / ('ssh-ip-evidence-' + eid + '.json')):
        if os.path.lexists(other):
            files.append(other)
    for file in files:
        fs.protected(file)
    for other in bridge.MARKERS:
        for file in (*vendor.paths(other, name)[1:], Path('/etc/kyt') / other / 'ip' / name,
                     Path('/var/www/html') / (other + '-' + name + '.txt')):
            require(file in files or not os.path.lexists(file))
    del current['entries'][eid], accounts[eid]
    current['generation'] += 1
    inventory.validate(current, accounts)
    if ssh:
        import grp, pwd
        user, group = pwd.getpwnam(name), grp.getgrnam(name)
        require(user.pw_gid == group.gr_gid and group.gr_gid >= 1000 and not (set(group.gr_mem) - {name}) and
                not any(other.pw_gid == group.gr_gid and other.pw_name != name for other in pwd.getpwall()))
        locked_ssh(bridge, account)
    else:
        for database in ('passwd', 'group'):
            require(subprocess.run(['getent', database, name], capture_output=True, timeout=10).returncode == 2)
    if verify_only:
        return
    # An interrupted deletion cannot be retried or enrolled as a new identity.
    pending = state / inventory.PENDING
    bridge.save(receipt, dict(hash=digest, status='dispatching'))
    bridge.save(pending, dict(action='cleanup', commandId=command, entitlementId=eid))
    if ssh:
        subprocess.run(['/usr/sbin/userdel', name], capture_output=True, check=True, timeout=15)
    else:
        vendor.replace_row(vendor.LOCK_DB, name, bridge.MARKERS[proto], None)
    vendor.replace_row(db, name, token, None)
    for file in files:
        fs.remove(file)
    verify_retired_absence(account, bridge.CONFIG)
    fs.write(bridge.POLICY, policy)
    enrollment.write(state / inventory.FILENAME, current)
    require(read(bridge.POLICY) == policy and enrollment.load(state)[1] == current)
    result = dict(status='success', verified=True, action='cleanup', access='deleted', commandId=command,
                  entitlementId=eid, nodeId=req['nodeId'], installationId=req['installationId'],
                  restrictionGeneration=req['restrictionGeneration'])
    fs.remove(pending)
    bridge.save(receipt, dict(hash=digest, status='succeeded', result=result))
    return result
