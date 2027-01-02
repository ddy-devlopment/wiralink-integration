"""Explicitly enrolled SSH scanner; shares bridge receipts and flock.

direct-ssh-v1 covers authenticated direct OpenSSH/Dropbear connections. Proxy
endpoints remain unconfirmed. openssh22 is retained as a legacy coverage mode.
"""
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import bridge
from managed_expiry_inventory import MAX_ACCOUNTS
from recovery_guard import guard
from restriction_state import may_unlock
from ssh_sessions import observe_sessions, observe_session_report
from vendor_guard import verify_vendor_manifest
from ssh_access import owned_lock


def decision(account, restriction, peers, limit, now):
    if type(limit) is not int or limit < 0:
        raise ValueError('SSH_LIMIT_INVALID')
    expiry = dt.datetime.fromisoformat(account['entitlementExpiresAt'].replace('Z', '+00:00'))
    if expiry.tzinfo is None or now >= expiry or account.get('access') in ['expired', 'revoke']:
        return None
    if restriction and restriction['status'] == 'locked':
        return 'resume' if may_unlock(restriction, restriction['generation'], now, True, True) else None
    if limit > 0 and account.get('access') in ['active', 'resume'] and len(set(peers)) > limit:
        return 'suspend'
    return None


def enrolled(policy, state):
    """Resolve only explicitly enrolled IDs to unique, path-safe SSH snapshots.

    Credential/live-account checks still run through guard before any transition.
    Merely sharing a prefix with an enrolled name grants no scanner ownership.
    """
    ids = policy.get('sshLimiterEntitlements', [])
    bridge.require(isinstance(ids, list) and len(ids) <= MAX_ACCOUNTS)
    identities, names, accounts = set(), set(), []
    for identity in ids:
        bridge.require(isinstance(identity, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,100}', identity)
                       and identity not in identities)
        identities.add(identity)
        path = state / ('account-' + identity + '.json')
        bridge.require(not path.is_symlink() and path.is_file())
        account = json.loads(path.read_text())
        bridge.require(isinstance(account, dict) and account.get('protocol') == 'ssh')
        username = account.get('username')
        bridge.require(isinstance(username, str) and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{2,31}', username)
                       and username not in names)
        names.add(username)
        accounts.append((identity, path, account))
    return accounts


def scan(now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    # The shared context publishes/restores bridge._LOCK_FD for nested vendor
    # runners as well as serializing observation, intent and transition.
    with bridge.mutation_lock():
        policy = json.loads(bridge.POLICY.read_text())
        bridge.require(policy.get('mutations') is True and policy.get('machineId') == Path('/etc/machine-id').read_text().strip())
        coverage = policy.get('sshLimiterCoverage')
        bridge.require(coverage in ('openssh22', 'direct-ssh-v1'))
        bridge.require(not (bridge.STATE / 'circuit-breaker.json').exists())
        verify_vendor_manifest(Path(policy['vendorManifest']))
        accounts = []
        for identity, path, account in enrolled(policy, bridge.STATE):
            limit = int((Path('/etc/kyt/limit/ssh/ip') / account['username']).read_text().strip())
            bridge.require(limit >= 0)
            accounts.append((identity, path, account, limit))
        enabled = {account['username'] for _, _, account, limit in accounts if limit > 0}
        errors, transports = [], {}
        if coverage == 'direct-ssh-v1':
            observation = observe_session_report(enabled)
            sessions = observation['peers']
            transports = observation['transports']
            by_name = {account['username']: identity for identity, _, account, _ in accounts}
            errors = [{'entitlementId': by_name[row['username']], 'reason': row['reason']}
                      for row in observation['errors']]
        else:
            sessions = observe_sessions(enabled) if enabled else {}
        uncertain = {row['entitlementId'] for row in errors}
        changed = []
        for identity, path, account, limit in accounts:
            restriction_path = path.with_name('restriction-' + path.name)
            restriction = json.loads(restriction_path.read_text()) if restriction_path.exists() else None
            if policy.get('hybrid') and restriction and restriction.get('reason') in ('expiry', 'revoke', 'admin'):
                command = restriction.get('commandId')
                if isinstance(command, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,100}', command):
                    receipt = bridge.STATE / ('command-' + command + '.json')
                    if receipt.exists() and json.loads(receipt.read_bytes()).get('status') == 'dispatching':
                        from expired_cleanup import confirm_ssh
                        try:
                            confirm_ssh(bridge, identity, command)
                        except (ValueError, OSError, KeyError):
                            errors.append({'entitlementId': identity, 'reason': 'RESTRICTION_UNCONFIRMED'})
                        continue
            if identity in uncertain:
                continue  # no new lock or automatic release from incomplete evidence
            action = decision(account, restriction, sessions.get(account['username'], []), limit, now)
            if not action:
                continue
            # Vendor shadow locks and identity mismatches always stop a transition.
            guard(account, bridge.CONFIG, allow_locked=action == 'resume' and owned_lock(account))
            bridge.require(action in policy.get('allowedActions', []))
            generation = restriction['generation'] if restriction else 'initial'
            command = 'limiter-' + hashlib.sha256(f'{identity}:{generation}:{action}:{now.isoformat()}'.encode()).hexdigest()
            request = {'version': 1, 'action': action, 'commandId': command, 'entitlementId': identity, 'protocol': 'ssh', 'username': account['username'], 'reason': 'ip_limit'}
            if action == 'resume':
                request.update(automatic=True, restrictionGeneration=generation)
            receipt = bridge.STATE / ('command-' + command + '.json')
            digest = hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()
            bridge.save(receipt, {'hash': digest, 'status': 'dispatching'})
            result = bridge.execute(request, path)
            bridge.save(receipt, {'hash': digest, 'status': 'succeeded', 'result': result})
            changed.append({'entitlementId': identity, 'action': action})
        result = {'status': 'needs_reconciliation' if errors else 'success', 'coverage': coverage,
                  'checked': len(accounts), 'changed': changed}
        if coverage == 'direct-ssh-v1':
            result.update(errors=errors, transports=transports)
        return result


def main():
    bridge.STATE = Path('/root/wiralink-vpn/state')
    bridge.POLICY = Path('/root/wiralink-vpn/policy.json')
    try:
        result = scan()
        with bridge.mutation_lock():
            bridge.save(bridge.STATE / 'ssh-limiter-last-run.json', dict(result, at=dt.datetime.now(dt.timezone.utc).isoformat()))
        print(json.dumps(result))
        if result['status'] != 'success':
            raise SystemExit(1)
    except Exception:
        with bridge.mutation_lock():
            bridge.save(bridge.STATE / 'ssh-limiter-last-run.json', {'status': 'needs_reconciliation', 'at': dt.datetime.now(dt.timezone.utc).isoformat()})
        raise SystemExit(1)


if __name__ == '__main__':
    main()
