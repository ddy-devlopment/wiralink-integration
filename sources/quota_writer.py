"""Exclusive opt-in quota accounting for explicitly enrolled identities.

Enrollment must freeze a confirmed initial ledger. This collector never invents
zero usage after a restart and never clears usage on exhaustion.
Each checkpoint is bound to the enrolled credential identity and quotaPeriodId.
No external authority is needed to continue across ordinary process restarts.
"""
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import subprocess
import uuid
import bridge
from managed_expiry_inventory import MAX_ACCOUNTS
from quota_accounting import apply_sample, checkpoint_identity, exhausted, validate_checkpoint
from quota_stats import epoch, sample, sample_new_account
from recovery_guard import guard
from vendor_guard import verify_vendor_manifest
from node_identity import require_runtime


def legacy_source(source, usernames):
    """Exclude enrolled users at both vendor loops; fail on vendor layout drift."""
    if any(not re.fullmatch(r'[A-Za-z0-9_]{3,32}', name) for name in usernames):
        raise ValueError('QUOTA_ENROLLMENT_INVALID')
    loop = '  for user in "${data[@]}"; do'
    if source.count(loop) != 2:
        raise ValueError('QUOTA_VENDOR_LAYOUT_CHANGED')
    if not usernames:
        return source
    exclusion = '\n    case "$user" in ' + '|'.join(sorted(usernames)) + ') continue ;; esac'
    return source.replace(loop, loop + exclusion)


def enrolled(policy, state):
    records = policy.get('quotaEntitlements', {})
    if not isinstance(records, dict) or len(records) > MAX_ACCOUNTS:
        raise ValueError('QUOTA_ENROLLMENT_INVALID')
    result, names = [], set()
    for identity, username in records.items():
        # Enrollment binds an exact entitlement -> stored vendor username. A
        # human-facing name prefix is neither identity nor mutation authority.
        if (not isinstance(identity, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,100}', identity)
                or not isinstance(username, str) or not re.fullmatch(r'[A-Za-z0-9_]{3,32}', username)
                or username in names):
            raise ValueError('QUOTA_ENROLLMENT_INVALID')
        names.add(username)
        path = state / ('account-' + identity + '.json')
        if path.is_symlink() or not path.is_file():
            raise ValueError('QUOTA_IDENTITY_CHANGED')
        account = json.loads(path.read_text())
        if (not isinstance(account, dict) or account.get('username') != username
                or account.get('protocol') not in ['vmess', 'vless', 'trojan']):
            raise ValueError('QUOTA_IDENTITY_CHANGED')
        result.append((identity, path, account))
    return result


COUNTER_ERRORS = {
    'QUOTA_PROCESS_UNCONFIRMED', 'QUOTA_STATS_DUPLICATE', 'QUOTA_STATS_INVALID',
    'QUOTA_STATS_MISSING', 'QUOTA_COUNTER_EPOCH_CHANGED', 'QUOTA_SAMPLE_INVALID',
    'QUOTA_SAMPLE_CONFLICT', 'QUOTA_RECONCILIATION_REQUIRED', 'QUOTA_COUNTER_REGRESSED',
    'QUOTA_LIMIT_MISSING', 'QUOTA_LIMIT_INVALID', 'QUOTA_LIMIT_UNREADABLE',
}


def safe_reason(error, fallback='QUOTA_COUNTER_UNCONFIRMED'):
    # Exception text may contain paths, credentials, or subprocess output.
    return str(error) if isinstance(error, ValueError) and str(error) in COUNTER_ERRORS else fallback


def read_limit(account):
    # Missing is not an authoritative unlimited policy for an enrolled identity.
    path = Path('/etc') / account['protocol'] / account['username']
    try:
        raw = path.read_text().strip()
    except FileNotFoundError:
        raise ValueError('QUOTA_LIMIT_MISSING') from None
    except UnicodeError:
        raise ValueError('QUOTA_LIMIT_INVALID') from None
    except OSError:
        raise ValueError('QUOTA_LIMIT_UNREADABLE') from None
    if not re.fullmatch(r'[0-9]+', raw):
        raise ValueError('QUOTA_LIMIT_INVALID')
    try:
        return int(raw)
    except ValueError:
        raise ValueError('QUOTA_LIMIT_INVALID') from None


def sample_idle_restart(identity, account, ledger):
    """Re-prove only existing zero bootstrap authority after a stable restart.

    Never initialize a ledger here. validate_checkpoint binds credentials/period
    and requires all bootstrap counters/usage to be zero. The same full-query
    sampler used by create verifies enabled stats policies; guard proves the
    stored credential is present. No absence fallback is granted to used ledgers.
    """
    validate_checkpoint(ledger, identity=checkpoint_identity(identity, account),
                        period_id=account['quotaPeriodId'])
    bootstrap = ledger.get('idleBootstrap')
    if not bootstrap or ledger['status'] != 'confirmed' or account.get('access') not in ('active', 'resume'):
        raise ValueError('QUOTA_IDLE_RESTART_UNCONFIRMED')
    before = epoch()
    if before == bootstrap['epoch'] or guard(account, bridge.CONFIG) != 'present':
        raise ValueError('QUOTA_IDLE_RESTART_UNCONFIRMED')
    current = sample_new_account(account['username'], account, bridge.CONFIG)
    if current['epoch'] != before or epoch() != before:
        raise ValueError('QUOTA_COUNTER_EPOCH_CHANGED')
    return current


def scan():
    with bridge.mutation_lock():
        from xray_loaded_config import legacy_writer_guard
        legacy_writer_guard(bridge.STATE)
        policy = json.loads(bridge.POLICY.read_text())
        require_runtime(policy, Path('/etc/machine-id').read_text().strip())
        bridge.require(policy.get('mutations') is True)
        bridge.require(not (bridge.STATE / 'circuit-breaker.json').exists())
        verify_vendor_manifest(Path(policy['vendorManifest']))
        changes, errors = [], []
        accounts = enrolled(policy, bridge.STATE)
        ledgers = {}
        for identity, path, account in accounts:
            ledger_path = bridge.STATE / ('quota-' + identity + '.json')
            try:
                # Never replace missing/corrupt/mismatched state with current
                # counters, nor bind an old unbound ledger by filename alone.
                ledger = json.loads(ledger_path.read_text())
                period_id = account.get('quotaPeriodId')
                if not isinstance(period_id, str) or not period_id.strip():
                    raise ValueError('QUOTA_RECONCILIATION_REQUIRED')
                validate_checkpoint(ledger, identity=checkpoint_identity(identity, account),
                                    period_id=period_id)
                ledgers[identity] = ledger
            except (ValueError, OSError, TypeError, AttributeError):
                errors.append({'entitlementId': identity, 'reason': 'QUOTA_RECONCILIATION_REQUIRED'})
        if errors:
            # Preserve the original evidence. Reconciliation, not a stats query,
            # must establish which identity/period owns any recovered total.
            return {'status': 'needs_reconciliation', 'changed': changes, 'errors': errors}

        def uncertain(identity, reason):
            ledger = dict(ledgers[identity], status='needs_reconciliation', reason=reason)
            try:
                bridge.save(bridge.STATE / ('quota-' + identity + '.json'), ledger)
                ledgers[identity] = ledger
            except OSError:
                # Still attempt the durable restriction; report failed accounting persistence.
                errors.append({'entitlementId': identity, 'reason': 'QUOTA_LEDGER_WRITE_FAILED'})

        def check_epoch():
            try:
                return epoch()
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                reason = safe_reason(error, 'QUOTA_PROCESS_UNCONFIRMED')
                # A stopped/restarting process does not corrupt durable usage.
                # Stop this pass; the next stable sample can resume normally.
                errors.append({'reason': reason, 'scope': 'node'})
                return None

        def outcome():
            return {'status': 'needs_reconciliation' if errors else 'success', 'changed': changes, 'errors': errors}

        if check_epoch() is None:
            return outcome()
        for identity, path, account in accounts:
            if (bridge.STATE / 'circuit-breaker.json').exists():
                errors.append({'reason': 'NODE_CIRCUIT_BREAKER', 'scope': 'node'})
                return outcome()
            if check_epoch() is None:
                return outcome()
            ledger_path = bridge.STATE / ('quota-' + identity + '.json')
            # A preceding suspension can checkpoint every active identity before
            # restarting Xray. Never apply the new epoch to a stale in-memory total.
            if policy.get('hybrid'):
                ledgers[identity] = json.loads(ledger_path.read_text())
                validate_checkpoint(ledgers[identity], identity=checkpoint_identity(identity, account),
                                    period_id=account['quotaPeriodId'])
            ledger = ledgers[identity]
            restriction_path = path.with_name('restriction-' + path.name)
            restriction = json.loads(restriction_path.read_text()) if restriction_path.exists() else None
            if restriction and restriction.get('phase') != 'confirmed':
                raise ValueError('RESTRICTION_UNCONFIRMED')
            if restriction and restriction['status'] == 'locked':
                continue
            guard(account, bridge.CONFIG)
            reason = None
            failure_reason = 'QUOTA_COUNTER_UNCONFIRMED'
            try:
                bootstrap = ledger.get('idleBootstrap')
                if bootstrap and epoch() != bootstrap['epoch']:
                    try:
                        current = sample_idle_restart(identity, account, ledger)
                    except (ValueError, OSError, subprocess.SubprocessError):
                        # A missing/full-query failure or uncertain config after
                        # restart cannot turn an idle owner's access into a lock.
                        # Retain exact checkpoint bytes for the next healthy pass.
                        errors.append({'entitlementId': identity, 'reason': 'QUOTA_IDLE_RESTART_UNCONFIRMED'})
                        continue
                else:
                    current = (sample(account['username'], idle_epoch=bootstrap['epoch'])
                               if bootstrap else sample(account['username']))
                # sample() itself proves one stable epoch across the query.
                # Different accounts can safely checkpoint different epochs.
                updated = apply_sample(ledger, current['epoch'], current['uplink'], current['downlink'], str(uuid.uuid4()),
                                       identity=checkpoint_identity(identity, account), period_id=account['quotaPeriodId'],
                                       checkpoint_at=dt.datetime.now(dt.timezone.utc).isoformat())
                if not current.get('idleBootstrap'):
                    updated.pop('idleBootstrap', None)
                elif bootstrap:
                    # apply_sample retires old epoch authority. Rebind only the
                    # proven zero bootstrap while preserving its original command.
                    updated['idleBootstrap'] = dict(bootstrap, epoch=current['epoch'])
                limit = read_limit(account)
                # save() can replace the file before its directory fsync fails.
                # Never roll a valid sampled total backwards on that failure.
                ledgers[identity] = updated
                failure_reason = 'QUOTA_LEDGER_WRITE_FAILED'
                bridge.save(ledger_path, updated)
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                # Preserve the previous totals and require operator reconciliation.
                reason = safe_reason(error, failure_reason)
                if reason == 'QUOTA_STATS_MISSING':
                    observed = check_epoch()
                    if observed is None:
                        return outcome()
                    if observed != ledger['epoch']:
                        # Xray lazily creates named counters after first traffic.
                        # After a restart, wait for that evidence rather than
                        # inventing zeros or permanently quarantining the account.
                        # This account is unresolved for this pass only; other
                        # enrolled identities may still have valid samples.
                        errors.append({'entitlementId': identity, 'reason': reason})
                        continue
                if reason in ('QUOTA_COUNTER_EPOCH_CHANGED', 'QUOTA_PROCESS_UNCONFIRMED'):
                    # The query raced a restart. Discard it, retain the durable
                    # checkpoint and retry on the next scheduled pass; no lock.
                    errors.append({'entitlementId': identity, 'reason': reason})
                    return outcome()
                if reason == 'QUOTA_RECONCILIATION_REQUIRED' and ledger.get('reason') in COUNTER_ERRORS:
                    reason = ledger['reason']
                uncertain(identity, reason)
                errors.append({'entitlementId': identity, 'reason': reason})
                updated = None
            if check_epoch() is None:
                return outcome()
            if updated is not None:
                usage = Path('/etc/limit') / account['protocol'] / account['username']
                try:
                    usage.parent.mkdir(exist_ok=True, parents=True)
                    # This is a compatibility projection, never the authoritative ledger.
                    temporary = usage.with_name('.' + usage.name + '.quota')
                    temporary.write_text(str(updated['usedBytes']))
                    temporary.replace(usage)
                except OSError:
                    reason = 'QUOTA_PROJECTION_WRITE_FAILED'
                    uncertain(identity, reason)
                    errors.append({'entitlementId': identity, 'reason': reason})
                    updated = None
            if updated is not None and not exhausted(updated, limit):
                continue
            bridge.require('suspend' in policy['allowedActions'])
            request = {'version': 1, 'commandId': 'quota-' + str(uuid.uuid4()), 'entitlementId': identity, 'action': 'suspend', 'reason': 'quota', 'protocol': account['protocol'], 'username': account['username']}
            receipt = bridge.STATE / ('command-' + request['commandId'] + '.json')
            digest = hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()
            try:
                bridge.save(receipt, {'hash': digest, 'status': 'dispatching'})
                result = bridge.execute(request, path)
                bridge.save(receipt, {'hash': digest, 'status': 'succeeded', 'result': result})
                changes.append({'entitlementId': identity, 'reason': reason or 'quota'})
            except (ValueError, OSError, subprocess.SubprocessError):
                # Keep an uncertain receipt/restriction as evidence, never claim a
                # successful lock or replay it here. Other accounts may still be
                # sampled when the node is not fenced and Xray is available.
                errors.append({'entitlementId': identity, 'reason': 'QUOTA_SUSPENSION_UNCONFIRMED'})
            if check_epoch() is None:
                return outcome()
        check_epoch()
        return outcome()


def main():
    bridge.STATE = Path('/root/wiralink-vpn/state')
    bridge.POLICY = Path('/root/wiralink-vpn/policy.json')
    try:
        result = scan()
        with bridge.mutation_lock():
            bridge.save(bridge.STATE / 'quota-last-run.json', dict(result, at=dt.datetime.now(dt.timezone.utc).isoformat()))
        print(json.dumps(result))
        if result['status'] != 'success':
            raise SystemExit(1)
    except Exception as error:
        with bridge.mutation_lock():
            bridge.save(bridge.STATE / 'quota-last-run.json', {'status': 'needs_reconciliation', 'reason': safe_reason(error, 'QUOTA_SCAN_UNCONFIRMED'), 'at': dt.datetime.now(dt.timezone.utc).isoformat()})
        raise SystemExit(1)


if __name__ == '__main__':
    main()
