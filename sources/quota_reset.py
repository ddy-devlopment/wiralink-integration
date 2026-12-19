"""Local threshold renewals over identity-bound collector checkpoints.

Caller holds the shared node flock and owns a durable command receipt. No stats
counter is reset: the last checkpoint remains the next sample's baseline. The
archive and reset intent are written before the replacement checkpoint; partial
publication blocks collection by the account/period mismatch and requires explicit
reconciliation. Nothing here enrolls a missing or legacy ledger automatically.
"""
import copy
import datetime as dt
import hashlib
import json
import re
from pathlib import Path

from quota_accounting import validate_checkpoint, checkpoint_identity
from managed_expiry_inventory import MAX_ACCOUNTS


def require(ok, code='QUOTA_RECONCILIATION_REQUIRED'):
    if not ok:
        raise ValueError(code)


def identity(entitlement_id, account):
    return checkpoint_identity(entitlement_id, account)


def purchased_progress(request, days, threshold, renewal=False):
    periods, remainder = divmod(days, threshold)
    if 'quotaAllowanceGiB' not in request:
        # Preserve previously frozen orders, including their old remainder rule.
        return 0 if periods else days
    base, limit = request['quotaAllowanceGiB'], request.get('quotaGiB')
    require(request['protocol'] != 'ssh' and type(base) is int and 1 <= base <= 8388607
            and type(limit) is int and 1 <= limit <= 8388607 and threshold <= 2147483647
            and request['purchasedDays'] <= 365, 'QUOTA_ALLOWANCE_INVALID')
    if not renewal or periods:
        require(limit == base * max(1, periods), 'QUOTA_ALLOWANCE_MISMATCH')
    return remainder


def initial_progress(request):
    """Explicit purchase terms only; absent terms do not migrate old accounts."""
    if not any(key in request for key in ('purchasedDays', 'quotaRefreshDays', 'quotaAllowanceGiB')):
        return {}
    days, threshold = request.get('purchasedDays'), request.get('quotaRefreshDays')
    require(type(days) is int and 1 <= days <= 366 and type(threshold) is int and threshold > 0,
            'QUOTA_THRESHOLD_INVALID')
    progress = purchased_progress(request, days, threshold)
    return {'quotaRefreshDays': threshold,
            'quotaProgressDays': progress if request['protocol'] != 'ssh' and request.get('quotaGiB', 0) > 0 else 0}


def prepare_create(request, account_path, policy_path):
    """Explicit exclusive-collector enrollment, never an old-account migration."""
    if not initial_progress(request) or request['protocol'] == 'ssh':
        return None
    require(request.get('action') == 'create', 'QUOTA_CREATE_REQUIRED')
    entitlement, command = request.get('entitlementId'), request.get('commandId')
    require(isinstance(entitlement, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,100}', entitlement)
            and account_path.name == 'account-' + entitlement + '.json')
    require(isinstance(command, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,100}', command))
    policy = json.loads(policy_path.read_text())
    require(policy.get('quotaCollectorExclusive') is True, 'QUOTA_EXCLUSIVE_COLLECTOR_REQUIRED')
    enrolled = policy.get('quotaEntitlements', {})
    require(isinstance(enrolled, dict) and entitlement not in enrolled and len(enrolled) < MAX_ACCOUNTS)
    ledger_path = account_path.parent / ('quota-' + entitlement + '.json')
    require(not ledger_path.exists() and not account_path.exists())
    return {'policy': policy, 'policyPath': policy_path, 'entitlementId': entitlement,
            'commandId': command, 'ledgerPath': ledger_path, 'protocol': request['protocol']}


def initialize_create(plan, account, account_path, save, sample, fresh_sample=None):
    """Called after verified vendor creation under the same mutation lock."""
    from quota_accounting import apply_sample
    require(not plan['ledgerPath'].exists())
    require(json.loads(plan['policyPath'].read_text()) == plan['policy'])
    require(account_path.name == 'account-' + plan['entitlementId'] + '.json'
            and account['protocol'] == plan['protocol'] and 'quotaPeriodId' not in account,
            'QUOTA_CREATE_REQUIRED')
    if account_path.exists():
        require(json.loads(account_path.read_text()) == account, 'QUOTA_CREATE_REQUIRED')
    require(account['username'] not in plan['policy'].get('quotaEntitlements', {}).values(), 'QUOTA_CREATE_REQUIRED')
    try:
        current = sample(account['username'])
    except ValueError as error:
        if str(error) != 'QUOTA_STATS_MISSING':
            raise
        # A filtered query alone is insufficient. Prove a healthy full query,
        # stable epoch and enabled directional policy for this newly made user.
        if fresh_sample is None:
            from quota_stats import sample_new_account
            fresh_sample = sample_new_account
        current = fresh_sample(account['username'], account)
    binding = identity(plan['entitlementId'], account)
    period = 'period-' + hashlib.sha256((binding + ':' + plan['commandId']).encode()).hexdigest()
    ledger = apply_sample(None, current['epoch'], current['uplink'], current['downlink'],
                          'create-' + plan['commandId'], identity=binding, period_id=period,
                          checkpoint_at=dt.datetime.now(dt.timezone.utc).isoformat())
    if current.get('idleBootstrap') is True:
        require(current['uplink'] == current['downlink'] == 0, 'QUOTA_STATS_INVALID')
        ledger['idleBootstrap'] = {'epoch': current['epoch'], 'commandId': plan['commandId']}
    account['quotaPeriodId'] = period
    save(plan['ledgerPath'], ledger)
    save(account_path, account)
    policy = copy.deepcopy(plan['policy'])
    policy.setdefault('quotaEntitlements', {})[plan['entitlementId']] = account['username']
    save(plan['policyPath'], policy)
    projection = Path('/etc/limit') / account['protocol'] / account['username']
    projection.parent.mkdir(parents=True, exist_ok=True)
    save(projection, ledger['usedBytes'])


def prepare_renewal(request, account, account_path):
    """Read/validate everything before remote expiry or access changes."""
    reset = request.get('resetUsage', False)
    require(type(reset) is bool, 'QUOTA_RESET_INVALID')
    fields = ('purchasedDays', 'quotaRefreshDays', 'quotaProgressDaysBefore')
    aware = 'quotaAllowanceGiB' in request or any(key in request for key in fields)
    require(not reset or aware, 'QUOTA_THRESHOLD_REQUIRED')
    if not aware:
        # A managed account cannot silently fall back to the legacy quota policy.
        require('quotaPeriodId' not in account and 'quotaRefreshDays' not in account,
                'QUOTA_THRESHOLD_REQUIRED')
        return None
    days, threshold, before = (request.get(key) for key in fields)
    require(type(days) is int and 1 <= days <= 366 and type(threshold) is int and threshold > 0
            and type(before) is int and 0 <= before < threshold, 'QUOTA_THRESHOLD_INVALID')
    require(account.get('quotaRefreshDays') == threshold and account.get('quotaProgressDays') == before,
            'QUOTA_PROGRESS_MISMATCH')
    finite = request['protocol'] != 'ssh' and request.get('quotaGiB', 0) > 0
    should_reset = finite and before + days >= threshold
    require(reset == should_reset, 'QUOTA_THRESHOLD_MISMATCH')
    progress = purchased_progress(request, before + days, threshold, renewal=True)
    plan = {'progress': progress if finite else 0,
            'threshold': threshold, 'reset': reset}
    if request['protocol'] == 'ssh':
        return plan
    entitlement = request.get('entitlementId')
    command = request.get('commandId')
    require(isinstance(entitlement, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,100}', entitlement)
            and account_path.name == 'account-' + entitlement + '.json')
    require(isinstance(command, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,100}', command))
    period = account.get('quotaPeriodId')
    require(isinstance(period, str) and bool(period))
    ledger_path = account_path.parent / ('quota-' + entitlement + '.json')
    try:
        ledger = json.loads(ledger_path.read_text())
        binding = identity(entitlement, account)
        validate_checkpoint(ledger, identity=binding, period_id=period)
        require(ledger['status'] == 'confirmed')
    except (OSError, ValueError, TypeError, KeyError):
        raise ValueError('QUOTA_RECONCILIATION_REQUIRED') from None
    plan.update(ledgerPath=ledger_path, ledger=ledger, periodId=period, identity=binding,
                commandId=command, requestHash=hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest())
    if reset:
        plan['nextPeriodId'] = 'period-' + hashlib.sha256((binding + ':' + command).encode()).hexdigest()
        plan['intentPath'] = account_path.parent / ('quota-reset-' + command + '.json')
        # Even same-command replay is disallowed until the bridge receipt is
        # confirmed. A completed bridge receipt returns without entering here.
        require(not plan['intentPath'].exists(), 'QUOTA_RESET_RECONCILIATION_REQUIRED')
    return plan


def commit_reset(plan, account, account_path, save):
    """Publish a reset once, retaining the complete old checkpoint as history."""
    if plan['reset']:
        ledger_path = plan['ledgerPath']
        require(json.loads(ledger_path.read_text()) == plan['ledger'])
        require(not plan['intentPath'].exists(), 'QUOTA_RESET_RECONCILIATION_REQUIRED')
        intent = {'version': 1, 'status': 'applying', 'commandId': plan['commandId'],
                  'requestHash': plan['requestHash'], 'identity': plan['identity'],
                  'previousPeriodId': plan['periodId'], 'periodId': plan['nextPeriodId']}
        save(plan['intentPath'], intent)
        history = account_path.parent / 'quota-history'
        history.mkdir(mode=0o700, parents=True, exist_ok=True)
        archive = history / (hashlib.sha256((plan['identity'] + ':' + plan['periodId']).encode()).hexdigest() + '.json')
        require(not archive.exists(), 'QUOTA_PERIOD_ALREADY_CLOSED')
        save(archive, {'checkpoint': plan['ledger'], 'closedBy': plan['commandId'],
                       'nextPeriodId': plan['nextPeriodId']})
        updated = copy.deepcopy(plan['ledger'])
        # Baselines describe counters already charged to the preceding period.
        updated.update(periodId=plan['nextPeriodId'], usedBytes=0,
                       periodBaselineBytes=updated['uplink'] + updated['downlink'],
                       resetCommandId=plan['commandId'])
        validate_checkpoint(updated, identity=plan['identity'], period_id=plan['nextPeriodId'])
        save(ledger_path, updated)
        projection = Path('/etc/limit') / account['protocol'] / account['username']
        projection.parent.mkdir(parents=True, exist_ok=True)
        # Numeric JSON is also the legacy decimal-text projection, durably saved.
        save(projection, 0)
        account['quotaPeriodId'] = plan['nextPeriodId']
        save(plan['intentPath'], dict(intent, status='confirmed', history=archive.name))
    account.update(quotaProgressDays=plan['progress'], quotaRefreshDays=plan['threshold'])
