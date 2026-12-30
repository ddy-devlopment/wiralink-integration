"""Exclude retained panel identities from stock quota/IP jobs under dispatcher lock.

This is exclusion, not enrollment or reconciliation authority. Unknown pending
identities stop the stock job entirely; a missing account never restores vendor
ownership. Pins cover the freshly captured limiter bodies, including delayed
auto-unlock scheduling, rather than only recognizing a convenient loop string.
"""
import hashlib
import json
import os
import re

import managed_expiry_inventory as inventory


LIMITER_PINS = {
    '/usr/bin/cron_limitip': '5352834796f989decf48d43226e232cefc1f6ae694c3c622e2b4d39852eeb233',
    '/usr/bin/limitsship': '61760c8816b4a4fec9ff8c21e549464d11868733cbca7a7f3c4ca432fdc36754',
}
NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{2,31}')
IDENTITY = re.compile(r'[A-Za-z0-9_-]{1,100}')


def require(ok, code):
    if not ok:
        raise ValueError('VENDOR_JOB_' + code)


def document(path):
    require(path.is_file() and not path.is_symlink(), 'STATE_INVALID')
    value = json.loads(path.read_bytes())
    require(isinstance(value, dict), 'STATE_INVALID')
    return value


def managed_names(policy, state):
    """Union all durable reservations, even disabled limit/collector enrollments."""
    require(isinstance(policy, dict) and state.is_dir() and not state.is_symlink(), 'STATE_INVALID')
    require(not os.path.lexists(state / inventory.PENDING), 'IDENTITY_PENDING')
    names, accounts = set(), {}

    def reserve(name):
        require(isinstance(name, str) and NAME.fullmatch(name), 'NAME_INVALID')
        names.add(name)

    for path in state.glob('account-*.json'):
        identity = path.name[len('account-'):-5]
        require(IDENTITY.fullmatch(identity), 'IDENTITY_INVALID')
        account = document(path)
        require(account.get('protocol') in inventory.PROTOCOLS, 'IDENTITY_INVALID')
        reserve(account.get('username'))
        accounts[identity] = path.read_bytes()
    authority = state / inventory.FILENAME
    require(not policy.get('managedExpiryEnabled') or os.path.lexists(authority), 'INVENTORY_REQUIRED')
    if os.path.lexists(authority):
        checked = inventory.validate(document(authority), accounts)
        names.update(checked['reservedNames'])

    # Old create intents survive successful creates. Without a matching snapshot
    # the vendor may already have created an unknown suffixed username: fence.
    for path in state.glob('create-intent-account-*.json'):
        identity = path.name[len('create-intent-account-'):-5]
        intent = document(path)
        require(identity in accounts, 'IDENTITY_PENDING')
        account = json.loads(accounts[identity])
        protocol, requested = intent.get('protocol'), intent.get('requestedUsername')
        require(protocol in inventory.PROTOCOLS and isinstance(requested, str)
                and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{2,19}', requested), 'IDENTITY_INVALID')
        require(account['protocol'] == protocol and re.fullmatch(
            re.escape(requested + inventory.SUFFIX[protocol]) + r'\d{3}', account['username']), 'IDENTITY_PENDING')

    quota = policy.get('quotaEntitlements', {})
    require(isinstance(quota, dict), 'ENROLLMENT_INVALID')
    for identity, username in quota.items():
        require(isinstance(identity, str) and IDENTITY.fullmatch(identity), 'IDENTITY_INVALID')
        reserve(username)  # Keep excluding even if its snapshot is absent.
        if identity in accounts:
            account = json.loads(accounts[identity])
            require(account['username'] == username and account['protocol'] != 'ssh', 'IDENTITY_CHANGED')
    ssh = policy.get('sshLimiterEntitlements', [])
    require(isinstance(ssh, list), 'ENROLLMENT_INVALID')
    for identity in ssh:
        require(isinstance(identity, str) and IDENTITY.fullmatch(identity), 'IDENTITY_INVALID')
        require(identity in accounts, 'IDENTITY_PENDING')
        require(json.loads(accounts[identity])['protocol'] == 'ssh', 'IDENTITY_CHANGED')
    return sorted(names)


def limiter_source(requested, source, names):
    require(requested in LIMITER_PINS and hashlib.sha256(source).hexdigest() == LIMITER_PINS[requested],
            'VENDOR_VERSION_CHANGED')
    require(all(isinstance(name, str) and NAME.fullmatch(name) for name in names), 'NAME_INVALID')
    text = source.decode('utf-8')
    anchors = (('        user=$(basename "$limit_file")',) if requested == '/usr/bin/cron_limitip' else
               ('    user=$(basename "$limit_file")', '    for user in "${suspected_users[@]}"; do'))
    for anchor in anchors:
        require(text.count(anchor) == 1, 'VENDOR_LAYOUT_CHANGED')
    if names:
        case = '\n        case "$user" in ' + '|'.join(sorted(set(names))) + ') continue ;; esac'
        for anchor in anchors:
            text = text.replace(anchor, anchor + case)
    return text


def dispatch_source(requested, source, policy, state):
    names = managed_names(policy, state)
    if requested == '/usr/bin/cron_quota':
        from quota_writer import legacy_source
        return legacy_source(source.decode('utf-8'), names)
    return limiter_source(requested, source, names)
