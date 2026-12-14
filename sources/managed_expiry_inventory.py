"""Pure inventory validation and CAS planning, NOT a writer or retirement authority.

Callers supply private captured bytes. No filesystem/DB/OS operations, clocks or
automatic policy edits. Historical candidates still require held-lock live proof.
"""
import copy
import hashlib
import json
import re

PROTOCOLS = ('ssh', 'vmess', 'vless', 'trojan')
MAX_ACCOUNTS = 1000
SUFFIX = {'ssh': 'SSH', 'vmess': 'VM', 'vless': 'VL', 'trojan': 'TR'}
FILENAME = 'managed-expiry-inventory.json'
PENDING = 'managed-expiry-pending.json'


def sha256(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value)


def require(ok, code):
    if not ok:
        raise ValueError('MANAGED_INVENTORY_' + code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def validate(inventory, accounts):
    """Accounts: entitlement -> exact snapshot bytes, never an expiry-filtered list.

    Tombstones retain enrollment and reserve identities even when no account file
    was ever published. Active account dates/status never imply retirement.
    """
    require(isinstance(inventory, dict) and set(inventory) == {'version', 'generation', 'entries'} and type(inventory['version']) is int and inventory['version'] == 1
            and type(inventory['generation']) is int and inventory['generation'] >= 0, 'FORMAT')
    entries = inventory['entries']
    require(isinstance(entries, dict) and len(entries) <= MAX_ACCOUNTS and isinstance(accounts, dict), 'FORMAT')
    names, active, retired, retained = set(), [], [], []
    for identity, entry in entries.items():
        require(isinstance(identity, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,100}', identity), 'IDENTITY')
        require(isinstance(entry, dict), 'FORMAT')
        protocol, username = entry.get('protocol'), entry.get('username')
        require(protocol in PROTOCOLS and isinstance(username, str) and re.fullmatch(r'[A-Za-z0-9_]{3,32}', username), 'IDENTITY')
        require(username not in names, 'NAME_REUSED')
        names.add(username)
        require(entry.get('state') in ('managed', 'retired_fixture', 'retained_unknown'), 'STATE')
        raw = accounts.get(identity)
        if entry['state'] == 'managed':
            require(set(entry) == {'protocol', 'username', 'state'} and raw is not None, 'SNAPSHOT_REQUIRED')
            active.append(identity)
        elif entry['state'] == 'retained_unknown':
            # Explicit quarantine, not a cleanup claim or authority to mutate.
            # A reviewed classification may later replace it under the writer lock.
            require(set(entry) == {'protocol', 'username', 'state', 'accountSha256'}
                    and sha256(entry.get('accountSha256')) and raw is not None
                    and digest(raw) == entry['accountSha256'], 'RETAINED_SNAPSHOT_CHANGED')
            retained.append(identity)
        else:
            require(set(entry) == {'protocol', 'username', 'state', 'tombstone'}, 'TOMBSTONE_REQUIRED')
            tombstone = entry['tombstone']
            require(isinstance(tombstone, dict) and tombstone.get('kind') == 'exact_cleaned_lab_fixture' and tombstone.get('identity') == identity
                    and tombstone.get('username') == username and tombstone.get('protocol') == protocol, 'TOMBSTONE_IDENTITY')
            # Authoritative binding is a separate plan/transaction responsibility.
            expected = tombstone.get('accountSha256')
            require('accountSha256' in tombstone and (expected is None or sha256(expected)), 'TOMBSTONE_REQUIRED')
            require(isinstance(tombstone.get('fixturePath'), str)
                    and re.fullmatch(r'fixture-[A-Za-z0-9_-]{1,100}\.json', tombstone['fixturePath'])
                    and sha256(tombstone.get('fixtureSha256'))
                    and sha256(tombstone.get('originalSnapshotSha256')), 'TOMBSTONE_REQUIRED')
            pinned = tombstone.get('retainedRecords', {})
            command = tombstone.get('commandId')
            require(isinstance(pinned, dict) and all(isinstance(name, str)
                    and re.fullmatch(r'(?:command|restriction-account|create-intent-account|create-output-account)-[A-Za-z0-9_-]{1,100}\.json', name)
                    and sha256(value) for name, value in pinned.items()), 'RETAINED_RECORD_INVALID')
            if pinned:
                require(isinstance(command, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,100}', command), 'RETAINED_RECORD_INVALID')
                require(set(pinned) <= {'command-' + command + '.json', 'restriction-account-' + identity + '.json',
                                       'create-intent-account-' + identity + '.json', 'create-output-account-' + identity + '.json'},
                        'RETAINED_RECORD_INVALID')
            require((raw is None) if expected is None else raw is not None and digest(raw) == expected, 'RETIRED_SNAPSHOT_CHANGED')
            retired.append(identity)
        if raw is not None:
            account = json.loads(raw)
            require(isinstance(account, dict) and account.get('protocol') == protocol and account.get('username') == username, 'SNAPSHOT_IDENTITY')
    require(set(accounts) <= set(entries), 'UNKNOWN_ACCOUNT')
    return {'managed': sorted(active), 'retired': sorted(retired), 'retained': sorted(retained), 'reservedNames': sorted(names)}


def retired_snapshots(inventory, accounts, fixtures):
    """Resolve exact pinned fixture snapshots, including never-published accounts.

    This verifies installed authority's bindings, not the authority to publish it.
    Fresh live absence/reuse checks are required on every consuming expiry pass.
    """
    result = {}
    for identity in validate(inventory, accounts)['retired']:
        entry = inventory['entries'][identity]
        tombstone = entry['tombstone']
        raw = fixtures.get(tombstone['fixturePath'])
        require(raw is not None and digest(raw) == tombstone['fixtureSha256'], 'RETIRED_FIXTURE_CHANGED')
        fixture = json.loads(raw)
        require(isinstance(fixture, dict), 'RETIRED_FIXTURE_CHANGED')
        snapshot = fixture.get('snapshot')
        require(isinstance(snapshot, dict) and digest(canonical(snapshot)) == tombstone['originalSnapshotSha256']
                and snapshot.get('protocol') == entry['protocol'] and snapshot.get('username') == entry['username'], 'RETIRED_FIXTURE_CHANGED')
        if identity in accounts:
            account = json.loads(accounts[identity])
            require(account.get('data') == snapshot.get('data'), 'RETIRED_CREDENTIAL_CHANGED')
        result[identity] = snapshot
    return result


def historical_candidates(manifest_raw, records):
    """Historical fixture imports are not supported by the fresh distribution."""
    raise ValueError('FRESH_INSTALL_HISTORICAL_IMPORT_UNSUPPORTED')


def retirement_plan(inventory_raw, accounts, manifest_raw, records):
    """Reviewable CAS plan; applying it without fresh locked proof is forbidden."""
    current = json.loads(inventory_raw)
    candidates = historical_candidates(manifest_raw, records)
    validation_view = copy.deepcopy(current)
    # The one pinned failed create never published an account. Permit its explicit
    # enrolled identity to enter this plan only through the exact absence evidence.
    for identity, tombstone in candidates.items():
        entry = validation_view['entries'].get(identity)
        if tombstone['accountSha256'] is None and entry and entry.get('state') == 'managed':
            entry.update(state='retired_fixture', tombstone=tombstone)
    validate(validation_view, accounts)
    next_inventory = copy.deepcopy(current)
    changed = []
    for identity, tombstone in candidates.items():
        entry = next_inventory['entries'].get(identity)
        require(entry is not None, 'HISTORICAL_ENROLLMENT_REQUIRED')
        require(entry['protocol'] == tombstone['protocol'] and entry['username'] == tombstone['username'], 'HISTORICAL_IDENTITY')
        raw = accounts.get(identity)
        require((raw is None) if tombstone['accountSha256'] is None else raw is not None and digest(raw) == tombstone['accountSha256'], 'HISTORICAL_SNAPSHOT_CHANGED')
        if entry['state'] == 'retired_fixture':
            require(entry['tombstone'] == tombstone, 'TOMBSTONE_CHANGED')
            continue
        entry.update(state='retired_fixture', tombstone=tombstone)
        changed.append(identity)
    if changed:
        next_inventory['generation'] += 1
    validate(next_inventory, accounts)
    return {'kind': 'retirement_plan_only', 'beforeSha256': digest(inventory_raw),
            'beforeGeneration': current['generation'], 'after': next_inventory, 'changed': sorted(changed),
            'requiredAuthority': 'fresh_verify_under_held_lock_plus_exact_live_absence',
            'requiredReceipt': 'durable_intent_before_inventory_compare_and_swap', 'executable': False}


def assert_create_namespace(inventory, protocol, requested_username):
    """Pre-create enrollment seam: retained names prohibit silent vendor suffix reuse."""
    require(protocol in PROTOCOLS and re.fullmatch(r'[A-Za-z0-9_]{3,20}', requested_username or ''), 'CREATE_IDENTITY')
    pattern = re.compile(re.escape(requested_username + SUFFIX[protocol]) + r'\d{3}')
    require(not any(pattern.fullmatch(entry['username']) for entry in inventory['entries'].values()), 'CREATE_NAMESPACE_RESERVED')


def assert_cas(plan, current_raw, receipt):
    """Pure CAS precondition only; does not prove lock ownership or write anything."""
    require(plan.get('kind') == 'retirement_plan_only' and digest(current_raw) == plan['beforeSha256']
            and json.loads(current_raw)['generation'] == plan['beforeGeneration'], 'CAS_CHANGED')
    require(receipt.get('status') == 'intent' and receipt.get('planSha256') == digest(canonical(plan))
            and receipt.get('beforeSha256') == plan['beforeSha256'], 'DURABLE_INTENT_REQUIRED')
