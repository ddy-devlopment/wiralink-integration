"""Prepare private capsules offline. Only the pinned target receives selected records."""
import base64
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import uuid
from datetime import datetime

import managed_expiry_enrollment as enrollment
import managed_expiry_inventory as inventory
from backup_restore import load_json, MAX_ENTRIES, MAX_TOTAL_BYTES
from fresh_baseline import decrypt
from quota_reconciliation import state_fingerprint
from recovery_guard import validate_snapshot
from replacement_quota import verify_replacement_quota
from restriction_state import terminal

FIELDS = ('entitlementId', 'commandId', 'protocol', 'remoteUsername', 'expiresAt', 'providerExpiryDate',
          'ipLimit', 'quotaBytes', 'usedBytes', 'quotaPeriodId', 'quotaStateFingerprint')


def require(ok):
    if not ok:
        raise ValueError('REPLACEMENT_BATCH_UNCONFIRMED')


def selection_hash(accounts):
    require(0 < len(accounts) <= inventory.MAX_ACCOUNTS)
    ids = [row['entitlementId'] for row in accounts]
    require(ids == sorted(set(ids)) and len({a['remoteUsername'] for a in accounts}) == len(ids)
            and len({a['commandId'] for a in accounts}) == len(ids))
    for row in accounts:
        require(set(row) == set(FIELDS) and row['protocol'] in ('ssh', 'vmess'))
        for field in ('commandId', 'entitlementId'):
            require(str(uuid.UUID(row[field])) == row[field])
    return inventory.digest(json.dumps([[row[k] for k in FIELDS] for row in accounts],
                                       ensure_ascii=False, separators=(',', ':')).encode())


def instant(value):
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    require(parsed.tzinfo is not None)
    return parsed


def confirmed_bytes(raw, fingerprint, sample):
    if state_fingerprint(raw) == fingerprint:
        return raw
    # A later idle collector tick may change only these two fields. Reproduce
    # the exact bytes independently fingerprinted by the panel, or stop.
    ledger = load_json(raw)
    require(isinstance(sample, dict) and set(sample) == {'sampleId','checkpointAt'}
            and sample['sampleId'] != ledger['sampleId'] and ledger['status'] == 'confirmed'
            and instant(sample['checkpointAt']) > instant(ledger['checkpointAt']))
    updated = json.dumps({**ledger, **sample}).encode()
    require(state_fingerprint(updated) == fingerprint)
    return updated


def prepare(preview, ciphertext, private_key, *, sha256, source_installation):
    """The expected ciphertext digest and installation come from off-host custody."""
    require(len(ciphertext) <= 64 << 20 and inventory.digest(ciphertext) == sha256)
    payload = decrypt(ciphertext, private_key)
    scope, rows = preview['authority'], preview['accounts']
    require(selection_hash(rows) == preview['selectionHash'])
    identity = payload['identity']
    require(identity['purpose'] in ('lab-account-integration-pair-v1', 'wiralink-account-pair-v1')
            and identity['nodeId'] == scope['sourceId'] and identity['installationId'] == source_installation
            and identity['backupSetId'] == scope['backupSetId'] and identity['installationId'] != scope['installationId'])
    files = payload['files']
    require(len(files) <= MAX_ENTRIES and 'integration/circuit-breaker.json' not in files
            and 'integration/'+inventory.PENDING not in files)

    def read(name):
        entry = files[name]
        raw = base64.b64decode(entry['data'], validate=True)
        require(inventory.digest(raw) == entry['sha256'])
        return raw

    def number(name):
        value = read(name).strip()
        require(re.fullmatch(rb'[0-9]{1,16}', value))
        return int(value)

    locked = {line.split()[1] for line in read('vendor/etc/xray/.lock.db').decode().splitlines() if len(line.split()) >= 2}
    capsules = []
    for row in rows:
        eid = row['entitlementId']
        account = load_json(read('integration/account-'+eid+'.json'))
        protocol, name, _ = validate_snapshot(account)
        require(name not in locked and name == row['remoteUsername'] and protocol == row['protocol']
                and account['access'] in ('active', 'resume') and account['expiry'] == row['providerExpiryDate']
                and instant(account['entitlementExpiresAt']) == instant(row['expiresAt']))
        account['entitlementExpiresAt'] = row['expiresAt']
        restriction = 'integration/restriction-account-'+eid+'.json'
        if restriction in files:
            status = load_json(read(restriction))
            require(status['phase'] == 'confirmed' and status['status'] == 'unlocked' and not terminal(status)
                    and not status.get('reason') and not status.get('reasons'))
        ip = number('vendor/etc/kyt/limit/'+protocol+'/ip/'+name)
        require(ip == row['ipLimit'] and ip > 0)
        quota = None
        if protocol == 'vmess':
            raw = confirmed_bytes(read('integration/quota-'+eid+'.json'),row['quotaStateFingerprint'],
                                  preview.get('samples',{}).get(eid))
            ledger = load_json(raw)
            require(state_fingerprint(raw) == row['quotaStateFingerprint'] and ledger['periodId'] == row['quotaPeriodId']
                    and ledger['usedBytes'] == row['usedBytes'] and row['quotaBytes'] % (1024**3) == 0)
            quota = dict(panel=ledger, limit_bytes=row['quotaBytes'], vendor_limit=number('vendor/etc/vmess/'+name),
                         vendor_usage=number('vendor/etc/limit/vmess/'+name))
            verify_replacement_quota(eid, account, archived=ledger, **quota)
            quota.update(archivedBase64=base64.b64encode(raw).decode(), expected_fingerprint=state_fingerprint(raw))
        else:
            require(all(row[k] is None for k in FIELDS[7:]))
        capsules.append(dict(authority=scope, entitlementId=eid, commandId=row['commandId'], account=account,
                             expiresAt=row['expiresAt'], providerExpiryDate=account['expiry'], ipLimit=ip, archivedIpLimit=ip, quota=quota))
    return dict(authority=scope, selectionHash=preview['selectionHash'], capsules=capsules)


def summary(material):
    account, quota = material['account'], material['quota']
    protocol, name, _ = validate_snapshot(account)
    return dict(entitlementId=material['entitlementId'], commandId=material['commandId'], protocol=protocol,
                remoteUsername=name, expiresAt=material['expiresAt'], providerExpiryDate=material['providerExpiryDate'],
                ipLimit=material['ipLimit'], quotaBytes=quota and quota['limit_bytes'], usedBytes=quota and quota['panel']['usedBytes'],
                quotaPeriodId=quota and quota['panel']['periodId'], quotaStateFingerprint=quota and quota['expected_fingerprint'])


def verified_selection(policy, root, state):
    scope = policy['replacementAuthority']
    require(all(scope[k] == policy[k] for k in ('host','nodeId','installationId','machineId'))
            and policy['managedExpiryEnabled'] is True and not os.path.lexists(state/inventory.PENDING))
    folder = root/'replacement-inputs'
    info = folder.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077)
    require(set(os.listdir(folder)) == {eid+'.json' for eid in policy['replacementSelection']})
    rows = []
    for eid, pin in sorted(policy['replacementSelection'].items()):
        require(str(uuid.UUID(eid)) == eid)
        raw = enrollment.read(folder/(eid+'.json'))
        require(inventory.digest(raw) == pin['sha256'])
        material = load_json(raw)
        require(material['authority'] == scope and material['entitlementId'] == eid and material['commandId'] == pin['commandId'])
        rows.append(summary(material))
    digest = selection_hash(rows)
    require(digest == policy['replacementSelectionHash'])
    return digest


def provision(bridge, bundle):
    """Root admin only, under the shared lock. Publish the policy last."""
    from node_identity import validate
    from vendor_guard import verify_vendor_manifest
    from xray_loaded_config import legacy_writer_guard
    enrollment.assert_held_lock(bridge._LOCK_FD)
    state, root = bridge.STATE, bridge.POLICY.parent
    original = enrollment.read(bridge.POLICY)
    policy = load_json(original)
    validate(policy, Path('/etc/machine-id').read_text().strip())
    verify_vendor_manifest(Path(policy['vendorManifest']))
    legacy_writer_guard(state)
    scope, capsules = bundle['authority'], bundle['capsules']
    require(all(scope[k] == policy[k] for k in ('host','nodeId','installationId','machineId'))
            and scope['sourceId'] != scope['nodeId'] and policy['mutations'] is True and policy['managedExpiryEnabled'] is True
            and not os.path.lexists(state/'circuit-breaker.json') and not os.path.lexists(state/inventory.PENDING))
    rows = [summary(c) for c in capsules]
    digest = selection_hash(rows)
    require(digest == bundle['selectionHash'] and all(c['authority'] == scope for c in capsules))
    pins = {c['entitlementId']:dict(commandId=c['commandId'],sha256=inventory.digest(inventory.canonical(c))) for c in capsules}
    if 'replacementSelection' in policy:
        require(policy['replacementSelection'] == pins and policy['replacementAuthority'] == scope)
        return verified_selection(policy, root, state)
    require(not enrollment.load(state)[1]['entries'])
    if policy.get('panelRecoveryEnabled'):
        from replacement_restore import panel_status
        require(panel_status(bridge,policy)=='empty')
    for row in rows:
        require(bridge.cutoff(row['protocol'],row['expiresAt']) == row['providerExpiryDate'])
    vmess = next((c['account'] for c in capsules if c['account']['protocol']=='vmess'), None)
    if vmess:
        from replacement_vmess_candidate import build_candidate, tagged_baseline, verify_loaded_users
        from replacement_restore import _publish_config
        original_config = bridge.CONFIG.read_text()
        tagged = tagged_baseline(original_config, vmess)
        if tagged != original_config:
            _publish_config(bridge, tagged, lambda: require(bridge.CONFIG.read_text() == original_config))
        verify_loaded_users(build_candidate(tagged, vmess, vmess['expiry']),vmess,before_activation=True)
    policy.update(replacementAuthority=scope, replacementSelection=pins, replacementSelectionHash=digest, replacementRestoreEnabled=True)
    if 'replacement-restore' not in policy['allowedActions']:
        policy['allowedActions'].append('replacement-restore')
    if not os.path.lexists(root/'replacement-inputs'):
        with tempfile.TemporaryDirectory(dir=root, prefix='.batch-') as tmp:
            folder = Path(tmp)/'replacement-inputs'
            folder.mkdir(mode=0o700)
            for c in capsules:
                enrollment.write(folder/(c['entitlementId']+'.json'), c)
            verified_selection(policy, Path(tmp), state)
            os.rename(folder, root/'replacement-inputs')
    # A previous attempt may have published the directory just before interruption.
    # Only adopt it if every file matches the incoming bundle, including secrets.
    verified_selection(policy, root, state)
    enrollment.sync_directory(root)
    require(enrollment.read(bridge.POLICY) == original)
    enrollment.write(bridge.POLICY, policy)
    return verified_selection(load_json(enrollment.read(bridge.POLICY)),root,state)


if __name__ == '__main__':
    import bridge
    try:
        os.umask(0o077)
        root = Path(__file__).absolute().parent
        require(root in (Path('/root/wiralink-lab'), Path('/root/nusalink-lab')) and root.resolve() == root)
        bridge.STATE, bridge.POLICY = root/'state', root/'policy.json'
        raw = sys.stdin.buffer.read(MAX_TOTAL_BYTES+1)
        require(os.geteuid() == 0 and len(raw) <= MAX_TOTAL_BYTES)
        with bridge.mutation_lock():
            digest = provision(bridge, load_json(raw))
        print(json.dumps({'selectionHash':digest}))
    except Exception:
        sys.exit('REPLACEMENT_BATCH_UNCONFIRMED')
