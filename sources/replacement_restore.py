"""Stage one selected entitlement under the shared node lock, with access closed.

No SSH login or Xray client is published here. The caller must authenticate the
backup, prove the account namespace vacant, and supply current panel terms. A
separate activation step must check eligibility again. A crash leaves the normal
node circuit breaker in place; a second invocation cannot clear or replay it.
"""
import copy
import base64
import json
import os
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path

import managed_expiry_enrollment as enrollment
import managed_expiry_inventory as inventory
from recovery_guard import validate_snapshot
from replacement_quota import stage_checkpoint, verify_replacement_quota
from quota_reconciliation import state_fingerprint
from xray_loaded_config import legacy_writer_guard


def _uuid(value):
    require(isinstance(value, str) and str(uuid.UUID(value)) == value)


def _selected_material(bridge, policy, eid, command):
    _uuid(eid)
    _uuid(command)
    selected = policy['replacementSelection'][eid]
    require(selected['commandId'] == command)
    raw = enrollment.read(bridge.POLICY.parent/'replacement-inputs'/(eid+'.json'))
    require(inventory.digest(raw) == selected['sha256'])
    material = json.loads(raw)
    require(material['authority'] == policy['replacementAuthority'] and material['entitlementId'] == eid
            and material['commandId'] == command)
    return material


def _replacement_request(bridge, request, policy, scope):
    """Validate the complete handover envelope before touching node state.

    The SSH channel is authenticated, but request data is still untrusted. In
    particular, the receipt terms and the recovery snapshot must agree with
    the node's pinned replacement authority; a caller cannot choose a path or
    a different identity through this action.
    """
    required = {'version','action','commandId','installationId','backupSetId','sourceId','sourceRevision',
                'host','port','machineId','publicKey','entitlementId','nodeId','protocol','remoteUsername',
                'providerExpiryDate','expiresAt','ipLimit','quotaBytes','username','targetExpiresAt','panelCredential'}
    if request.get('protocol') == 'vmess':
        required.update(('usedBytes','quotaPeriodId','quotaStateFingerprint','panelCheckpoint'))
    require(set(request) == required and request['version'] == 1 and request['action'] == 'replacement-restore')
    for key in ('commandId','installationId','backupSetId','sourceId','entitlementId','nodeId'):
        _uuid(request[key])
    require(request['sourceId'] == scope['sourceId'] and request['nodeId'] == scope['nodeId']
            and request['installationId'] == scope['installationId'] and request['backupSetId'] == scope['backupSetId']
            and request['sourceRevision'] == scope['sourceRevision'] and request['host'] == scope['host']
            and request['machineId'] == scope['machineId'] and request['protocol'] in ('ssh','vmess')
            and request['remoteUsername'] == request['username'] and request['expiresAt'] == request['targetExpiresAt'])
    require(type(request['port']) is int and request['port'] == scope['port'] and request['publicKey'] == scope['publicKey']
            and type(request['sourceRevision']) is int)
    material = _selected_material(bridge,policy,request['entitlementId'],request['commandId'])
    require(isinstance(material, dict) and set(material) == {'authority','entitlementId','commandId','account',
        'providerExpiryDate','expiresAt','ipLimit','archivedIpLimit','quota'})
    require(material['authority'] == scope and material['entitlementId'] == request['entitlementId']
            and material['commandId'] == request['commandId'] and material['providerExpiryDate'] == request['providerExpiryDate']
            and material['expiresAt'] == request['expiresAt'] and material['ipLimit'] == request['ipLimit']
            and material['archivedIpLimit'] == request['ipLimit'])
    account = material['account']
    protocol, name, credential = validate_snapshot(account)
    require(request['panelCredential'] == credential and bridge.cutoff(protocol,request['expiresAt']) == account['expiry'])
    require(protocol == request['protocol'] and name == request['username'] and account.get('access') in ('active','resume')
            and account.get('expiry') == request['providerExpiryDate']
            and account.get('entitlementExpiresAt') == request['expiresAt']
            and type(request['ipLimit']) is int and request['ipLimit'] > 0)
    if protocol == 'ssh':
        require(request['quotaBytes'] is None and material['quota'] is None)
    else:
        quota = material['quota']
        require(type(request['quotaBytes']) is int and request['quotaBytes'] > 0 and isinstance(quota, dict)
                and set(quota) == {'archivedBase64','expected_fingerprint','panel','limit_bytes','vendor_limit','vendor_usage'})
        require(quota['limit_bytes'] == request['quotaBytes'] and quota['vendor_limit'] == request['quotaBytes']
                and isinstance(quota['archivedBase64'], str) and len(quota['archivedBase64']) <= 90000)
        require(request['quotaPeriodId'] == account.get('quotaPeriodId') and type(request['usedBytes']) is int
                and request['usedBytes'] == quota['panel']['usedBytes'] and request['quotaStateFingerprint'] == quota['expected_fingerprint']
                and inventory.canonical(request['panelCheckpoint']) == inventory.canonical(quota['panel']))
    return material


def _write_text(path, text):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name('.replacement-' + path.name + '-' + uuid.uuid4().hex)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        temporary.unlink(missing_ok=True)


def _publish_config(bridge, candidate, check_deadline):
    """Publish the reviewed candidate while retaining the replacement fence."""
    config = bridge.CONFIG
    original = config.read_text()
    require(candidate != original and config.is_file() and not config.is_symlink())
    metadata = config.stat()
    temporary = config.with_name('.replacement-config-' + uuid.uuid4().hex + '.json')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(candidate)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, stat.S_IMODE(metadata.st_mode))
        os.chown(temporary, metadata.st_uid, metadata.st_gid)
        bridge.run(['/usr/local/bin/xray', 'run', '-test', '-config', str(temporary)])
        require(config.read_text() == original)
        check_deadline()
        os.replace(temporary, config)
        bridge.sync_directory(config.parent)
        result = bridge.subprocess.run(['systemctl', 'restart', 'xray.service'], capture_output=True, timeout=60)
        require(result.returncode == 0 and bridge.service_ok() and config.read_text() == candidate)
    finally:
        temporary.unlink(missing_ok=True)


def _restore_ssh_closed(bridge, account):
    """Create the account with login closed until all projections are ready."""
    bridge.guard(account, bridge.CONFIG)
    username = account['username']
    if bridge.observed('ssh', username)['present']:
        raise ValueError('REPLACEMENT_NAMESPACE_OCCUPIED')
    require(bridge.subprocess.run(['getent', 'group', username], capture_output=True, timeout=10).returncode == 2)
    bridge.run(['groupadd', username])
    # Set an expired account from birth. chpasswd can unlock a password, so
    # a subsequent password lock alone is not a crash-safe access barrier.
    bridge.run(['useradd', '-e', '1970-01-02', '-s', '/bin/false', '-M', '-g', username, username])
    bridge.run(['chpasswd'], input=username + ':' + account['data']['password'] + '\n')
    require(bridge.observed('ssh', username) == {'present':True,'expiry':'1970-01-02'}
            and bridge.guard(account, bridge.CONFIG) == 'present')


def _activate(bridge, account, request, record):
    protocol, username = account['protocol'], account['username']
    quota = record['quota']
    if protocol == 'vmess':
        limit_bytes = quota['limitBytes']
        used_bytes = quota['usedBytes']
        if limit_bytes % (1024 ** 3) != 0:
            raise ValueError('REPLACEMENT_QUOTA_LIMIT_UNCONFIRMED')
        quota_gib = limit_bytes // (1024 ** 3)
        _write_text(Path('/etc') / protocol / username, str(limit_bytes))
        _write_text(Path('/etc/limit') / protocol / username, str(used_bytes))
        limit_path = Path('/etc/kyt/limit') / protocol / 'ip' / username
        _write_text(limit_path, str(request['ipLimit']))
        bridge.update_db(protocol, username, account['expiry'], request['ipLimit'], quota_gib, account)
        bridge.verify_limits(protocol, username, request['ipLimit'], quota_gib)
        require((Path('/etc/limit') / protocol / username).read_text() == str(used_bytes))
        from replacement_vmess_candidate import build_candidate, verify_loaded_users
        candidate = build_candidate(bridge.CONFIG.read_text(), account, account['expiry'])
        _publish_config(bridge, candidate, lambda: require(bridge.cutoff(protocol,request['expiresAt']) == account['expiry']))
        verify_loaded_users(candidate,account)
    else:
        _restore_ssh_closed(bridge, account)
        _write_text(Path('/etc/kyt/limit') / protocol / 'ip' / username, str(request['ipLimit']))
        bridge.update_db(protocol, username, account['expiry'], request['ipLimit'], 0, account)
        bridge.verify_limits(protocol, username, request['ipLimit'], 0)
        require(bridge.cutoff(protocol,request['expiresAt']) == account['expiry'])
        bridge.run(['usermod', '-e', account['expiry'], username])
    require(bridge.observed(protocol, username).get('present') is True
            and bridge.observed(protocol, username).get('expiry') == account['expiry'])
    bridge.verify_limits(protocol, username, request['ipLimit'], 0 if protocol == 'ssh' else quota_gib)
    require(bridge.guard(account, bridge.CONFIG) == 'present')
    observed = bridge.observed(protocol, username)
    require(observed.get('present') is True and observed.get('expiry') == account['expiry'])
    return observed


def publish_receipt(state, lock_fd, intent, digest, result):
    """Prepare receipt bytes at the breaker name, then move them to the command
    name atomically. No reader can observe success while that breaker remains.
    A stopped transaction before the rename stays fenced and is not replayed.
    """
    enrollment.assert_held_lock(lock_fd)
    command, entitlement = result['commandId'], result['entitlementId']
    _uuid(command)
    _uuid(entitlement)
    owner = json.loads(intent)
    require(owner.get('reason') == 'REPLACEMENT_STAGE_IN_PROGRESS' and owner['commandId'] == command
            and owner['entitlementId'] == entitlement and result['action'] == 'replacement-restore')
    fence = state/'circuit-breaker.json'
    dest = state/('command-'+command+'.json')
    require(enrollment.read(fence) == intent)
    receipt = {'hash':digest,'status':'succeeded','result':result}
    require(json.loads(enrollment.read(dest)) == {'hash':digest,'status':'dispatching'})
    enrollment.write(fence, receipt)
    os.replace(fence, dest)
    enrollment.sync_directory(state)
    require(enrollment.read(dest) == inventory.canonical(receipt))


def handle_restore(bridge, request, *, request_hash):
    """Restore one selected account and publish a receipt, or retain the fence."""
    from node_identity import validate
    from managed_expiry import verify_retired_absence
    from vendor_guard import verify_vendor_manifest
    enrollment.assert_held_lock(bridge._LOCK_FD)
    policy = json.loads(enrollment.read(bridge.POLICY))
    machine = Path('/etc/machine-id').read_text().strip()
    validate(policy, machine)
    scope = policy.get('replacementAuthority')
    require(policy.get('replacementRestoreEnabled') is True and isinstance(scope, dict)
            and 'replacement-restore' in policy.get('allowedActions', []))
    material = _replacement_request(bridge, request, policy, scope)
    account = material['account']
    verify_vendor_manifest(Path(policy['vendorManifest']))
    protocol, username, _ = validate_snapshot(account)
    verify_retired_absence(account, bridge.CONFIG)
    quota = material['quota']
    if protocol == 'vmess':
        quota = dict(quota)
        quota['archived_raw'] = base64.b64decode(quota.pop('archivedBase64'), validate=True)
        from replacement_vmess_candidate import build_candidate, verify_loaded_users
        candidate = build_candidate(bridge.CONFIG.read_text(), account, account['expiry'])
        verify_loaded_users(candidate,account,before_activation=True)
    command_path = bridge.STATE / ('command-' + request['commandId'] + '.json')
    require(not os.path.lexists(command_path))
    record = stage(bridge.STATE, bridge.POLICY, bridge._LOCK_FD, authority=scope,
                       command=request['commandId'], entitlement=request['entitlementId'], account=account,
                       expires_at=request['expiresAt'], ip_limit=request['ipLimit'], archived_ip_limit=request['ipLimit'],
                       quota=quota)
    fence = bridge.STATE / 'circuit-breaker.json'
    intent = enrollment.read(fence)
    require(json.loads(intent)['commandId'] == request['commandId'])
    bridge.save(command_path, {'hash':request_hash,'status':'dispatching'})
    observed = _activate(bridge, account, request, record)
    result = {'action':'replacement-restore','commandId':request['commandId'],'installationId':scope['installationId'],
                  'backupSetId':scope['backupSetId'],'sourceId':scope['sourceId'],'sourceRevision':scope['sourceRevision'],
                  'host':scope['host'],'port':scope['port'],'machineId':scope['machineId'],'publicKey':request['publicKey'],
                  'entitlementId':request['entitlementId'],'nodeId':scope['nodeId'],'protocol':protocol,
                  'remoteUsername':username,'providerExpiryDate':observed['expiry'],'expiresAt':request['expiresAt'],
                  'access':'active','verified':True,'ipLimit':request['ipLimit'],
                  'quotaBytes':request['quotaBytes']}
    if protocol == 'vmess':
        raw = enrollment.read(bridge.STATE / ('quota-' + request['entitlementId'] + '.json'))
        ledger = json.loads(raw)
        require(state_fingerprint(raw) == request['quotaStateFingerprint'] and ledger == request['panelCheckpoint'])
        result.update(usedBytes=ledger['usedBytes'], quotaPeriodId=ledger['periodId'],quotaStateFingerprint=state_fingerprint(raw))
    require(enrollment.read(fence) == intent and bridge.cutoff(protocol,request['expiresAt']) == observed['expiry'])
    publish_receipt(bridge.STATE,bridge._LOCK_FD,intent,request_hash,result)
    return result


def handle_stage(bridge, request, *, root=Path('/')):
    """Bridge entry for metadata only. The caller cannot supply archive files or
    paths. A separately verified local selection pins the exact private capsule
    for this command and entitlement. No stage result is a restore receipt.
    """
    from managed_expiry import verify_retired_absence
    from node_identity import validate
    from replacement_vmess_candidate import build_candidate
    from vendor_guard import verify_vendor_manifest

    enrollment.assert_held_lock(bridge._LOCK_FD)
    require(set(request) == {'version','action','commandId','entitlementId','protocol','username'}
            and request['version'] == 1 and request['action'] == 'replacement-stage')
    eid, command = (request[k] for k in ('entitlementId','commandId'))
    require(all(str(uuid.UUID(i)) == i for i in (eid,command)))
    policy = json.loads(enrollment.read(bridge.POLICY))
    validate(policy, (root/'etc/machine-id').read_text().strip())
    require(policy.get('mutations') is True and 'replacement-stage' in policy.get('allowedActions', []))
    verify_vendor_manifest(Path(policy['vendorManifest']))
    scope = policy['replacementAuthority']
    material = _selected_material(bridge,policy,eid,command)
    account = material['account']
    protocol, name, _ = validate_snapshot(account)
    require((protocol,name) == (request['protocol'],request['username']) and
            material['providerExpiryDate'] == account['expiry'] == bridge.cutoff(protocol,material['expiresAt']))
    verify_retired_absence(account,bridge.CONFIG,root=root)
    quota = material['quota']
    if protocol == 'vmess':
        build_candidate(bridge.CONFIG.read_text(),account,account['expiry'])
        quota = dict(quota)
        quota['archived_raw'] = base64.b64decode(quota.pop('archivedBase64'),validate=True)
    record = stage(bridge.STATE,bridge.POLICY,bridge._LOCK_FD,authority=scope,command=command,
                   entitlement=eid,account=account,expires_at=material['expiresAt'],ip_limit=material['ipLimit'],
                   archived_ip_limit=material['archivedIpLimit'],quota=quota)
    return {'version':1,'action':'replacement-stage','phase':record['phase'],'commandId':command,'entitlementId':eid}


def require(condition):
    if not condition:
        raise ValueError('REPLACEMENT_STAGE_UNCONFIRMED')


def stage(state, policy_path, lock_fd, *, authority, command, entitlement, account,
          expires_at, ip_limit, archived_ip_limit, quota=None):
    enrollment.assert_held_lock(lock_fd)
    legacy_writer_guard(state)
    for identifier in (command, entitlement, authority['nodeId'], authority['installationId'],
                       authority['sourceId'], authority['backupSetId']):
        require(str(uuid.UUID(identifier)) == identifier)
    require(authority['sourceId'] != authority['nodeId'])
    policy_raw = enrollment.read(policy_path)
    policy = json.loads(policy_raw)
    require(all(policy.get(k) == authority[k] for k in ('installationId','nodeId','host','machineId')))
    require(policy.get('replacementAuthority') == authority and policy.get('managedExpiryEnabled') is True
            and policy.get('mutations') is True and not os.path.lexists(state / inventory.PENDING))
    protocol, name, _ = validate_snapshot(account)
    deadline = datetime.fromisoformat(expires_at.replace('Z','+00:00'))
    require(deadline.tzinfo is not None and deadline > datetime.now(timezone.utc)
            and protocol in ('vmess','ssh') and account.get('access') in ('active','resume')
            and account.get('entitlementExpiresAt') is not None
            and datetime.fromisoformat(account['entitlementExpiresAt'].replace('Z','+00:00')) == deadline
            and type(ip_limit) is int and type(archived_ip_limit) is int and ip_limit == archived_ip_limit and ip_limit > 0)
    before, current, accounts = enrollment.load(state)
    require(entitlement not in current['entries'] and all(entry['username'] != name for entry in current['entries'].values()))
    after = copy.deepcopy(current)
    after['entries'][entitlement] = dict(state='managed', protocol=protocol, username=name)
    after['generation'] += 1
    raw = inventory.canonical(account)
    inventory.validate(after, {**accounts, entitlement:raw})
    next_policy = copy.deepcopy(policy)
    limiter = 'sshLimiterEntitlements' if protocol == 'ssh' else 'xrayLimiterEntitlements'
    ids = next_policy[limiter]
    require(isinstance(ids,list) and entitlement not in ids and len(ids) < inventory.MAX_ACCOUNTS)
    ids.append(entitlement)
    if protocol == 'vmess':
        require(quota is not None and next_policy.get('quotaCollectorExclusive') is True)
        archived_raw = quota['archived_raw']
        require(type(archived_raw) is bytes and len(archived_raw) <= 65536 and
                state_fingerprint(archived_raw) == quota['expected_fingerprint'])
        verify_replacement_quota(entitlement, account, archived=json.loads(archived_raw),
                                 **{k:quota[k] for k in ('panel','limit_bytes','vendor_limit','vendor_usage')})
        collectors = next_policy['quotaEntitlements']
        require(isinstance(collectors,dict) and entitlement not in collectors and name not in collectors.values() and len(collectors)<inventory.MAX_ACCOUNTS)
        collectors[entitlement] = name
    else:
        require(quota is None)
    fence = state / 'circuit-breaker.json'
    checkpoint = state / ('replacement-staged-' + entitlement + '.json')
    for path in (checkpoint,state / ('replacement-aborted-' + command + '.json'),state / ('account-' + entitlement + '.json'),state / ('restriction-account-' + entitlement + '.json'),
                 state / ('quota-' + entitlement + '.json')):
        require(not os.path.lexists(path))
    command_path = state / ('command-' + command + '.json')
    require(not os.path.lexists(command_path))
    # Keep only hashes in the intent. Recovery gets the original metadata from
    # trusted inputs and refuses rollback if any post-stage file has advanced.
    intent = dict(reason='REPLACEMENT_STAGE_IN_PROGRESS',commandId=command,entitlementId=entitlement,
                  beforePolicy=inventory.digest(policy_raw),beforeInventory=inventory.digest(before),
                  afterPolicy=inventory.digest(inventory.canonical(next_policy)),
                  afterInventory=inventory.digest(inventory.canonical(after)),account=inventory.digest(raw),
                  quota=inventory.digest(archived_raw) if quota is not None else None)
    enrollment.write(fence,intent)
    # All cooperating writers recognize this exact breaker, including after process death.
    evidence = stage_checkpoint(state, entitlement, account, **quota) if quota is not None else None
    enrollment.write(state / ('account-' + entitlement + '.json'),account)
    require(enrollment.read(policy_path) == policy_raw and enrollment.read(state/inventory.FILENAME) == before)
    enrollment.write(state/inventory.FILENAME,after)
    enrollment.write(policy_path,next_policy)
    require(enrollment.load(state)[1] == after and json.loads(enrollment.read(policy_path)) == next_policy)
    require(enrollment.read(state / ('account-' + entitlement + '.json')) == raw)
    record = dict(commandId=command,entitlementId=entitlement,authority=authority,ipLimit=ip_limit,
                  quota=evidence, phase='metadata-staged', expiresAt=expires_at)
    enrollment.write(checkpoint,record)
    require(json.loads(enrollment.read(checkpoint)) == record and json.loads(enrollment.read(fence)) == intent)
    # Do not release the breaker here: the live vendor limit, projection and
    # access state are not yet published. Activation must consume this generation.
    return record


def rollback_unpublished(state, policy_path, lock_fd, *, command, entitlement,
                         before_policy, before_inventory, confirm_absent):
    """Undo only stage-owned metadata while the same fence still holds. The
    trusted node observer must verify absence from OS/vendor *and* runtime.
    Never roll back a completed stage or delete evolved accounting evidence.
    """
    enrollment.assert_held_lock(lock_fd)
    require(all(str(uuid.UUID(i)) == i for i in (command,entitlement)))
    fence = state/'circuit-breaker.json'
    record = json.loads(enrollment.read(fence))
    require(record.get('reason') == 'REPLACEMENT_STAGE_IN_PROGRESS' and record.get('commandId') == command
            and record.get('entitlementId') == entitlement and not os.path.lexists(state/('replacement-staged-'+entitlement+'.json'))
            and not os.path.lexists(state/('command-'+command+'.json')))
    originals = [(policy_path, before_policy,'beforePolicy','afterPolicy'),
                 (state/inventory.FILENAME,before_inventory,'beforeInventory','afterInventory')]
    for path,raw,old,new in originals:
        require(inventory.digest(raw) == record[old] and inventory.digest(enrollment.read(path)) in (record[old],record[new]))
    # Staging only changes these two JSON objects. Restore their *exact* bytes
    # on rollback (source policy/inventory need not use canonical formatting).
    files = [(state/('account-'+entitlement+'.json'),'account'),(state/('quota-'+entitlement+'.json'),'quota')]
    for path,key in files:
        if os.path.lexists(path):
            require(inventory.digest(enrollment.read(path)) == record[key])
    require(confirm_absent() is True)
    for path,raw,old,_ in originals:
        if inventory.digest(enrollment.read(path)) != record[old]:
            import tempfile
            with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as out:
                temp=out.name
                try:
                    out.write(raw); out.flush(); os.fsync(out.fileno())
                except BaseException:
                    os.unlink(temp); raise
            try:
                os.replace(temp,path); enrollment.sync_directory(path.parent)
            finally:
                if os.path.exists(temp): os.unlink(temp)
    for path,_ in files:
        path.unlink(missing_ok=True)
    enrollment.sync_directory(state)
    require(all(enrollment.read(path)==raw for path,raw,_,_ in originals))
    enrollment.load(state)
    require(json.loads(enrollment.read(fence))==record)
    enrollment.write(state/('replacement-aborted-'+command+'.json'),dict(commandId=command,entitlementId=entitlement,phase='aborted-before-access'))
    fence.unlink(); enrollment.sync_directory(state)
