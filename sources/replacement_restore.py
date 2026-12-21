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
import re
import stat
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path

import managed_expiry_enrollment as enrollment
import managed_expiry_inventory as inventory
from recovery_guard import validate_snapshot
from replacement_quota import stage_checkpoint, verify_replacement_quota
from quota_reconciliation import state_fingerprint
from xray_loaded_config import legacy_writer_guard


def _uuid(value):
    require(isinstance(value, str) and str(uuid.UUID(value)) == value)


def hybrid_unmanaged_only(state, policy):
    """For registration only. Vendor customers still make this an occupied restore target."""
    _, current, accounts = enrollment.load(state)
    return (policy.get('hybrid') is True and 'panelSelectionHash' not in policy
            and 'replacementSelection' not in policy and 'managedExpiryHistorySha256' not in policy
            and not current['entries'] and not accounts and not any(state.glob('command-*.json'))
            and not os.path.lexists(state/inventory.PENDING) and not os.path.lexists(state/'managed-expiry-history.json'))

def panel_status(bridge, policy):
    """The vendor can create customers outside the managed inventory."""
    if policy.get('panelRecoveryEnabled') is not True or 'replacementSelection' in policy:
        return 'disabled'
    state = bridge.STATE
    _, current, _ = enrollment.load(state)
    pinned = 'panelSelectionHash' in policy
    known = {(v['protocol'], v['username']) for v in current['entries'].values()}
    if (not pinned and (known or any(state.glob('command-*.json')))) or os.path.lexists(state/inventory.PENDING):
        return 'occupied'
    for protocol in bridge.MARKERS:
        folder = Path('/etc')/protocol
        db = folder/('.'+protocol+'.db')
        if db.exists():
            for line in db.read_text().splitlines():
                fields = line.split()
                if fields and fields[0] in bridge.MARKERS.values() and (len(fields)<2 or (protocol,fields[1]) not in known):
                    return 'occupied'
        limits = Path('/etc/kyt/limit')/protocol/'ip'
        if limits.exists() and any((protocol,x.name) not in known for x in limits.iterdir() if x.is_file()):
            return 'occupied'
    for path in (Path('/etc/xray/.lock.db'),Path('/etc/xray/.userall.db')):
        if path.exists():
            for fields in map(str.split,path.read_text().splitlines()):
                if fields and fields[0] in bridge.MARKERS.values() and (len(fields)<2 or not any(name==fields[1] for _,name in known)):
                    return 'occupied'
    config = json.loads('\n'.join(line for line in bridge.CONFIG.read_text().splitlines() if not line.lstrip().startswith(('#','//'))))
    for inbound in config['inbounds']:
        clients = inbound.get('settings',{}).get('clients',[])
        if sum('email' not in client for client in clients)>1 or any('email' in client and (inbound['protocol'],client['email']) not in known for client in clients):
            return 'occupied'
    return 'pinned' if pinned else 'empty'


def panel_material(bridge, policy, request, scope):
    proof = request['recovery']
    require(set(proof)=={'holds','unlockAt','progress','refresh','selectionHash'} and re.fullmatch('[a-f0-9]{64}',proof['selectionHash']))
    holds = proof['holds']
    require(holds==sorted(set(holds)) and set(holds)<={'admin','expiry','quota','ip_limit'})
    require(('ip_limit' in holds)==(proof['unlockAt'] is not None))
    if 'ip_limit' in holds:
        require(datetime.fromisoformat(proof['unlockAt'].replace('Z','+00:00')).tzinfo is not None)
    deadline = datetime.fromisoformat(request['expiresAt'].replace('Z','+00:00'))
    now = datetime.now(timezone.utc)
    require(deadline.tzinfo is not None and (deadline<=now)==('expiry' in holds) and deadline>=now-timedelta(days=30))
    protocol, name, key = request['protocol'],request['username'],request['panelCredential']
    local = deadline.astimezone(timezone.utc if protocol=='ssh' else bridge.WIB)
    expiry = (local.date()+timedelta(days=int(bool(local.hour or local.minute or local.second or local.microsecond)))).isoformat()
    require(expiry==request['providerExpiryDate'] and type(request['ipLimit']) is int and 0<=request['ipLimit']<=2147483647)
    account = dict(protocol=protocol,username=name,expiry=expiry,access='active',entitlementExpiresAt=request['expiresAt'],data={'password':key})
    if protocol=='vmess':
        _uuid(key)
        require(sorted(request['anchors'])==sorted(['#vmess','#vmessgrpc','#vmesshttpupgrade','#vmesxhttp']))
        entry = '},'+json.dumps(dict(id=key,alterId=0,email=name),separators=(',',': '))[:-1]+'\n'
        account.update(data={'uuid':key},blocks=[dict(anchor=a,marker=f'### {name} {expiry}\n',entry=entry) for a in request['anchors']])
    validate_snapshot(account)
    quota = None
    limit = request['quotaBytes']
    if limit is not None:
        require(protocol=='vmess' and type(limit) is int and 0<limit<=8388607*2**30 and limit%2**30==0)
        require(type(proof['progress']) is int and type(proof['refresh']) is int and 0<=proof['progress']<proof['refresh'])
        checkpoint = request['panelCheckpoint']
        raw = inventory.canonical(checkpoint)
        require(state_fingerprint(raw)==request['quotaStateFingerprint'] and checkpoint['usedBytes']==request['usedBytes'])
        account.update(quotaPeriodId=request['quotaPeriodId'],quotaProgressDays=proof['progress'],quotaRefreshDays=proof['refresh'])
        quota = dict(panel=checkpoint,limit_bytes=limit,vendor_limit=limit,vendor_usage=request['usedBytes'],exhausted='quota' in holds)
        verify_replacement_quota(request['entitlementId'],account,archived=checkpoint,**quota)
        quota.update(archivedBase64=base64.b64encode(raw).decode(),expected_fingerprint=state_fingerprint(raw))
    else:
        require(proof['progress'] is None and proof['refresh'] is None and 'quota' not in holds)
    status = panel_status(bridge,policy)
    require(status in ('empty','pinned') and all(policy.get(k)==scope[k] for k in ('host','nodeId','installationId','machineId')))
    require(scope['sourceId']!=scope['nodeId'] and not os.path.lexists(bridge.STATE/'circuit-breaker.json'))
    if status=='pinned':
        require(policy['replacementAuthority']==scope and policy['panelSelectionHash']==proof['selectionHash'])
    else:
        require('replacementAuthority' not in policy)
        policy.update(replacementAuthority=scope,panelSelectionHash=proof['selectionHash'])
        enrollment.write(bridge.POLICY,policy)
    return dict(account=account,quota=quota)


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
    evidence = 'panelFenceId' if 'recovery' in request and 'panelFenceId' in request else 'backupSetId'
    required = {'version','action','commandId','installationId',evidence,'sourceId','sourceRevision',
                'host','port','machineId','publicKey','entitlementId','nodeId','protocol','remoteUsername',
                'providerExpiryDate','expiresAt','ipLimit','quotaBytes','username','targetExpiresAt','panelCredential'}
    if 'recovery' in request:
        required.add('recovery')
        if request['protocol']=='vmess':
            required.add('anchors')
    if request.get('protocol') == 'vmess' and ('recovery' not in request or request['quotaBytes'] is not None):
        required.update(('usedBytes','quotaPeriodId','quotaStateFingerprint','panelCheckpoint'))
    require(set(request) == required and request['version'] == 1 and request['action'] == 'replacement-restore')
    for key in ('commandId','installationId',evidence,'sourceId','entitlementId','nodeId'):
        _uuid(request[key])
    require(request['sourceId'] == scope['sourceId'] and request['nodeId'] == scope['nodeId']
            and request['installationId'] == scope['installationId'] and request[evidence] == scope[evidence]
            and request['sourceRevision'] == scope['sourceRevision'] and request['host'] == scope['host']
            and request['machineId'] == scope['machineId'] and request['protocol'] in ('ssh','vmess')
            and request['remoteUsername'] == request['username'] and request['expiresAt'] == request['targetExpiresAt'])
    require(type(request['port']) is int and request['port'] == scope['port'] and request['publicKey'] == scope['publicKey']
            and type(request['sourceRevision']) is int)
    if 'recovery' in request:
        return panel_material(bridge,policy,request,scope)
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
            and type(request['ipLimit']) is int and 0 <= request['ipLimit'] <= 2147483647)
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
    holds=request.get('recovery',{}).get('holds',[])
    quota = record['quota'] or dict(limitBytes=0,usedBytes=0)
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
        if holds:
            verify_loaded_users(candidate,account,before_activation=True)
            if bridge.vendor_engine()[0]:
                path,lines,matches=bridge.vendor_lock_row(account)
                require(not matches)
                lines.insert(lines.index('#vmess\n')+1,f"### {username} {account['expiry']} {account['data']['uuid']}\n")
                _write_text(path,''.join(lines))
                require(len(bridge.vendor_lock_row(account)[2])==1)
                account['vendorLockOwned']=True
            require(not bridge.observed(protocol,username)['present'])
            return {'expiry':account['expiry']}
        _publish_config(bridge, candidate, lambda: require(bridge.cutoff(protocol,request['expiresAt']) == account['expiry']))
        verify_loaded_users(candidate,account)
    else:
        _restore_ssh_closed(bridge, account)
        _write_text(Path('/etc/kyt/limit') / protocol / 'ip' / username, str(request['ipLimit']))
        bridge.update_db(protocol, username, account['expiry'], request['ipLimit'], 0, account)
        bridge.verify_limits(protocol, username, request['ipLimit'], 0)
        if holds:
            account['sshLockFingerprint']=bridge.fingerprint('!'+bridge.shadow_hash(username))
            bridge.run(['usermod','-L',username])
            require(bridge.owned_lock(account))
        else:
            require(bridge.cutoff(protocol,request['expiresAt']) == account['expiry'])
        bridge.run(['usermod', '-e', account['expiry'], username])
    require(bridge.observed(protocol, username).get('present') is True
            and bridge.observed(protocol, username).get('expiry') == account['expiry'])
    bridge.verify_limits(protocol, username, request['ipLimit'], 0 if protocol == 'ssh' else quota_gib)
    require(bridge.guard(account, bridge.CONFIG,allow_locked=bool(holds)) == 'present')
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
    require(policy.get('mutations') is True and policy.get('managedExpiryEnabled') is True and not os.path.lexists(bridge.STATE/'circuit-breaker.json'))
    legacy_writer_guard(bridge.STATE)
    verify_vendor_manifest(Path(policy['vendorManifest']))
    evidence = 'panelFenceId' if 'recovery' in request and 'panelFenceId' in request else 'backupSetId'
    if 'recovery' in request:
        require(policy.get('panelRecoveryEnabled') is True)
        scope={k:request[k] for k in ('host','port','machineId','installationId','nodeId','sourceId','sourceRevision',evidence,'publicKey')}
    else:
        require(policy.get('replacementRestoreEnabled') is True and isinstance(scope, dict)
                and 'replacement-restore' in policy.get('allowedActions', []))
    material = _replacement_request(bridge, request, policy, scope)
    account = material['account']
    verify_vendor_manifest(Path(policy['vendorManifest']))
    protocol, username, _ = validate_snapshot(account)
    verify_retired_absence(account, bridge.CONFIG)
    quota = material['quota']
    if quota is not None:
        quota = dict(quota)
        quota['archived_raw'] = base64.b64decode(quota.pop('archivedBase64'), validate=True)
    if protocol=='vmess':
        from replacement_vmess_candidate import build_candidate, verify_loaded_users, tagged_baseline
        original=bridge.CONFIG.read_text()
        tagged=tagged_baseline(original,account)
        if tagged!=original:
            _publish_config(bridge,tagged,lambda:require(bridge.CONFIG.read_text()==original))
        candidate = build_candidate(bridge.CONFIG.read_text(), account, account['expiry'])
        verify_loaded_users(candidate,account,before_activation=True)
    command_path = bridge.STATE / ('command-' + request['commandId'] + '.json')
    require(not os.path.lexists(command_path))
    record = stage(bridge.STATE, bridge.POLICY, bridge._LOCK_FD, authority=scope,
                       command=request['commandId'], entitlement=request['entitlementId'], account=account,
                       expires_at=request['expiresAt'], ip_limit=request['ipLimit'], archived_ip_limit=request['ipLimit'],
                       quota=quota,recovery=request.get('recovery'))
    fence = bridge.STATE / 'circuit-breaker.json'
    intent = enrollment.read(fence)
    require(json.loads(intent)['commandId'] == request['commandId'])
    bridge.save(command_path, {'hash':request_hash,'status':'dispatching'})
    observed = _activate(bridge, account, request, record)
    result = {'action':'replacement-restore','commandId':request['commandId'],'installationId':scope['installationId'],
                  evidence:scope[evidence],'sourceId':scope['sourceId'],'sourceRevision':scope['sourceRevision'],
                  'host':scope['host'],'port':scope['port'],'machineId':scope['machineId'],'publicKey':request['publicKey'],
                  'entitlementId':request['entitlementId'],'nodeId':scope['nodeId'],'protocol':protocol,
                  'remoteUsername':username,'providerExpiryDate':observed['expiry'],'expiresAt':request['expiresAt'],
                  'access':'active','verified':True,'ipLimit':request['ipLimit'],
                  'quotaBytes':request['quotaBytes']}
    if 'recovery' in request:
        result['recovery']=request['recovery']
        holds=request['recovery']['holds']
        if holds:
            from restriction_state import restrict,active_reasons
            now=datetime.now(timezone.utc)
            deadline=datetime.fromisoformat(request['expiresAt'].replace('Z','+00:00'))
            journal=None
            for reason in holds:
                journal=restrict(journal,reason,now,deadline)
            if 'ip_limit' in holds:
                journal['ipUnlockAt']=request['recovery']['unlockAt']
                if journal['reason']=='ip_limit': journal['unlockAt']=journal['ipUnlockAt']
            journal.update(phase='confirmed',confirmedAt=now.isoformat(),commandId=request['commandId'],transition='suspend')
            account['access']='expired' if 'expiry' in holds else 'suspend'
            path=bridge.STATE/('account-'+request['entitlementId']+'.json')
            enrollment.write(path,account)
            restriction=path.with_name('restriction-'+path.name)
            enrollment.write(restriction,journal)
            require(sorted(active_reasons(json.loads(enrollment.read(restriction))))==holds and json.loads(enrollment.read(path))==account)
            result['access']='locked'
    if quota is not None:
        raw = enrollment.read(bridge.STATE / ('quota-' + request['entitlementId'] + '.json'))
        ledger = json.loads(raw)
        require(state_fingerprint(raw) == request['quotaStateFingerprint'] and ledger == request['panelCheckpoint'])
        result.update(usedBytes=ledger['usedBytes'], quotaPeriodId=ledger['periodId'],quotaStateFingerprint=state_fingerprint(raw))
    require(enrollment.read(fence) == intent and (result['access']=='locked' or bridge.cutoff(protocol,request['expiresAt']) == observed['expiry']))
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
          expires_at, ip_limit, archived_ip_limit, quota=None, recovery=None):
    enrollment.assert_held_lock(lock_fd)
    legacy_writer_guard(state)
    for identifier in (command, entitlement, authority['nodeId'], authority['installationId'],
                       authority['sourceId'], authority['panelFenceId' if recovery and 'panelFenceId' in authority else 'backupSetId']):
        require(str(uuid.UUID(identifier)) == identifier)
    require(authority['sourceId'] != authority['nodeId'])
    policy_raw = enrollment.read(policy_path)
    policy = json.loads(policy_raw)
    require(all(policy.get(k) == authority[k] for k in ('installationId','nodeId','host','machineId')))
    require(policy.get('replacementAuthority') == authority and policy.get('managedExpiryEnabled') is True
            and policy.get('mutations') is True and not os.path.lexists(state / inventory.PENDING))
    protocol, name, _ = validate_snapshot(account)
    deadline = datetime.fromisoformat(expires_at.replace('Z','+00:00'))
    require(deadline.tzinfo is not None and (deadline > datetime.now(timezone.utc) or (recovery and 'expiry' in recovery['holds']))
            and protocol in ('vmess','ssh') and account.get('access') in ('active','resume')
            and account.get('entitlementExpiresAt') is not None
            and datetime.fromisoformat(account['entitlementExpiresAt'].replace('Z','+00:00')) == deadline
            and type(ip_limit) is int and type(archived_ip_limit) is int and ip_limit == archived_ip_limit and 0 <= ip_limit <= 2147483647)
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
    if ip_limit or (recovery and 'ip_limit' in recovery['holds']): ids.append(entitlement)
    if protocol == 'vmess' and (not recovery or quota is not None):
        require(quota is not None and next_policy.get('quotaCollectorExclusive') is True)
        archived_raw = quota['archived_raw']
        require(type(archived_raw) is bytes and len(archived_raw) <= 65536 and
                state_fingerprint(archived_raw) == quota['expected_fingerprint'])
        verify_replacement_quota(entitlement, account, archived=json.loads(archived_raw),exhausted=bool(recovery and 'quota' in recovery['holds']),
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
