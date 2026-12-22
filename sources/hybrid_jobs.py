"""Vendor expiry, downlink and IP jobs. Call only under the node writer lock."""
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import uuid

import bridge
import fresh_release as fs
import hybrid_accounts as vendor
from hybrid_accounts import ROOT, check, paths, number
from quota_accounting import apply_sample, checkpoint_identity, validate_checkpoint
from quota_stats import epoch, _payload
from ssh_access import shadow_hash
from ssh_sessions import observe_session_report
import xray_limiter
import xray_proxy_source as proxy


def collect(policy, *, before_restart=False):
    """One read-only StatsService query. Do not clear shared or individual counters."""
    config = fs.read_vendor_config(bridge.CONFIG)
    base, active = vendor.split_config(config)
    vendor.profile.validate_config(base)
    if not active:
        return
    current = epoch()
    raw = subprocess.check_output(['/usr/local/bin/xray', 'api', 'statsquery', '--server=127.0.0.1:10000'],
                                  stderr=subprocess.PIPE, timeout=15)
    counters = {r['name']: r['value'] for r in _payload(raw).get('stat', [])}
    check(epoch() == current, 'STATS_CHANGED')
    state = ROOT / 'state'
    # During panel create, its pending marker already exists. Only names from
    # the previous committed snapshot can be active before the engine runs.
    authority = json.loads(fs.read(state / 'managed-expiry-inventory.json'))['entries']
    reserved = {r['username'] for r in authority.values()}
    managed = {name: key for key, name in policy['quotaEntitlements'].items()}
    check(managed.keys() <= reserved, 'INVENTORY_INCOMPLETE')
    for name, (proto, _, secret) in active.items():
        up, down = [counters.get(f'user>>>{name}>>>traffic>>>{d}') for d in ('uplink', 'downlink')]
        if down is None and up is None:
            continue  # lazy stats registration; retain the last recorded total
        check(up is not None and down is not None, 'STATS_INCOMPLETE')
        usage = paths(proto, name)[3]
        if name in reserved:
            if not before_restart or name not in managed:
                continue
            identity = managed[name]
            account = json.loads(fs.read(state / f'account-{identity}.json'))
            check((account['protocol'], account['username'], account['data']['uuid']) == (proto, name, secret), 'IDENTITY')
            ledger = state / f'quota-{identity}.json'
            old = json.loads(fs.read(ledger))
            binding = dict(identity=checkpoint_identity(identity, account), period_id=account['quotaPeriodId'])
            validate_checkpoint(old, **binding)
            if old['status'] != 'confirmed':
                continue  # reconciliation already owns this checkpoint
            updated = apply_sample(old, current, up, down, str(uuid.uuid4()), **binding,
                                   checkpoint_at=dt.datetime.now(dt.timezone.utc).isoformat())
            bridge.save(ledger, updated)
            bridge.save(usage, updated['usedBytes'])
            continue
        # Vendor charges only downlink. Recover the projection after an
        # interrupted write using the saved total, never a guessed zero.
        checkpoint = ROOT / ('vendor-usage-' + name + '.json')
        used = number(usage)
        if os.path.lexists(checkpoint):
            last = json.loads(fs.read(checkpoint))
            check(last['credential'] == fs.digest(secret.encode()) and used in (last['previous'], last['used']), 'USAGE_CHANGED')
            used = last['used']
            if last['epoch'] == current:
                check(down >= last['down'], 'STATS_REGRESSED')
                used -= last['down']
        total = used + down
        usage.parent.mkdir(exist_ok=True, parents=True)
        fs.protected(usage.parent, directory=True)
        fs.write(checkpoint, dict(credential=fs.digest(secret.encode()), epoch=current, down=down,
                                  previous=number(usage), used=total))
        fs.write(usage, str(total))


def checkpoint():
    if bridge.POLICY == ROOT / 'policy.json':
        policy = json.loads(fs.read(bridge.POLICY))
        if policy.get('hybrid') is True:
            collect(policy, before_restart=True)


def over_quota(name, row):
    if row[0] == 'ssh':
        return False
    _, _, cap, usage = paths(row[0], name)
    return number(cap) > 1 and number(usage) > number(cap)


def sources(policy, names, ssh, now):
    if ssh:
        result = observe_session_report(names, with_pids=True)
        return {n: len(result['sessions'][n]) for n in names if not any(e['username'] == n for e in result['errors'])}
    proxy.verify_pins(policy)
    log = xray_limiter.LOG
    check(log.is_file() and not log.is_symlink(), 'LOG_INVALID')
    with log.open('rb') as stream:
        size = stream.seek(0, 2)
        stream.seek(max(0, size - xray_limiter.MAX_LOG_BYTES))
        text = b'\n'.join(stream.read().splitlines()[-150:]).decode()
    since = xray_limiter.instant(policy['xrayAopSince']) if 'xrayAopSince' in policy else None
    peers, uncertain = xray_limiter.observations(text, names, now, vendor.WIB, since)
    # Keep the vendor's mobile IPv4 /16 grouping; only count attributed hits.
    return {n: len({'.'.join(ip.split('.')[:2]) if ':' not in ip else ip for ip in peers[n]})
            for n in names - uncertain}


def limit(policy, rows, locked, now, ssh):
    limits = {n: number(paths(r[0], n)[1]) for n, r in rows.items() if (r[0] == 'ssh') == ssh}
    enforce = ssh or policy.get('xrayIpAutoLock') is not False
    watching = {n for n in limits if limits[n] > 0 and n not in locked} if enforce else set()
    counts = sources(policy, watching, ssh, now) if watching else {}
    for name, cap in limits.items():
        row = rows[name]
        timing = vendor.timer(name, row)
        if name in locked:
            if ('unlock' in timing and timing['unlock'] <= now.timestamp() and not over_quota(name, row)
                    and not vendor.expired({name: row}, set(), now) and timing.get('trial', float('inf')) > now.timestamp()
                    and (not ssh or timing.get('shadow') == fs.digest(shadow_hash(name).encode()))):
                vendor.change('unlock', name, row, True, now, automatic=True)
            continue
        if name in counts and counts[name] > cap:
            warning = timing.get('warning', 0)
            if not ssh and 'xrayAopSince' in policy and warning <= xray_limiter.instant(policy['xrayAopSince']).timestamp():
                warning = 0
            age = now.timestamp() - warning
            if 10 <= age <= 150:
                vendor.change('lock', name, row, False, now, automatic=True)
            elif age > 150:
                vendor.set_timer(name, row, dict(timing, warning=now.timestamp()))
        elif timing.pop('warning', None) is not None:
            vendor.set_timer(name, row, timing)


def run(requested, fd):
    bridge._LOCK_FD = fd
    policy = vendor.runtime()
    rows, locked, _ = vendor.config_rows(policy)
    now = dt.datetime.now(dt.timezone.utc)
    if requested == '/usr/bin/xp':
        due = set(vendor.expired(rows, set(), now))
        due.update(n for n, r in rows.items() if vendor.timer(n, r).get('trial', float('inf')) <= now.timestamp())
        for name in sorted(due):
            vendor.change('delete', name, rows[name], name in locked, now)
    elif requested == '/usr/bin/cron_quota':
        if any(row[0] != 'ssh' for row in rows.values()):
            collect(policy)
            for name, row in rows.items():
                if name not in locked and over_quota(name, row):
                    vendor.change('lock', name, row, False, now)
    else:
        check(requested in ('/usr/bin/limitsship', '/usr/bin/cron_limitip'), 'JOB_INVALID')
        limit(policy, rows, locked, now, requested == '/usr/bin/limitsship')
