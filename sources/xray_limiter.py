"""Managed Xray IP cooldown using existing vendor bridge lock/unlock authority.

Only explicit enrollment is eligible. Recent accepted, account-attributed log
sources are evidence of activity, not a count of devices or open connections.
Two distinct windows must exceed the allowance. Old log lines cannot re-ban.
"""
import datetime as dt
import hashlib
import ipaddress
import json
from pathlib import Path
import re

import bridge
import xray_proxy_source as proxy
from managed_expiry_inventory import MAX_ACCOUNTS
from restriction_state import active_reasons, may_unlock, terminal
from vendor_guard import verify_vendor_manifest

PROTOCOLS = ('vmess', 'vless', 'trojan')
WINDOW_SECONDS = 120
MAX_LOG_BYTES = 4 * 1024 * 1024
LOG = Path('/var/log/xray/access.log')
LIMITS = Path('/etc/kyt/limit')
LINE = re.compile(r'^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?) from (\S+) accepted .+ email: (\S+)\s*$')


def instant(value):
    result = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
    bridge.require(result.tzinfo is not None)
    return result


def observations(text, usernames, now, zone, since=None):
    """Exact identity matching, IPv4/IPv6 normalization and bounded freshness."""
    peers = {name: {} for name in usernames}
    uncertain = set()
    for line in text.splitlines():
        match = LINE.fullmatch(line)
        if not match or match[3] not in peers:
            continue
        stamp, endpoint, username = match.groups()
        sampled = dt.datetime.strptime(stamp, '%Y/%m/%d %H:%M:%S.%f' if '.' in stamp else '%Y/%m/%d %H:%M:%S').replace(tzinfo=zone)
        age = (now - sampled).total_seconds()
        if age < -5:
            uncertain.add(username)
            continue
        if not 0 <= age <= WINDOW_SECONDS or (since and sampled <= since):
            continue
        endpoint = endpoint.removeprefix('tcp:').removeprefix('udp:')
        try:
            host, port = endpoint.rsplit(':', 1)
            # Xray's trusted forwarded-header address has no transport port and
            # is logged as :0. Identity counting uses the normalized IP only.
            bridge.require(port.isdigit() and 0 <= int(port) <= 65535)
            address = ipaddress.ip_address(host.strip('[]'))
            if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
                address = address.ipv4_mapped
            if (not address.is_global or address.is_multicast or
                    (since and any(address in net for net in proxy.EDGES))):
                uncertain.add(username)  # Proxy/local sources never count as a customer IP.
                continue
            key = str(address)
            peers[username][key] = max(sampled, peers[username].get(key, sampled))
        except ValueError:
            uncertain.add(username)
    return peers, uncertain


def enrolled(policy, state):
    ids = policy.get('xrayLimiterEntitlements', [])
    bridge.require(isinstance(ids, list) and len(ids) <= MAX_ACCOUNTS)
    identities, names, result = set(), set(), []
    for identity in ids:
        bridge.require(isinstance(identity, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,100}', identity) and identity not in identities)
        path = state / ('account-' + identity + '.json')
        bridge.require(path.is_file() and not path.is_symlink())
        account = json.loads(path.read_text())
        name, protocol = account.get('username'), account.get('protocol')
        bridge.require(protocol in PROTOCOLS and isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{2,31}', name) and name not in names)
        identities.add(identity)
        names.add(name)
        result.append((identity, path, account))
    return result


def transition(identity, path, account, restriction, action, evidence):
    generation = restriction['generation'] if restriction else 'initial'
    key = hashlib.sha256(json.dumps([identity, generation, action, evidence], sort_keys=True).encode()).hexdigest()
    request = dict(version=1, action=action, commandId='xray-limiter-' + key,
                   entitlementId=identity, protocol=account['protocol'], username=account['username'], reason='ip_limit')
    if action == 'resume':
        request.update(automatic=True, restrictionGeneration=generation)
    receipt = bridge.STATE / ('command-' + request['commandId'] + '.json')
    bridge.require(not receipt.exists())  # Never replay an uncertain transition.
    digest = hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()
    bridge.save(receipt, {'hash': digest, 'status': 'dispatching'})
    result = bridge.execute(request, path)
    bridge.require(result.get('status') == 'success' and result.get('verified') is True)
    bridge.save(receipt, {'hash': digest, 'status': 'succeeded', 'result': result})


def scan(now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    with bridge.mutation_lock():
        policy = json.loads(bridge.POLICY.read_text())
        bridge.require(policy.get('mutations') is True and policy.get('machineId') == Path('/etc/machine-id').read_text().strip())
        bridge.require(policy.get('xrayLimiterCoverage') == 'accepted-source-window-v1')
        bridge.require(not (bridge.STATE / 'circuit-breaker.json').exists())
        verify_vendor_manifest(Path(policy['vendorManifest']))
        proxy.verify_pins(policy)
        since = instant(policy['xrayAopSince']) if 'xrayAopSince' in policy else None
        accounts = enrolled(policy, bridge.STATE)
        if not accounts:
            return dict(status='success', checked=0, changed=[], errors=[])
        # Refuse unknown command outcomes even when an IP restriction was not yet written.
        for receipt in bridge.STATE.glob('command-xray-limiter-*.json'):
            bridge.require(json.loads(receipt.read_text()).get('status') == 'succeeded')
        text, log_ok = '', False
        enforce = policy.get('xrayIpAutoLock') is not False
        if enforce and LOG.is_file() and not LOG.is_symlink():
            with LOG.open('rb') as stream:
                size = stream.seek(0, 2)
                stream.seek(max(0, size - MAX_LOG_BYTES))
                raw = stream.read(MAX_LOG_BYTES)
            if size > MAX_LOG_BYTES:
                raw = raw.partition(b'\n')[2]
            text = raw.decode('utf-8', errors='strict')
            log_ok = True
        # Deployment pins the logger's timezone; never infer timezone from the client.
        offset = policy.get('xrayLimiterLogUtcOffsetMinutes')
        bridge.require(type(offset) is int and -720 <= offset <= 840)
        peers, uncertain = observations(text, {a['username'] for _, _, a in accounts}, now,
                                        dt.timezone(dt.timedelta(minutes=offset)), since)
        changed, errors = [], []
        for identity, path, account in accounts:
            restriction_path = path.with_name('restriction-' + path.name)
            restriction = json.loads(restriction_path.read_text()) if restriction_path.exists() else None
            if restriction:
                bridge.require(restriction.get('phase') == 'confirmed')
            if terminal(restriction) or account.get('access') == 'revoke':
                continue
            expiry = min(instant(account['entitlementExpiresAt']),
                         dt.datetime.fromisoformat(account['expiry']).replace(tzinfo=bridge.WIB))
            if now >= expiry:
                continue
            evidence_path = bridge.STATE / ('xray-ip-evidence-' + identity + '.json')
            evidence = json.loads(evidence_path.read_text()) if evidence_path.exists() else {}
            if restriction and restriction.get('status') == 'locked':
                if may_unlock(restriction, restriction['generation'], now, True, True):
                    bridge.require('resume' in policy.get('allowedActions', []))
                    transition(identity, path, account, restriction, 'resume', restriction['generation'])
                    bridge.save(evidence_path, {'notBefore': now.isoformat()})
                    changed.append(dict(entitlementId=identity, action='resume'))
                continue
            if not enforce:
                continue  # Existing timed locks can still resume above.
            bridge.require(not active_reasons(restriction) and account.get('access') in ('active', 'resume'))
            limit_path = LIMITS / account['protocol'] / 'ip' / account['username']
            bridge.require(limit_path.is_file() and not limit_path.is_symlink())
            raw_limit = limit_path.read_text().strip()
            bridge.require(re.fullmatch(r'\d+', raw_limit) is not None)
            limit = int(raw_limit)
            bridge.require(0 <= limit <= 2147483647)
            if limit == 0:
                continue  # Retained legacy terms are not rewritten by the scanner.
            if not log_ok or account['username'] in uncertain:
                errors.append(dict(entitlementId=identity, reason='IP_SOURCE_UNCONFIRMED'))
                continue
            baseline = instant(evidence['notBefore']) if evidence.get('notBefore') else now - dt.timedelta(seconds=WINDOW_SECONDS)
            if restriction and restriction.get('status') == 'unlocked' and restriction.get('confirmedAt'):
                # Durable bridge confirmation also fences pre-unlock samples if
                # the scanner stopped before writing its separate evidence file.
                baseline = max(baseline, instant(restriction['confirmedAt']))
            samples = {ip: stamp for ip, stamp in peers[account['username']].items() if stamp > baseline}
            if len(samples) <= limit:
                bridge.save(evidence_path, {'notBefore': baseline.isoformat()})
                continue
            first = instant(evidence['firstExceededAt']) if evidence.get('firstExceededAt') else None
            if since and first and first <= since:
                first = None
            fresh = {ip: stamp for ip, stamp in samples.items() if first and stamp > first}
            if first and 30 <= (now - first).total_seconds() <= WINDOW_SECONDS and len(fresh) > limit:
                bridge.require('suspend' in policy.get('allowedActions', []))
                transition(identity, path, account, restriction, 'suspend', now.isoformat())
                bridge.save(evidence_path, {'notBefore': now.isoformat()})
                changed.append(dict(entitlementId=identity, action='suspend'))
            elif not first or (now - first).total_seconds() > WINDOW_SECONDS:
                bridge.save(evidence_path, {'notBefore': baseline.isoformat(), 'firstExceededAt': now.isoformat()})
        return dict(status='needs_reconciliation' if errors else 'success', checked=len(accounts), changed=changed, errors=errors)


def main():
    bridge.STATE = Path('/root/wiralink-vpn/state')
    bridge.POLICY = Path('/root/wiralink-vpn/policy.json')
    try:
        result = scan()
        with bridge.mutation_lock():
            bridge.save(bridge.STATE / 'xray-limiter-last-run.json', dict(result, at=dt.datetime.now(dt.timezone.utc).isoformat()))
        print(json.dumps(result))
        raise SystemExit(0 if result['status'] == 'success' else 1)
    except Exception:
        with bridge.mutation_lock():
            bridge.save(bridge.STATE / 'xray-limiter-last-run.json', dict(status='needs_reconciliation', at=dt.datetime.now(dt.timezone.utc).isoformat()))
        raise SystemExit(1)


if __name__ == '__main__':
    main()
