"""Read non-resetting counters; only a proven new idle account may start at zero.

Xray registers user counters lazily in dispatcher.getLink/WrapLink, not at account
creation. StatsService.QueryStats enumerates existing counters without registering
missing names. A successful full query can therefore be empty for a new account.
https://github.com/XTLS/Xray-core/blob/main/app/dispatcher/default.go
https://github.com/XTLS/Xray-core/blob/main/app/stats/command/command.go
"""
import json
from pathlib import Path
import subprocess


def epoch():
    pid = subprocess.run(['systemctl', 'show', 'xray', '--property=MainPID', '--value'], capture_output=True, text=True, timeout=10, check=True).stdout.strip()
    if not pid.isdigit() or int(pid) <= 0:
        raise ValueError('QUOTA_PROCESS_UNCONFIRMED')
    # Process start ticks survive PID reuse; boot ID survives daemon restarts.
    stat = Path('/proc/' + pid + '/stat').read_text().rsplit(')', 1)[1].split()
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip() + ':' + pid + ':' + stat[19]


def _payload(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('QUOTA_STATS_INVALID')
            result[key] = value
        return result
    try:
        payload = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, TypeError):
        raise ValueError('QUOTA_STATS_INVALID') from None
    if (not isinstance(payload, dict) or set(payload) - {'stat'}
            or not isinstance(payload.get('stat', []), list)):
        raise ValueError('QUOTA_STATS_INVALID')
    seen = set()
    for row in payload.get('stat', []):
        if (not isinstance(row, dict) or set(row) - {'name', 'value'}
                or not isinstance(row.get('name'), str) or not row['name']):
            raise ValueError('QUOTA_STATS_INVALID')
        if row['name'] in seen:
            raise ValueError('QUOTA_STATS_DUPLICATE')
        seen.add(row['name'])
        value = row.get('value', 0)
        if isinstance(value, str) and value.isascii() and value.isdecimal():
            value = int(value)
        if type(value) is not int or value < 0:
            raise ValueError('QUOTA_STATS_INVALID')
        row['value'] = value
    return payload


def parse_stats(raw, username, *, allow_absent=False):
    payload = _payload(raw)
    values = {}
    for row in payload.get('stat', []):
        for direction in ['uplink', 'downlink']:
            if row.get('name') == f'user>>>{username}>>>traffic>>>{direction}':
                if direction in values:
                    raise ValueError('QUOTA_STATS_DUPLICATE')
                # Xray's protobuf JSON omits scalar zero; a named stat is required.
                values[direction] = row['value']
    if not values and allow_absent:
        return {'uplink': 0, 'downlink': 0, 'idleBootstrap': True}
    if set(values) != {'uplink', 'downlink'}:
        raise ValueError('QUOTA_STATS_MISSING')
    return values


def sample(username, *, idle_epoch=None):
    """idle_epoch is only for a confirmed, zero-valued new-account bootstrap.

    The collector must remove that authority after any nonzero sample. It cannot
    be used for missing/corrupt ledgers, restored identities, or a changed epoch.
    A full successful query, rather than a filtered/missing response, is required.
    """
    before = epoch()
    args = ['/usr/local/bin/xray', 'api', 'statsquery', '--server=127.0.0.1:10000']
    if idle_epoch is None:
        args += ['-pattern', f'user>>>{username}>>>traffic>>>']
    result = subprocess.run(args, capture_output=True, text=True, timeout=15, check=True)
    if idle_epoch is not None and before != idle_epoch:
        raise ValueError('QUOTA_COUNTER_EPOCH_CHANGED')
    values = parse_stats(result.stdout, username, allow_absent=idle_epoch is not None)
    if epoch() != before:
        raise ValueError('QUOTA_COUNTER_EPOCH_CHANGED')
    return {'epoch': before, **values}


def sample_new_account(username, account, config=Path('/etc/xray/config.json')):
    """Verified first enrollment or re-proof of a confirmed idle bootstrap only.

    Verify both direction policies for every saved client level; otherwise absent
    counters could mean accounting is disabled rather than an idle new identity.
    Config is already validated/loaded by the bridge before this read.
    """
    from recovery_guard import fields
    try:
        payload = json.loads('\n'.join(line for line in config.read_text().splitlines()
                                       if not line.lstrip().startswith(('#', '//'))))
        levels = payload.get('policy', {}).get('levels', {})
        if not isinstance(payload.get('stats'), dict) or not account.get('blocks'):
            raise ValueError('QUOTA_STATS_POLICY_UNCONFIRMED')
        for block in account['blocks']:
            client = fields(block['entry'])
            level = client.get('level', 0)
            policy = levels.get(str(level), {})
            if (client.get('email') != username or type(level) is not int or level < 0
                    or policy.get('statsUserUplink') is not True or policy.get('statsUserDownlink') is not True):
                raise ValueError('QUOTA_STATS_POLICY_UNCONFIRMED')
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        raise ValueError('QUOTA_STATS_POLICY_UNCONFIRMED') from None
    return sample(username, idle_epoch=epoch())
