"""Pinned Newbie 3.3.x account layout. Vendor data never enrolls a panel identity."""
import datetime as dt
from contextlib import contextmanager
import hmac
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import uuid

import fresh_release as fs
import fresh_vendor_profile as profile
from recovery_guard import MARKERS, guard
from vendor_job_ownership import managed_names

XRAY = {'vmess': ('vmess', 'vmessgrpc', 'vmesshttpupgrade', 'vmesxhttp'),
        'vless': ('vless', 'vlessgrpc', 'vlesshttpupgrade', 'vlessxhttp'),
        'trojan': ('trojanws', 'trojangrpc', 'trojanhttpupgrade', 'trojanxhttp')}
NAME = re.compile(r'(?!Trial-)[A-Za-z0-9_][A-Za-z0-9_.-]{2,31}|Trial-(?:[X-Z0-9]{4}|(?:VM|VL|TR)[0-9]{3})')
WIB = dt.timezone(dt.timedelta(hours=7))
ROOT = Path('/root/wiralink-vpn')
LOCK_DB = Path('/etc/xray/.lock.db')
HISTORY = Path('/etc/xray/.userall.db')


def check(ok, code='ACCOUNT_INVALID'):
    if not ok:
        raise ValueError('HYBRID_' + code)


def blocks_for(name, proto, expiry, secret):
    key = 'password' if proto == 'trojan' else 'id'
    entry = '},{"' + key + '": "' + secret + '",'
    if proto == 'vmess':
        entry += '"alterId": 0,'
    entry += '"email": "' + name + '"\n'
    return [dict(anchor='#' + anchor, marker=f'{MARKERS[proto]} {name} {expiry}\n', entry=entry)
            for anchor in XRAY[proto]]


def split_config(raw):
    """Only remove exact contiguous marker/client pairs in memory, never on disk."""
    lines = raw.decode().splitlines(keepends=True)
    base, accounts, seen, anchors = [], {}, {}, []
    i = 0
    while i < len(lines):
        line = lines[i]
        base.append(line)
        i += 1
        anchor = line.rstrip('\n').removeprefix('#')
        if not line.startswith('#') or anchor not in profile.ANCHORS:
            check(not line.lstrip().startswith(('###', '#&', '#!', '},{')), 'UNMARKED_CLIENT')
            continue
        anchors.append(anchor)
        proto = next((p for p in XRAY if anchor in XRAY[p]), None)
        while proto and i < len(lines) and lines[i].startswith(MARKERS[proto] + ' '):
            parts = lines[i].split()
            check(len(parts) == 3 and NAME.fullmatch(parts[1]) and i + 1 < len(lines))
            _, name, expiry = parts
            check(dt.date.fromisoformat(expiry).isoformat() == expiry)
            client = json.loads(lines[i + 1].strip()[2:] + '}', object_pairs_hook=profile.unique)
            secret = client.get('password' if proto == 'trojan' else 'id')
            check(isinstance(secret, str) and str(uuid.UUID(secret)) == secret)
            row = (proto, expiry, secret)
            expected = blocks_for(name, *row)[0]
            check(lines[i:i+2] == [expected['marker'], expected['entry']], 'CLIENT_LAYOUT')
            check(accounts.setdefault(name, row) == row and anchor not in seen.setdefault(name, set()), 'CLIENT_CONFLICT')
            seen[name].add(anchor)
            i += 2
    check(tuple(anchors) == profile.ANCHORS, 'ANCHORS_CHANGED')
    check(all(seen[name] == set(XRAY[row[0]]) for name, row in accounts.items()), 'TRANSPORT_MISSING')
    check(len({row[2] for row in accounts.values()}) == len(accounts), 'CREDENTIAL_CONFLICT')
    return ''.join(base).encode(), accounts


def read_db(path):
    if path not in (LOCK_DB, HISTORY):
        return fs.read(path).decode()
    # The vendor owns /etc/xray as www-data; do not follow links in that directory.
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
          and not info.st_mode & 0o022 and info.st_size <= 2097152, 'DB_UNSAFE')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        check(os.path.samestat(info, os.fstat(f.fileno())), 'DB_CHANGED')
        return f.read().decode()


def replace_row(path, name, token, row):
    text = read_db(path) if os.path.lexists(path) else ''
    lines = [l for l in text.splitlines(keepends=True) if l.split()[:2] != [token, name]]
    if row:
        if path == LOCK_DB:
            section = '#' + next(p for p in XRAY if MARKERS[p] == token) + '\n'
            check(lines.count(section) == 1, 'LOCK_SECTION')
            lines.insert(lines.index(section) + 1, row + '\n')
        else:
            lines.append(row + '\n')
    updated = ''.join(lines)
    if text != updated:
        fs.write(path, updated)
        check(read_db(path) == updated, 'DB_CHANGED')


def paths(proto, name):
    check(proto in MARKERS and NAME.fullmatch(name))
    return (Path('/etc') / proto / ('.' + proto + '.db'), Path('/etc/kyt/limit') / proto / 'ip' / name,
            Path('/etc') / proto / name, Path('/etc/limit') / proto / name)


def number(path):
    if not os.path.lexists(path):
        return 0
    value = fs.read(path).strip()
    check(re.fullmatch(rb'[0-9]{1,20}', value), 'LIMIT_INVALID')
    return int(value)


def verify_ssh(name, password):
    account = dict(protocol='ssh', username=name, data={'password': password})
    check(guard(account, Path('/etc/xray/config.json'), allow_locked=True, local_trial=name.startswith('Trial-'))
          == 'present', 'SSH_UNVERIFIED')


def legacy_ssh(name, passwd, shadow):
    """Evidence for leaving an old VPN login alone, never for operating on it."""
    user = passwd.get(name)
    if not (user and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{2,19}SSH[0-9]{3}', name)
            and len(user) == 7 and 1000 <= int(user[2]) < 65534 and int(user[3]) >= 1000
            and user[4:] == ['', '/home/' + name, '/bin/false'] and shadow[7].isdigit()
            and re.fullmatch(r'!?\$6\$[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{86}', shadow[1])
            and sum(r[2] == user[2] for r in passwd.values()) == 1 and number(paths('ssh', name)[1]) > 0):
        return False
    groups = [line.split(':') for line in fs.read(Path('/etc/group')).decode().splitlines()]
    return ([g[0] for g in groups if g[2] == user[3]] == [name]
            and not any(name in g[3].split(',') for g in groups))


def inventory(config, policy=None, state=None, *, verify_passwords=True, retained=None):
    """Return vendor rows only. OS expiry alone is never evidence of a VPN user."""
    base, rows = split_config(config)
    profile.validate_config(base)
    reserved = set(managed_names(policy, state)) if policy else set()
    if policy:
        check(policy.get('managedExpiryEnabled') is True, 'INVENTORY_REQUIRED')
        for path in state.glob('managed-expiry-completion-*.json'):
            check(json.loads(fs.read(path))['entry']['username'] in reserved, 'INVENTORY_INCOMPLETE')
    locked = set()
    sections = []
    for line in read_db(LOCK_DB).splitlines():
        if line in ('#vmess', '#vless', '#trojan'):
            sections.append(line[1:])
            continue
        fields = line.split()
        check(sections and len(fields) == 4 and fields[0] == MARKERS[sections[-1]], 'LOCK_LAYOUT')
        _, name, expiry, secret = fields
        check(NAME.fullmatch(name) and name not in rows and str(uuid.UUID(secret)) == secret
              and dt.date.fromisoformat(expiry).isoformat() == expiry, 'LOCK_CONFLICT')
        rows[name] = (sections[-1], expiry, secret)
        locked.add(name)
    check(sections == list(XRAY) and len({v[2] for v in rows.values()}) == len(rows), 'LOCK_CONFLICT')
    def os_records(path, width):
        records = {}
        for line in fs.read(Path(path)).decode().splitlines():
            fields = line.split(':')
            check(len(fields) == width and fields[0] and fields[0] not in records, 'OS_CONFLICT')
            records[fields[0]] = fields
        return records
    passwd = os_records('/etc/passwd', 7)
    shadow = os_records('/etc/shadow', 9)
    check(not rows.keys() & passwd.keys(), 'OS_CONFLICT')
    blocked = set(passwd) | reserved
    if retained is None:
        retained = set()
    for proto in MARKERS:
        db = Path('/etc') / proto / ('.' + proto + '.db')
        found = set()
        for line in read_db(db).splitlines():
            fields = line.split()
            if not fields or line == '& plughin Account':
                continue
            # Old vendor backups can include expired recovery rows without an OS user.
            if (proto == 'ssh' and len(fields) == 8 and fields[0] == '#ssh#'
                    and re.fullmatch('[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}', fields[1]) and fields[3] == '0' and fields[4].isdigit()
                    and fields[1] not in passwd.keys() | shadow.keys() | rows.keys() | reserved):
                date = dt.datetime.strptime(' '.join(fields[5:]).replace(',', ''), '%d %b %Y').date()
                check(date <= dt.datetime.now(dt.timezone.utc).date(), 'SSH_INCOMPLETE')
                blocked.add(fields[1])
                continue
            check(len(fields) >= 3 and fields[0] == ('#ssh#' if proto == 'ssh' else '###')
                  and NAME.fullmatch(fields[1]), 'DB_LAYOUT')
            name = fields[1]
            blocked.add(name)
            if name in reserved:
                continue
            if proto != 'ssh':
                if name in rows:
                    check(name not in found and len(fields) >= 4 and (proto, fields[3]) == (rows[name][0], rows[name][2]), 'DB_CONFLICT')
            else:
                check(name not in found and name not in rows and name in shadow and shadow[name][7].isdigit(), 'SSH_INCOMPLETE')
                expiry = dt.date(1970, 1, 1) + dt.timedelta(days=int(shadow[name][7]))
                check(name in passwd and int(passwd[name][2]) >= 1000 and passwd[name][6] in ('/bin/false', '/usr/sbin/nologin')
                      and sum(r[2] == passwd[name][2] for r in passwd.values()) == 1, 'SSH_UNVERIFIED')
                if (len(fields) == 5 and re.fullmatch(r'\d{4}-\d{2}-\d{2}', fields[3]) and fields[4].isdigit()
                        and legacy_ssh(name, passwd, shadow[name])):
                    import crypt
                    hashed = shadow[name][1].lstrip('!')
                    if not hmac.compare_digest(crypt.crypt(fields[2], hashed) or '', hashed):
                        found.add(name)
                        retained.add(name)
                        continue
                if verify_passwords:
                    verify_ssh(name, fields[2])
                rows[name] = ('ssh', expiry.isoformat(), fields[2])
                if shadow[name][1].startswith('!'):
                    locked.add(name)
            found.add(name)
    for name, entry in shadow.items():
        if entry[7] and name not in rows and name not in reserved and name not in retained:
            check(legacy_ssh(name, passwd, entry), 'SSH_INCOMPLETE')
            retained.add(name)
    if os.path.lexists(HISTORY):
        blocked.update(l.split()[1] for l in read_db(HISTORY).splitlines() if len(l.split()) > 1)
    for name in reserved:
        rows.pop(name, None)
    check(len({n.lower() for n in set(rows) | reserved | retained}) == len(rows) + len(reserved) + len(retained), 'NAME_CONFLICT')
    for name, (proto, _, _) in rows.items():
        for path in paths(proto, name)[1:2 if proto == 'ssh' else 4]:
            number(path)
    return rows, locked - reserved, {n.lower() for n in blocked | set(rows)}


def expired(accounts, reserved, now):
    return [name for name, (proto, expiry, _) in accounts.items() if name not in reserved and
            expiry <= now.astimezone(dt.timezone.utc if proto == 'ssh' else WIB).date().isoformat()]


def runtime():
    import bridge
    from node_identity import validate
    from vendor_guard import verify_vendor_manifest
    bridge.STATE, bridge.POLICY = ROOT / 'state', ROOT / 'policy.json'
    bridge.writer_guard()
    policy = json.loads(fs.read(bridge.POLICY), object_pairs_hook=fs.unique)
    validate(policy, fs.read(Path('/etc/machine-id')).decode().strip())
    check(policy.get('hybrid') is True and policy.get('mutations') is True and
          policy.get('managedExpiryUnmanagedMode') == 'retain', 'DISABLED')
    verify_vendor_manifest(ROOT / 'vendor-manifest.json')
    return policy


def config_rows(policy):
    return inventory(fs.read_vendor_config(Path('/etc/xray/config.json')), policy, ROOT / 'state', verify_passwords=False)


def timer_path(name):
    check(NAME.fullmatch(name))
    return ROOT / ('vendor-timer-' + name + '.json')


def timer(name, row):
    path = timer_path(name)
    if not os.path.lexists(path):
        return {}
    value = json.loads(fs.read(path))
    check(value.pop('binding') == binding(name, row), 'TIMER_CHANGED')
    return value


def binding(name, row):
    return fs.digest(json.dumps([name, *row]).encode())


def set_timer(name, row, value):
    if value:
        fs.write(timer_path(name), dict(value, binding=binding(name, row)))
    elif os.path.lexists(timer_path(name)):
        fs.remove(timer_path(name))


def write_details(name, row, ip, quota, *, action='create'):
    proto, expiry, secret = row
    db, ip_file, limit, _ = paths(proto, name)
    check(type(ip) is int and 0 <= ip <= 2147483647 and type(quota) is int and 0 <= quota <= 8388607 * 2**30)
    if proto == 'ssh':
        check(quota == 0)
        record = f'#ssh# {name} {secret} 0 {ip} ' + dt.date.fromisoformat(expiry).strftime('%d %b, %Y')
    else:
        check(quota == 0 or quota % 2**30 == 0, 'QUOTA_UNITS')
        record = f'### {name} {expiry} {secret} {quota // 2**30} {ip}'
        if action in ('create', 'quota', 'renew_limits'):
            fs.write(limit, str(quota))
    # A missing IP file is meaningful in restored vendor data. Only an explicit
    # limit change (or a new account) may create one.
    if action in ('create', 'ip', 'renew_limits'):
        fs.protected(ip_file.parent, directory=True)
        fs.write(ip_file, str(ip))
    replace_row(db, name, record.split()[0], record)


@contextmanager
def prepare_files(*files):
    """Stage metadata under the writer lock before enabling access. Never rewind usage."""
    import bridge
    before = {}
    for path in files:
        if os.path.lexists(path):
            raw = read_db(path).encode() if path in (LOCK_DB, HISTORY) else fs.read(path)
            before[path] = raw, stat.S_IMODE(path.stat().st_mode)
        else:
            before[path] = None
    try:
        yield
    except BaseException:
        # A failed Xray publication may have committed. Preserve its evidence.
        if not os.path.lexists(bridge.STATE / 'circuit-breaker.json'):
            for path, saved in reversed(before.items()):
                if saved is None:
                    if os.path.lexists(path):
                        fs.remove(path)
                else:
                    fs.write(path, *saved)
        raise


def create(name, proto, secret, days, ip, quota, trial, blocked, now):
    import bridge
    check(proto in MARKERS and NAME.fullmatch(name) and (trial or not name.startswith('Trial-')), 'USERNAME')
    check(name.lower() not in blocked and not os.path.lexists(timer_path(name)) and
          not os.path.lexists(ROOT / ('vendor-usage-' + name + '.json')), 'NAME_RESERVED')
    check(1 <= days <= 366 and 0 <= trial <= 1440 and 0 <= ip <= 2147483647 and 0 <= quota <= 8388607)
    for database in ('passwd', 'group'):
        check(subprocess.run(['getent', database, name], capture_output=True, timeout=10).returncode == 2, 'NAME_RESERVED')
    for p in MARKERS:
        locations = paths(p, name)[1:] + (Path('/var/www/html') / f'{p}-{name}.txt',)
        check(not any(os.path.lexists(f) for f in locations), 'NAME_RESERVED')
    expiry = (now.astimezone(WIB).date() + dt.timedelta(days=2 if trial else days)).isoformat()
    if proto == 'ssh':
        check(re.fullmatch(r'[A-Za-z0-9@#$!_.+-]{1,64}', secret) and not quota, 'PASSWORD')
    else:
        secret = str(uuid.uuid4())
    row = (proto, expiry, secret)
    db, ip_file, limit, _ = paths(proto, name)
    fs.protected(ip_file.parent, directory=True)
    with prepare_files(db, ip_file, timer_path(name), *(() if proto == 'ssh' else (limit,))):
        if trial:
            set_timer(name, row, {'trial': now.timestamp() + trial * 60})
        write_details(name, row, ip, quota * 2**30)
        if proto == 'ssh':
            bridge.run(['useradd', '-e', expiry, '-s', '/bin/false', '-U', '-M', name])
        else:
            bridge.edit_config(proto, name, 'restore', saved_blocks=blocks_for(name, *row))
    if proto == 'ssh':
        # useradd starts locked. Leave the exact recovery record on uncertain password delivery.
        bridge.run(['chpasswd'], input=name + ':' + secret + '\n')
        verify_ssh(name, secret)
    return row


def change(action, name, row, locked, now, *, days=0, ip=None, quota=None, automatic=False):
    """Only called for a live vendor row selected under the shared writer lock."""
    import bridge
    from ssh_access import shadow_hash
    from ssh_sessions import terminate_ssh_sessions
    proto, expiry, secret = row
    db, ip_file, limit, usage = paths(proto, name)
    token = MARKERS[proto]
    ssh = proto == 'ssh'
    if ssh:
        verify_ssh(name, secret)
    timing = timer(name, row)
    if action == 'delete':
        replace_row(HISTORY, name, token, f'{token} {name} {secret}')
        if ssh:
            if not locked:
                bridge.run(['passwd', '-l', name])
            terminate_ssh_sessions(name)
            bridge.run(['userdel', name])
        elif locked:
            replace_row(LOCK_DB, name, token, None)
        else:
            bridge.edit_config(proto, name, 'remove')
        replace_row(db, name, '#ssh#' if ssh else '###', None)
        for path in ((ip_file,) if ssh else (ip_file, limit, usage)):
            if os.path.lexists(path):
                fs.protected(path)
                fs.remove(path)
        link = Path('/var/www/html') / f'{proto}-{name}.txt'
        if os.path.lexists(link):
            check(stat.S_ISREG(link.lstat().st_mode), 'LINK_UNSAFE')
            link.unlink()
        set_timer(name, row, {})
        if not ssh:
            fs.remove(ROOT / ('vendor-usage-' + name + '.json'))
        return None
    if action in ('lock', 'unlock'):
        if action == 'unlock':
            check(locked and not expired({name: row}, set(), now) and timing.get('trial', float('inf')) > now.timestamp(), 'EXPIRED')
            check(ssh or not number(limit) or number(usage) <= number(limit), 'QUOTA_EXHAUSTED')
            if ssh:
                check(re.fullmatch(r'![^!*].*', shadow_hash(name)), 'SSH_LOCK')
                bridge.run(['passwd', '-u', name])
            else:
                with prepare_files(LOCK_DB):
                    replace_row(LOCK_DB, name, token, None)
                    bridge.edit_config(proto, name, 'restore', saved_blocks=blocks_for(name, *row))
        elif not locked:
            if ssh:
                bridge.run(['passwd', '-l', name])
                terminate_ssh_sessions(name)
            else:
                with prepare_files(LOCK_DB):
                    replace_row(LOCK_DB, name, token, f'{token} {name} {expiry} {secret}')
                    bridge.edit_config(proto, name, 'remove')
        timing.pop('unlock', None)
        timing.pop('warning', None)
        if automatic and action == 'lock' and not locked:
            timing['unlock'] = now.timestamp() + 900
            if ssh:
                timing['shadow'] = fs.digest(shadow_hash(name).encode())
        else:
            timing.pop('shadow', None)
        set_timer(name, row, timing)
        return row
    check(action in ('renew', 'ip', 'quota') and 'trial' not in timing, 'ACTION_INVALID')
    if action == 'renew':
        check(not locked and 1 <= days <= 366, 'RENEW_INVALID')
        expiry = (max(now.astimezone(WIB).date(), dt.date.fromisoformat(expiry)) + dt.timedelta(days=days)).isoformat()
        row = (proto, expiry, secret)
    renew_limits = action == 'renew' and not ssh and ip is not None and quota is not None
    if action == 'quota' or renew_limits:
        check(not ssh and type(quota) is int and 0 <= quota <= 8388607)
    else:
        quota = 0 if ssh else number(limit) // 2**30
        check(ssh or quota * 2**30 == number(limit), 'QUOTA_UNITS')
    with prepare_files(db, ip_file, timer_path(name), *(() if ssh else (limit,))):
        write_details(name, row, ip if action == 'ip' or renew_limits else number(ip_file), quota * 2**30,
                      action='renew_limits' if renew_limits else action)
        timing.pop('warning', None)
        set_timer(name, row, timing)
        if action == 'renew':
            if ssh:
                bridge.run(['usermod', '-e', expiry, name])
            else:
                bridge.edit_config(proto, name, 'expiry', expiry)
    return row
