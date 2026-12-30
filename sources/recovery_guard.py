"""Read-only identity checks. A snapshot is evidence, never overwrite authority."""
import hmac
import json
from pathlib import Path
import re
import subprocess

MARKERS = {'ssh': '#ssh#', 'vmess': '###', 'vless': '#&', 'trojan': '#!'}


class RecoveryConflict(ValueError):
    pass


def check(ok, code):
    if not ok:
        raise RecoveryConflict(code)


def fields(entry):
    # Vendor clients are one-line object fragments, terminated by the next },{.
    text = entry.strip()
    check(text.startswith('},{') and '\n' not in text, 'SNAPSHOT_INVALID')
    try:
        return json.loads(text[2:] + '}')
    except (ValueError, TypeError):
        raise RecoveryConflict('SNAPSHOT_INVALID') from None


def validate_snapshot(account, *, local_trial=False):
    check(isinstance(account, dict), 'SNAPSHOT_INCOMPLETE')
    protocol, username = account.get('protocol'), account.get('username')
    pattern = r'Trial-[X-Z0-9]{4}' if local_trial and protocol == 'ssh' else r'[A-Za-z0-9_][A-Za-z0-9_.-]{2,31}'
    check(protocol in MARKERS and isinstance(username, str) and re.fullmatch(pattern, username), 'SNAPSHOT_INVALID')
    check(local_trial or not username.startswith('Trial-'), 'SNAPSHOT_INVALID')
    data = account.get('data', {})
    secret = data.get('password' if protocol == 'ssh' else 'uuid')
    check(isinstance(secret, str) and 0 < len(secret) <= 128 and not any(c in secret for c in '\r\n\x00:'), 'SNAPSHOT_INCOMPLETE')
    if protocol != 'ssh':
        blocks = account.get('blocks')
        check(isinstance(blocks, list) and 0 < len(blocks) <= 16, 'SNAPSHOT_INCOMPLETE')
        anchors = set()
        for block in blocks:
            anchor = block.get('anchor', '')
            check(re.fullmatch(r'#[A-Za-z0-9_-]+', anchor) and anchor not in anchors, 'SNAPSHOT_INVALID')
            anchors.add(anchor)
            marker = block.get('marker', '').split()
            check(len(marker) == 3 and marker[:2] == [MARKERS[protocol], username] and re.fullmatch(r'\d{4}-\d{2}-\d{2}', marker[2]), 'SNAPSHOT_INVALID')
            client = fields(block.get('entry', ''))
            check(client.get('email') == username and client.get('password' if protocol == 'trojan' else 'id') == secret, 'SNAPSHOT_INVALID')
            check(set(client) <= ({'password', 'email', 'level'} if protocol == 'trojan' else {'id', 'email', 'alterId', 'level', 'flow'}), 'SNAPSHOT_INVALID')
    return protocol, username, secret


def rows(path):
    return [s.split() for s in path.read_text().splitlines() if s.strip()] if path.exists() else []


def guard(account, config, root=Path('/'), allow_locked=False, *, local_trial=False):
    protocol, username, secret = validate_snapshot(account, local_trial=local_trial)
    # Vendor lock records have no reliable reason: never interpret them as missing.
    locked = any(len(r) >= 2 and r[1] == username for r in rows(root / 'etc/xray/.lock.db'))
    check(allow_locked or not locked, 'REMOTE_RESTRICTION_PRESENT')
    for row in rows(root / 'etc/xray/.userall.db'):
        if len(row) >= 2 and row[1] == username:
            check(len(row) == 3 and row[0] == MARKERS[protocol] and row[2] == secret, 'RECOVERY_DATA_MISMATCH')
    for other in MARKERS:
        for row in rows(root / ('etc/' + other + '/.' + other + '.db')):
            if len(row) < 2 or row[1] != username:
                continue
            pos = 2 if other == 'ssh' else 3
            check(other == protocol and len(row) > pos and row[pos] == secret, 'RECOVERY_DATA_MISMATCH')
    if protocol == 'ssh':
        shadow = [s.split(':') for s in (root / 'etc/shadow').read_text().splitlines() if s.split(':')[0] == username]
        passwd = [s.split(':') for s in (root / 'etc/passwd').read_text().splitlines() if s.split(':')[0] == username]
        check(bool(shadow) == bool(passwd) and len(shadow) <= 1 and len(passwd) <= 1, 'RESTORE_CONFLICT')
        if not shadow:
            # Do not reuse an unrelated existing group or non-local NSS identity.
            check(not any(s.split(':')[0] == username for s in (root / 'etc/group').read_text().splitlines()), 'RESTORE_CONFLICT')
            if root == Path('/'):
                for database in ['passwd', 'group']:
                    lookup = subprocess.run(['getent', database, username], capture_output=True, timeout=10)
                    check(lookup.returncode == 2, 'RESTORE_CONFLICT')
            return 'absent'
        check(int(passwd[0][2]) >= 1000 and passwd[0][6] in ['/bin/false', '/usr/sbin/nologin'], 'RESTORE_CONFLICT')
        check(allow_locked or not shadow[0][1].startswith(('!', '*')), 'REMOTE_RESTRICTION_PRESENT')
        # crypt is supplied by Ubuntu's Python; passwords never enter argv/logs.
        import crypt
        hashed = shadow[0][1].lstrip('!')
        check(bool(hashed) and hmac.compare_digest(crypt.crypt(secret, hashed) or '', hashed), 'RESTORE_CONFLICT')
        return 'present'
    text = config.read_text()
    lines = text.splitlines()
    matched = []
    for i, line in enumerate(lines):
        marker = line.split()
        if len(marker) >= 2 and marker[0] in MARKERS.values() and marker[1] == username:
            check(marker[0] == MARKERS[protocol] and len(marker) == 3 and i + 1 < len(lines), 'RESTORE_CONFLICT')
            client = fields(lines[i + 1])
            check(client.get('email') == username and client.get('password' if protocol == 'trojan' else 'id') == secret, 'RESTORE_CONFLICT')
            anchor = next((s.strip() for s in reversed(lines[:i]) if re.fullmatch(r'#[A-Za-z0-9_-]+', s.strip())), None)
            matched.append((anchor, client))
        if line.lstrip().startswith('},{') and ('"email"' in line or '"id"' in line or '"password"' in line):
            client = fields(line)
            if client.get('id') == secret or client.get('password') == secret:
                check(client.get('email') == username, 'CREDENTIAL_CONFLICT')
            if client.get('email') == username:
                check(i > 0 and lines[i - 1].split()[:2] == [MARKERS[protocol], username], 'RESTORE_CONFLICT')
    if matched:
        expected = [(b['anchor'], fields(b['entry'])) for b in account['blocks']]
        check(len(matched) == len(expected) and sorted(matched, key=lambda x: x[0] or '') == sorted(expected, key=lambda x: x[0]), 'RESTORE_CONFLICT')
        return 'present'
    # Detect credentials in unmarked/default clients as well.
    check(not re.search(r'"(?:id|password)"\s*:\s*"' + re.escape(secret) + '"', text), 'CREDENTIAL_CONFLICT')
    check(not re.search(r'"email"\s*:\s*"' + re.escape(username) + '"', text), 'RESTORE_CONFLICT')
    for block in account['blocks']:
        check(sum(s.strip() == block['anchor'] for s in lines) == 1, 'RESTORE_LAYOUT_CHANGED')
    return 'absent'
