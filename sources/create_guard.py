"""A vendor-generated three-digit suffix may never collide with another identity."""
from pathlib import Path
import re
import subprocess


def occupied_suffixes(protocol, username, root=Path('/'), *, reserved=()):
    """Collect only the numbers Newbie must redraw, under the shared writer lock."""
    suffix = {'ssh': 'SSH', 'vmess': 'VM', 'vless': 'VL', 'trojan': 'TR'}[protocol]
    if not re.fullmatch(r'(?!Trial-)[A-Za-z0-9_][A-Za-z0-9_.-]{2,19}', username):
        raise ValueError('CREATE_NAMESPACE_INVALID')
    # The vendor SSH engine checks passwd and removes DB rows by prefix.
    pattern = re.compile(r'(?<![A-Za-z0-9_])' + re.escape(username + suffix) + r'([0-9]{3})'
                         + ('' if protocol == 'ssh' else r'(?![A-Za-z0-9_])'), re.I | re.ASCII)
    used = {digits for name in reserved for digits in pattern.findall(name)}
    sources = [root / 'etc/passwd', root / 'etc/shadow', root / 'etc/group', root / 'etc/xray/config.json', root / 'etc/xray/.lock.db', root / 'etc/xray/.userall.db']
    # Retired snapshots/checkpoints/history also reserve a previously used name.
    # A missing active account is never proof that its identity is brand new.
    state = root / 'root/wiralink-vpn/state'
    if state.is_dir():
        sources += list(state.rglob('*.json'))
    for proto in ['ssh', 'vmess', 'vless', 'trojan']:
        sources += [root / f'etc/{proto}/.{proto}.db']
        for directory in [f'etc/{proto}', f'etc/limit/{proto}', f'etc/kyt/limit/{proto}/ip', 'var/www/html']:
            parent = root / directory
            if parent.is_dir():
                for path in parent.iterdir():
                    used.update(pattern.findall(path.name))
    for source in sources:
        if source.is_file():
            used.update(pattern.findall(source.read_text()))
    if root == Path('/'):
        for database in ['passwd', 'group']:
            result = subprocess.run(['getent', database], capture_output=True, text=True, timeout=10)
            if result.returncode:
                raise ValueError('CREATE_NAMESPACE_UNCONFIRMED')
            used.update(pattern.findall(result.stdout))
    if len(used) == 1000:
        raise ValueError('CREATE_NAMESPACE_EXHAUSTED')
    return used
