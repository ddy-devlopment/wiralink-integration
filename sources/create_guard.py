"""A vendor-generated three-digit suffix may never collide with another identity."""
from pathlib import Path
import re
import subprocess


def vacant_namespace(protocol, username, root=Path('/')):
    suffix = {'ssh': 'SSH', 'vmess': 'VM', 'vless': 'VL', 'trojan': 'TR'}[protocol]
    if not re.fullmatch(r'[A-Za-z0-9_]{3,20}', username):
        raise ValueError('CREATE_NAMESPACE_INVALID')
    # The vendor SSH engine checks passwd and removes DB rows by prefix.
    pattern = re.compile(r'(?<![A-Za-z0-9_])' + re.escape(username + suffix) + r'\d{3}', re.I)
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
            if parent.is_dir() and any(pattern.search(p.name) for p in parent.iterdir()):
                raise ValueError('CREATE_NAMESPACE_OCCUPIED')
    for source in sources:
        if source.is_file() and pattern.search(source.read_text()):
            raise ValueError('CREATE_NAMESPACE_OCCUPIED')
    if root == Path('/'):
        for database in ['passwd', 'group']:
            result = subprocess.run(['getent', database], capture_output=True, text=True, timeout=10)
            if result.returncode or pattern.search(result.stdout):
                raise ValueError('CREATE_NAMESPACE_UNCONFIRMED')
