"""Public distribution allowlist and embedded-data scan (no runtime data inputs)."""
import ast
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
PATTERNS = {
    'private-key': rb'-----BEGIN (?:OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----',
    'access-token': rb'(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|[0-9]{8,}:[A-Za-z0-9_-]{30,})',
    'credential-url': rb'(?:postgres(?:ql)?|mysql|redis)://[^\s]+',
    'embedded-uuid': rb'(?<![a-zA-Z0-9])[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}(?![a-zA-Z0-9])',
    'embedded-machine-id': rb'[\x22\x27][a-f0-9]{32}[\x22\x27]',
}
TOP = {'.gitignore', '.gitattributes', 'README.md', 'THIRD_PARTY.md', 'install.py', 'settings.example.json'}


def scan(root=ROOT):
    problems, count = [], 0
    for p in sorted(root.rglob('*')):
        rel = p.relative_to(root)
        if rel.parts[0] in ('.git', 'dist', '__pycache__') or '__pycache__' in rel.parts:
            continue
        if p.is_symlink():
            problems.append([str(rel), 'symlink'])
            continue
        if not p.is_file():
            continue
        allowed = (rel.as_posix() in TOP or len(rel.parts) == 2 and
                   (rel.parts[0] in ('sources', 'tools', 'tests') and p.suffix == '.py'
                    or rel.parts[0] == 'vendor-engine' and p.suffix == '.sh'))
        if not allowed:
            problems.append([str(rel), 'unlisted-path'])
        raw = p.read_bytes()
        count += 1
        for kind, pattern in PATTERNS.items():
            if re.search(pattern, raw):
                problems.append([str(rel), kind])
        # Pin the complete reviewed set of network bases (Cloudflare + special use).
        addresses = sorted(set(re.findall(rb'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])', raw)))
        if rel.as_posix() == 'sources/xray_proxy_source.py':
            if hashlib.sha256(b'\n'.join(addresses)).hexdigest() != '95cb872e968ff9e9cc9091ad9856336831d9ca7d2442b5a53408fb67b1812bd5':
                problems.append([str(rel), 'unreviewed-proxy-networks'])
            addresses = []
        for literal in addresses:
            if rel.as_posix() in ('sources/bridge.py', 'tools/audit.py') and literal in (b'1.1.1.1', b'8.8.8.8'):
                continue
            if literal not in (b'127.0.0.1', b'0.0.0.0', b'255.255.255.255'):
                problems.append([str(rel), 'embedded-ipv4'])
        if p.suffix == '.py':
            ast.parse(raw, filename=str(rel))
    if problems:
        raise ValueError(json.dumps({'audit': 'failed', 'findings': problems}))
    return {'audit': 'passed', 'files': count, 'scope': 'allowlist-and-patterns', 'runtimeDataIncluded': False}


if __name__ == '__main__':
    print(json.dumps(scan()))
