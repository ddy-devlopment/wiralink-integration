"""Build public release assets locally, with no network or publication."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

import audit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'sources'))
import integration_release


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', required=True)
    parser.add_argument('--output', type=Path, default=ROOT / 'dist')
    args = parser.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9-]+/wiralink-integration', args.repository):
        parser.error('repository must be OWNER/wiralink-integration')
    audit.scan()
    result = integration_release.build(ROOT / 'vendor-engine', args.output)
    descriptor = {'repository': args.repository, 'tag': 'rc-' + result['manifestSha256'][:16],
                  'archive': Path(result['path']).name, 'archiveSha256': result['sha256'],
                  'manifestSha256': result['manifestSha256'], 'readyForSales': False}
    template = (ROOT / 'tools/bootstrap.py').read_text(encoding='utf-8')
    # A wrapper-only change must not reuse a published asset URL/checksum.
    descriptor['tag'] += '-' + hashlib.sha256(template.encode()).hexdigest()[:12]
    marker = 'RELEASE = None  # Replaced with the pinned release descriptor at build time.'
    assert template.count(marker) == 1
    program = template.replace(marker, 'RELEASE = ' + repr(descriptor))
    shell = '#!/bin/bash\nset -euo pipefail\nexec /usr/bin/python3 -I -B - "$@" <<\'WIRALINK_BOOTSTRAP\'\n' + program + '\nWIRALINK_BOOTSTRAP\n'
    with (args.output / 'install.sh').open('x', encoding='utf-8', newline='\n') as out:
        out.write(shell)
    with (args.output / 'release.json').open('x', encoding='utf-8', newline='\n') as out:
        out.write(json.dumps(descriptor, indent=2) + '\n')
    assets = sorted(p for p in args.output.iterdir() if p.is_file())
    with (args.output / 'SHA256SUMS').open('x', encoding='utf-8', newline='\n') as out:
        for p in assets:
            out.write(hashlib.sha256(p.read_bytes()).hexdigest() + '  ' + p.name + '\n')
    print(json.dumps({**descriptor, 'output': str(args.output.resolve()),
        'download': 'https://github.com/' + args.repository + '/releases/download/' + descriptor['tag'] + '/install.sh'}))


if __name__ == '__main__':
    main()
