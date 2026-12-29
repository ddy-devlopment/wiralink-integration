"""Target-local fresh-vendor installer. Invoke through the release's install.py."""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys

import fresh_activation as activation
import fresh_release as release
import fresh_vendor_profile as profile
import integration_release as package
from fresh_install_support import ProxyChange, TargetFiles

STAGE = Path('/root/wiralink-integration-stage')
UNIT = 'wiralink-integration-install'


def target_settings(path):
    info = release.protected(Path(path))
    release.require(info.st_mode & 0o777 == 0o600, 'SETTINGS_NOT_PRIVATE')
    return profile.settings(json.loads(release.read(Path(path)), object_pairs_hook=release.unique))


def preflight(bundle, digest, settings):
    release.require(sys.platform == 'linux' and os.geteuid() == 0, 'LINUX_ROOT_REQUIRED')
    release.require((3, 10) <= sys.version_info[:2] < (3, 13), 'PYTHON_UNSUPPORTED')
    manifest = package.verify(bundle, digest)
    release.require(not any(os.path.lexists(p) for p in (release.ROOT, '/root/wiralink-lab',
        '/root/nusalink-lab', '/root/nusalink-integration-stage')), 'REQUIRES_EMPTY_ROOT')
    addresses = json.loads(subprocess.check_output(['ip', '-j', 'address', 'show'], timeout=15))
    release.require(settings['host'] in {a['local'] for i in addresses for a in i.get('addr_info', [])}, 'WRONG_HOST')
    machine = release.read(Path('/etc/machine-id')).decode().strip()
    release.require(re.fullmatch('[0-9a-f]{32}', machine) and machine != '0' * 32, 'MACHINE_ID_INVALID')
    hybrid = settings.get('hybrid', False)
    profile.validate_config(release.read_vendor_config(Path('/etc/xray/config.json')), hybrid)
    profile.logger_offset()
    pins = release.native_preflight(Path(bundle) / 'sources')
    for name, expected in pins.items():
        release.require(package.sha(package.read(Path(bundle) / 'vendor-engine' / name)) == expected, 'ENGINE_CHANGED')
    for name, expected in release.writer_pins(release.read(Path(release.maintenance.AUTOCPU))).items():
        release.require(package.sha(release.read(Path(name))) == expected
                        and not os.path.lexists(name + '.wiralink-original'), 'VENDOR_CHANGED')
    release.require(package.sha(release.read(Path(release.maintenance.CPU_CRON))) == release.maintenance.CPU_CRON_SHA256,
                    'CPU_CRON_CHANGED')
    cron = release.maintenance.read_cron(Path(release.maintenance.ROOT_CRON))
    profile.cron_candidate(cron['raw'])
    release.require(release.maintenance.listed_cron() == release.maintenance.cron_body(cron['raw']), 'CRON_CHANGED')
    release.require(not subprocess.check_output(['atq'], timeout=15).strip(), 'PENDING_JOBS')
    ProxyChange().prepare(settings.get('aopPublicChain'))
    TargetFiles(Path('/'), settings['panelSshPublicKey']).prepare()
    counts = {}
    if hybrid:
        from hybrid_install import Change
        counts = Change().prepare()
    else:
        for protocol in ('ssh', 'vmess', 'vless', 'trojan'):
            path = Path('/etc') / protocol / ('.' + protocol + '.db')
            if path.exists():
                release.require(not any(l.split() and l.split()[0] in ('#ssh#', '###', '#&', '#!')
                    for l in path.read_text().splitlines()), 'EXISTING_ACCOUNTS')
        shadow = release.read(Path('/etc/shadow')).decode()
        release.require(all(len(l.split(':')) == 9 and not l.split(':')[7] for l in shadow.splitlines()), 'EXISTING_SSH_EXPIRY')
    for service in ('ssh', 'xray', 'nginx', 'haproxy', 'cron'):
        subprocess.run(['systemctl', 'is-active', '--quiet', service], check=True, capture_output=True, timeout=15)
    return {'status': 'preflight-passed', 'host': settings['host'], 'machineId': machine,
            'nodeId': settings['nodeId'], 'manifestSha256': digest,
            'files': len(manifest['files']), 'hybrid': hybrid, 'vendorAccounts': counts, 'readyForSales': False}


def install(bundle, digest, settings):
    release.require(not os.path.lexists(STAGE), 'STAGE_EXISTS_INSPECT_STATUS')
    report = preflight(bundle, digest, settings)
    os.umask(0o077)
    STAGE.mkdir(mode=0o700)
    release.write(STAGE / 'install-intent.json', report)
    for name in ('sources', 'vendor-engine'):
        (STAGE / name).mkdir(mode=0o700)
    manifest = package.verify(bundle, digest)
    sources = {}
    for name in manifest['files']:
        if name.startswith(('sources/', 'vendor-engine/')):
            raw = package.read(Path(bundle) / name)
            release.write(STAGE / name, raw)
            if name.startswith('sources/'):
                sources[name.removeprefix('sources/')] = package.sha(raw)
    release.write(STAGE / 'source-manifest.json', sources)
    release.write(STAGE / 'settings.json', settings)
    release.write(STAGE / 'backup-recipient.pub', settings['backupRecipient'] + '\n')
    release.write(STAGE / 'submit-intent.json', {'unit': UNIT, 'automaticReplayAllowed': False})
    result = subprocess.run(['systemd-run', '--unit=' + UNIT, '--property=Type=oneshot',
        '--property=RemainAfterExit=yes', '/usr/bin/python3', '-B', str(STAGE / 'sources/integration_install.py'), 'run-staged'],
        capture_output=True, timeout=30)
    release.require(result.returncode == 0, 'SUBMISSION_UNCONFIRMED_INSPECT_STATUS')
    return {'status': 'submitted', 'unit': UNIT, 'nextAction': 'status', 'readyForSales': False}


def run_staged():
    release.require(Path(__file__).resolve() == STAGE / 'sources/integration_install.py', 'PRIVATE_STAGE_REQUIRED')
    settings = target_settings(STAGE / 'settings.json')
    intended = json.loads(release.read(STAGE / 'install-intent.json'))
    release.require(release.read(Path('/etc/machine-id')).decode().strip() == intended['machineId'], 'MACHINE_CHANGED')
    signal.signal(signal.SIGTERM, activation.interrupted)
    signal.signal(signal.SIGINT, activation.interrupted)
    result = activation.run(stage_path=STAGE, installation=settings, unit=UNIT)
    return result


def status():
    stage = STAGE
    if os.path.lexists(stage):
        release.protected(stage, directory=True)
    result = activation.status(stage_path=stage)
    if result['status'] == 'not-started' and stage.exists():
        result['status'] = 'submission-unconfirmed' if (stage / 'submit-intent.json').exists() else 'staging-incomplete'
    result['readyForSales'] = False
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('preflight', 'install', 'status', 'run-staged'))
    parser.add_argument('--sha256')
    parser.add_argument('--settings')
    args = parser.parse_args()
    try:
        if args.action == 'run-staged':
            result = run_staged()
        elif args.action == 'status':
            result = status()
        else:
            settings = target_settings(args.settings)
            bundle = Path(__file__).resolve().parent.parent
            result = preflight(bundle, args.sha256, settings) if args.action == 'preflight' else install(bundle, args.sha256, settings)
        print(json.dumps(result))
        return 0 if args.action != 'run-staged' or result.get('status') == 'activated' else 1
    except Exception as error:
        message = str(error)
        code = message if re.fullmatch('[A-Z_]+', message) else 'FRESH_INSTALL_UNCONFIRMED'
        print(json.dumps({'status': 'unconfirmed', 'code': code, 'readyForSales': False, 'nextAction': 'status'}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
