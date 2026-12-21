"""Durable cron/release bracket, launched in a fixed transient systemd unit.

An existing activation journal is evidence, never permission to replay release.
SIGKILL/reboot can leave an intent unresolved: status exposes it and an operator
must reconcile the release and scheduler before any further activation.
"""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import time

import fresh_release as release

UNIT = 'wiralink-integration-install'
JOURNAL = 'fresh-activation.json'


def cron_state():
    return subprocess.check_output(['systemctl', 'show', 'cron.service',
                                    '--property=ActiveState', '--value'], text=True, timeout=30).strip()


def set_cron(state):
    observed = cron_state()
    if observed != state:
        subprocess.run(['systemctl', 'start' if state == 'active' else 'stop', 'cron.service'],
                       capture_output=True, timeout=60, check=True)
    release.require(cron_state() == state, 'CRON_RESTORE_UNCONFIRMED')


def status(filesystem=Path('/'), *, stage_path=None):
    path = Path(filesystem) / str(stage_path or release.STAGE).lstrip('/') / JOURNAL
    if not os.path.lexists(path):
        return {'status': 'not-started', 'releaseReplayed': False, 'automaticReplayAllowed': False}
    result = json.loads(release.read(path), object_pairs_hook=release.unique)
    result['releaseReplayed'] = False
    result['automaticReplayAllowed'] = False
    return result


def run(filesystem=Path('/'), *, stage_path=None, installation=None, unit=UNIT):
    release.require(installation is not None, 'FRESH_SETTINGS_REQUIRED')
    filesystem = Path(filesystem)
    stage = filesystem / str(stage_path or release.STAGE).lstrip('/')
    root = filesystem / str(release.ROOT).lstrip('/')
    journal_path = stage / JOURNAL
    os.umask(0o077)
    release.require(os.geteuid() == 0, 'ROOT_REQUIRED')
    release.protected(stage, directory=True)
    with release.locked(stage / 'fresh-activation.lock'):
        if os.path.lexists(journal_path):
            return status(filesystem, stage_path=stage_path)
        # Wrong target/existing integration are rejected before touching cron.
        release.require(not os.path.lexists(root), 'REQUIRES_EMPTY_ROOT')
        addresses = json.loads(subprocess.check_output(['ip', '-j', 'address', 'show'], timeout=30))
        host = release.HOST
        if installation is not None:
            from fresh_vendor_profile import settings
            installation = settings(installation)
            host = installation['host']
        release.require(host in {a['local'] for i in addresses for a in i.get('addr_info', [])}, 'WRONG_HOST')
        initial = cron_state()
        release.require(initial in ('active', 'inactive'), 'CRON_INITIAL_STATE_UNSUPPORTED')
        journal = {'version': 1, 'status': 'prepared', 'initialCronState': initial,
                   'releasePhase': 'not-started', 'cronRestoration': 'pending',
                    'errors': [], 'createdAt': int(time.time()), 'unit': unit,
                    'automaticReplayAllowed': False}
        if installation is not None:
            journal['otherWriters'] = {}
            for unit in ('atd.service', 'apisellvpn.service'):
                state = subprocess.check_output(['systemctl', 'show', unit,
                    '--property=ActiveState', '--value'], text=True, timeout=15).strip()
                release.require(state in ('active', 'inactive', 'failed'), 'OTHER_WRITER_STATE_UNSUPPORTED')
                journal['otherWriters'][unit] = {'initial': state, 'phase': 'observed'}

        def save():
            journal['updatedAt'] = int(time.time())
            release.write(journal_path, journal)

        # This write MUST complete before cron stop is even attempted.
        save()
        safe = True
        rollback_unconfirmed = False
        try:
            journal['status'] = 'quiescing'
            save()
            for unit, row in journal.get('otherWriters', {}).items():
                if row['initial'] == 'active':
                    row['phase'] = 'stop-intent'
                    save()
                    subprocess.run(['systemctl', 'stop', unit], capture_output=True, timeout=60, check=True)
                    row['phase'] = 'stopped'
                    save()
            if initial == 'active':
                subprocess.run(['systemctl', 'stop', 'cron.service'], capture_output=True,
                               timeout=60, check=True)
            release.require(cron_state() == 'inactive', 'CRON_NOT_QUIESCED')
            journal.update(status='release-running', releasePhase='intent')
            save()
            safe = False
            if installation is None:
                release.main(filesystem)
            else:
                release.main(filesystem, stage_path=stage_path, installation=installation)
            journal['releasePhase'] = 'returned'
        except BaseException as error:
            rollback_unconfirmed = 'ROLLBACK_UNCONFIRMED' in str(error)
            journal['errors'].append({'phase': journal['status'], 'error': type(error).__name__,
                                      'detail': str(error)[:500]})
        finally:
            # Never infer success from an SSH exit or mere existence of root.
            if journal['releasePhase'] in ('intent', 'returned'):
                try:
                    if not os.path.lexists(root):
                        safe = True
                        journal['releaseOutcome'] = 'rejected-before-publication'
                    else:
                        receipt = json.loads(release.read(root / 'fresh-release.json'))
                        outcome = receipt.get('status')
                        safe = (outcome == 'rolled-back' and receipt.get('rollbackErrors') == [] or
                                outcome == 'activated' and not os.path.lexists(root / 'state/circuit-breaker.json'))
                        journal['releaseOutcome'] = outcome
                except BaseException as error:
                    safe = False
                    journal['releaseOutcome'] = 'unconfirmed'
                    journal['errors'].append({'phase': 'receipt', 'error': type(error).__name__})
            if rollback_unconfirmed:
                safe = False
                journal['releaseOutcome'] = 'rollback-unconfirmed'
            journal['cronRestoreTarget'] = initial if safe else 'inactive'
            journal['cronRestoration'] = 'intent' if safe else 'blocked-unsafe-release'
            journal['status'] = 'restoring-cron' if safe else 'recovery-required'
            try:
                # Intent must survive before service restoration; if the journal
                # cannot be persisted we do not start cron on uncertain evidence.
                save()
                set_cron(journal['cronRestoreTarget'])
                journal['cronObservedState'] = cron_state()
                if safe:
                    journal['cronRestoration'] = 'confirmed'
                    journal['status'] = ('activated' if journal.get('releaseOutcome') == 'activated'
                                         and not journal['errors'] else 'failed-restored')
            except BaseException as error:
                journal['status'] = 'recovery-required'
                journal['errors'].append({'phase': 'cron-restore', 'error': type(error).__name__,
                                          'detail': str(error)[:500]})
            for unit, row in journal.get('otherWriters', {}).items():
                if unit == 'apisellvpn.service' and installation.get('hybrid') and journal.get('releaseOutcome') == 'activated':
                    row['phase'] = 'disabled-by-hybrid'
                    continue
                if row['initial'] != 'active' or row['phase'] == 'observed':
                    continue
                if not safe:
                    row['phase'] = 'blocked-unsafe-release'
                    continue
                try:
                    row['phase'] = 'restore-intent'
                    save()
                    subprocess.run(['systemctl', 'start', unit], capture_output=True, timeout=60, check=True)
                    current = subprocess.check_output(['systemctl', 'show', unit,
                        '--property=ActiveState', '--value'], text=True, timeout=15).strip()
                    release.require(current == 'active', 'OTHER_WRITER_RESTORE_UNCONFIRMED')
                    row['phase'] = 'restored'
                except BaseException as error:
                    row['phase'] = 'restore-unconfirmed'
                    journal['status'] = 'recovery-required'
                    journal['errors'].append({'phase': 'writer-restore', 'unit': unit, 'error': type(error).__name__})
            save()
        return journal


def interrupted(signum, frame):
    raise RuntimeError('FRESH_ACTIVATION_SIGNAL_' + str(signum))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['run', 'status'])
    args = parser.parse_args()
    if args.action == 'run':
        signal.signal(signal.SIGTERM, interrupted)
        signal.signal(signal.SIGINT, interrupted)
        result = run()
    else:
        result = status()
    print(json.dumps(result, sort_keys=True))
    if args.action == 'run' and result['status'] != 'activated':
        raise SystemExit(1)


if __name__ == '__main__':
    main()
