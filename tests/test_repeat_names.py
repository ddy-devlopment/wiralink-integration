import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / 'sources'))
import bridge
import managed_expiry_enrollment as enrollment
from create_guard import occupied_suffixes
from vendor_local_adapter import prepare_create


class RepeatedNames(unittest.TestCase):
    def test_only_vendor_assignment_repeats_before_first_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            xray = root / 'etc/xray'
            xray.mkdir(parents=True)
            for proto, suffix in bridge.SUFFIX.items():
                with self.subTest(proto=proto):
                    (xray / '.userall.db').write_text(f'### Budi{suffix}123 old\n')
                    (xray / '.lock.db').write_text(f'### budi{suffix}000 locked\n')
                    (xray / 'config.json').write_text(f'### budi{suffix}999 active\n')
                    used = occupied_suffixes(proto, 'budi', root, reserved=['BUDI' + suffix + '432'])
                    self.assertEqual(used, {'123', '000', '999', '432'})
                    source = (PROJECT / 'vendor-engine' / f'create_{proto}.sh').read_bytes()
                    script = prepare_create(proto, source, '127.0.0.1', used_suffixes=used)
                    subprocess.run(['bash', '-n'], input=script, text=True, check=True)
                    # Execute just the original name assignment and its guard. Feed
                    # collisions deterministically without invoking any account code.
                    start = 'user=$1' if proto == 'ssh' else 'Login=$1'
                    var = 'Login' if proto == 'ssh' else 'user'
                    prefix = script[script.index(start):script.index('IP=127.0.0.1')]
                    draw = '$(tr -dc 0-9 </dev/urandom | head -c3)'
                    self.assertEqual(prefix.count(draw), 1)
                    script = ('set -- budi\n' + prefix.replace(draw, '$(head -c3)') +
                              'printf %s "$' + var + '"')
                    result = subprocess.run(['bash', '-c', script], input='123000999432007',
                                            capture_output=True, text=True, check=True, timeout=5)
                    self.assertEqual(result.stdout, 'budi' + suffix + '007')

    def test_two_orders_one_base_and_replay_under_writer_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock = root / 'lock'
            policy = dict(managedExpiryEnabled=True, vendorEngineDirectory='/vendor-engine')
            enrollment.write(root / enrollment.inventory.FILENAME, dict(version=1, generation=0, entries={}))
            def dispatch(used):
                draws.append(used)
                name = 'budiSSH' + ('002' if '001' in used else '001')
                account = dict(protocol='ssh', username=name, data={'password': 'sample'},
                               entitlementExpiresAt=request['targetExpiresAt'])
                enrollment.write(root / ('account-' + key + '.json'), account)
                return dict(status='success', verified=True, snapshot=account)

            draws = []
            with (patch.object(bridge, 'LOCK', str(lock)), patch.object(enrollment, 'LOCK', lock),
                  patch.object(enrollment, 'occupied_suffixes', side_effect=lambda *a, **kw: occupied_suffixes(*a, root, **kw)),
                  bridge.mutation_lock()):
                for key in ('one', 'two', 'one'):
                    request = dict(commandId=key, entitlementId=key, action='create', protocol='ssh',
                                   username='budi', targetExpiresAt='2030-01-01T00:00:00Z')
                    result = enrollment.create(policy, root, bridge._LOCK_FD, request, dispatch)
                    self.assertEqual(result['snapshot']['username'], 'budiSSH001' if key == 'one' else 'budiSSH002')
                self.assertEqual(draws, [set(), {'001'}])
                history = root / 'etc/xray/.userall.db'
                history.parent.mkdir(parents=True)
                history.write_text(''.join(f'#ssh# budiSSH{i:03d} old\n' for i in range(1000)))
                with self.assertRaisesRegex(ValueError, 'EXHAUSTED'):
                    enrollment.create(policy, root, bridge._LOCK_FD, dict(request, commandId='three', entitlementId='three'), dispatch)
                self.assertFalse((root / enrollment.inventory.PENDING).exists())
                self.assertFalse((root / 'command-three.json').exists())
                self.assertEqual(json.loads((root / enrollment.inventory.FILENAME).read_text())['generation'], 2)
