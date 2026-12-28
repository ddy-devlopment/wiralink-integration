import json
from contextlib import nullcontext
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'sources'))
import bridge
import quota_writer as writer
from quota_accounting import apply_sample, checkpoint_identity


class QuotaReadFailure(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / 'etc/trojan').mkdir(parents=True)
        (root / 'etc/machine-id').write_text('fixture')
        (root / 'etc/trojan/demo').write_text('100')
        account = dict(username='demo', protocol='trojan', data=dict(uuid='fixture'), quotaPeriodId='period')
        bridge.save(root / 'account-demo.json', account)
        bridge.save(root / 'policy.json', dict(mutations=True, hybrid=True, vendorManifest='fixture',
                    quotaEntitlements={'demo': 'demo'}, allowedActions=['suspend']))
        self.path = root / 'quota-demo.json'
        bridge.save(self.path, apply_sample(None, 'epoch', 6, 60, 'first',
                    identity=checkpoint_identity('demo', account), period_id='period'))
        for p in (patch.object(bridge, 'STATE', root), patch.object(bridge, 'POLICY', root / 'policy.json'),
                  patch.object(bridge, 'mutation_lock', return_value=nullcontext()),
                  patch('xray_loaded_config.legacy_writer_guard'), patch.object(writer, 'require_runtime'),
                  patch.object(writer, 'guard'), patch.object(writer, 'verify_vendor_manifest'),
                  patch.object(writer, 'epoch', return_value='epoch'),
                  patch.object(writer, 'Path', lambda path: root / str(path).lstrip('/'))):
            p.start()
            self.addCleanup(p.stop)

    @patch.object(bridge, 'execute', return_value={'verified': True})
    @patch.object(writer, 'sample')
    def test_retry_without_lock_then_enforce_verified_limit(self, sample, execute):
        before = self.path.read_bytes()
        sample.side_effect = [OSError(), ValueError('QUOTA_STATS_MISSING'),
                              dict(epoch='epoch', uplink=6, downlink=68),
                              dict(epoch='epoch', uplink=6, downlink=94)]
        for reason in ('QUOTA_COUNTER_UNCONFIRMED', 'QUOTA_STATS_MISSING'):
            self.assertEqual(writer.scan()['errors'][0]['reason'], reason)
            execute.assert_not_called()
            self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(writer.scan()['status'], 'success')
        self.assertEqual(json.loads(self.path.read_bytes())['usedBytes'], 74)
        execute.assert_not_called()
        self.assertEqual(writer.scan()['changed'], [{'entitlementId': 'demo', 'reason': 'quota'}])
        execute.assert_called_once()
        self.assertEqual(execute.call_args.args[0]['action'], 'suspend')
