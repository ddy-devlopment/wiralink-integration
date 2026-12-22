import datetime as dt
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'sources'))
import bridge
import quota_reset
import quota_writer
from quota_accounting import apply_sample
from restriction_state import restrict


class SwitchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.account = root / 'account-demo.json'
        self.policy = root / 'policy.json'
        self.ledger = root / 'quota-demo.json'
        self.limit = root / 'etc/vless/demo'
        self.limit.parent.mkdir(parents=True)
        self.limit.write_text('0')
        bridge.save(self.policy, dict(quotaCollectorExclusive=True, managedExpiryEnabled=True,
                                      hybrid=True, vendorEngineDirectory='/fixture', quotaEntitlements={}))
        now = dt.datetime.now(dt.timezone.utc)
        self.target = (now + dt.timedelta(days=7)).isoformat()
        bridge.save(self.account, dict(protocol='vless', username='demo', data=dict(uuid='fixture'),
                    blocks=[dict(marker='old')], access='active', expiry=now.date().isoformat(),
                    entitlementExpiresAt=(now - dt.timedelta(days=1)).isoformat()))
        def fake_path(p):
            return root / str(p).lstrip('/')
        for module in (bridge, quota_reset, quota_writer):
            self.start(patch.object(module, 'Path', fake_path))
        self.start(patch.object(bridge, 'POLICY', self.policy))
        self.start(patch('quota_stats.sample_new_account', return_value=dict(epoch='epoch', uplink=120, downlink=80)))
        for name in ('writer_guard', 'guard', 'update_db', 'edit_config'):
            self.start(patch.object(bridge, name))
        self.observed = self.start(patch.object(bridge, 'observed', return_value=dict(present=True, expiry=bridge.cutoff('vless', self.target))))
        self.request = dict(action='renew', commandId='one', entitlementId='demo', username='demo', protocol='vless',
                            quotaSwitch=dict(fromDays=None, fromGiB=0), purchasedDays=7, quotaRefreshDays=30,
                            quotaAllowanceGiB=10, quotaGiB=10, resetUsage=True, targetExpiresAt=self.target, ipLimit=2)

    def start(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def renew(self, request):
        bridge.preflight(request, self.account)
        return bridge.execute(request, self.account)

    def test_round_trip(self):
        result = self.renew(self.request)
        self.assertTrue(result['quotaSwitch'])
        first = result['observation']['quotaCheckpoint']
        self.assertEqual((first['usedBytes'], first['periodBaselineBytes']), (0, 200))
        self.assertEqual(json.loads(self.policy.read_text())['quotaEntitlements'], {'demo': 'demo'})
        bridge.save(self.ledger, apply_sample(first, 'epoch', 150, 100, 'next'))
        with self.assertRaises(ValueError):
            self.renew(self.request)
        change = dict(self.request, commandId='two', quotaSwitch=dict(fromDays=30, fromGiB=10),
                      quotaProgressDaysBefore=7, quotaRefreshDays=15, purchasedDays=31, quotaGiB=20)
        for mismatch in [dict(quotaProgressDaysBefore=6), dict(quotaGiB=10), dict(quotaRefreshDays=30),
                         dict(resetUsage=False), dict(quotaSwitch=dict(fromDays=30, fromGiB=20))]:
            with self.assertRaises(ValueError):
                self.renew(dict(change, **mismatch))
        self.assertEqual(json.loads(self.ledger.read_text())['usedBytes'], 50)
        result = self.renew(change)
        self.assertEqual(result['quotaProgressDays'], 1)
        self.assertNotEqual(first['periodId'], result['quotaPeriodId'])
        self.assertEqual(result['observation']['usedBytes'], 0)
        unlimited = dict(change, commandId='three', quotaSwitch=dict(fromDays=15, fromGiB=20),
                         quotaProgressDaysBefore=1, quotaGiB=0)
        del unlimited['quotaAllowanceGiB']
        now = dt.datetime.now(dt.timezone.utc)
        hold = None
        for reason in ('admin', 'ip_limit', 'quota', 'expiry'):
            hold = restrict(hold, reason, now, now)
        bridge.save(self.account.with_name('restriction-account-demo.json'), dict(hold, phase='confirmed'))
        self.observed.return_value = dict(present=False)
        result = self.renew(unlimited)
        self.assertEqual(result['restrictions'], ['admin', 'ip_limit'])
        self.assertNotIn('quotaPeriodId', result['snapshot'])
        self.assertEqual(result['snapshot']['data']['uuid'], 'fixture')
        self.assertFalse(self.ledger.exists())
        self.assertEqual(self.limit.read_text(), '0')
        self.assertEqual(json.loads(self.policy.read_text())['quotaEntitlements'], {})
        self.assertEqual(len(list((self.account.parent / 'quota-history').glob('*.json'))), 2)
        with self.assertRaises(ValueError):
            self.renew(self.request)

    def test_expired_idle_and_missing_ledger(self):
        with patch('quota_stats.sample_new_account', return_value=dict(epoch='new', uplink=0, downlink=0, idleBootstrap=True)):
            result = self.renew(dict(self.request, validityStartsAt='activation', durationDays=7))
        self.assertEqual(dt.datetime.fromisoformat(result['expiresAt']) - dt.datetime.fromisoformat(result['activatedAt']), dt.timedelta(days=7))
        self.assertIn('idleBootstrap', result['observation']['quotaCheckpoint'])
        self.ledger.unlink()
        with self.assertRaises(ValueError):
            self.renew(dict(self.request, commandId='missing', quotaRefreshDays=15,
                            quotaSwitch=dict(fromDays=30, fromGiB=10), quotaProgressDaysBefore=7))
        self.assertFalse(self.ledger.exists())
