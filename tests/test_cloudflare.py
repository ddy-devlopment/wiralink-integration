import datetime as dt
import ipaddress
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'sources'))
import hybrid_jobs as jobs
import xray_limiter as limiter
import xray_proxy_source as proxy


def hit(ip, when, name='sample'):
    return f'{when.astimezone(jobs.vendor.WIB):%Y/%m/%d %H:%M:%S} from tcp:{ip}:0 accepted tcp:test.invalid:443 email: {name}\n'


class CloudflareTests(unittest.TestCase):
    def test_edge_and_old_samples_cannot_count_as_visitors(self):
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        start = now - dt.timedelta(seconds=35)
        visitor = '.'.join(['9'] * 4)
        for network in proxy.EDGES:
            with self.subTest(network=network):
                addr = str(ipaddress.ip_network(network)[1])
                text = hit(visitor, now) + hit(addr, now) + hit('.'.join(['8'] * 4), start)
                peers, unknown = limiter.observations(text, ['sample'], now, jobs.vendor.WIB, start)
                self.assertEqual(set(peers['sample']), {visitor})
                self.assertEqual(unknown, {'sample'})
                self.assertFalse(limiter.observations(hit(addr, start), ['sample'], now, jobs.vendor.WIB, start)[1])

    def test_panel_and_vendor_limits_after_cutover(self):
        import restriction_state
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        start = now - dt.timedelta(seconds=2)
        second = now + dt.timedelta(seconds=60)
        for protocol in limiter.PROTOCOLS:
            for cap in (1, 2, 3):
                with self.subTest(protocol=protocol, cap=cap), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    account = dict(username='sample', protocol=protocol, access='active',
                                   entitlementExpiresAt=(now+dt.timedelta(days=3)).isoformat(),
                                   expiry=str((now+dt.timedelta(days=3)).date()))
                    (root/'account-e.json').write_text(json.dumps(account))
                    limit = root/protocol/'ip'/'sample'
                    limit.parent.mkdir(parents=True)
                    limit.write_text(str(cap))
                    policy = dict(machineId=Path('/etc/machine-id').read_text().strip(), mutations=True,
                                  xrayLimiterCoverage='accepted-source-window-v1', vendorManifest='fixture',
                                  xrayLimiterEntitlements=['e'], xrayLimiterLogUtcOffsetMinutes=420,
                                  xrayAopSince=start.isoformat(), allowedActions=['suspend', 'resume'])
                    (root/'policy').write_text(json.dumps(policy))
                    evidence = root/'xray-ip-evidence-e.json'
                    old = now - dt.timedelta(seconds=50)
                    evidence.write_text(json.dumps({'firstExceededAt': old.isoformat()}))
                    timing = {'warning': old.timestamp()}
                    rows = {'sample': (protocol, account['expiry'], 'test')}
                    ips = ['.'.join([str(n)]*4) for n in [8, 9, 11, 12]]
                    def traffic(at, count):
                        return ''.join(hit(ip, at) * 3 for ip in ips[:count])
                    with (patch.multiple(limiter.bridge, STATE=root, POLICY=root/'policy', LOCK=str(root/'lock')),
                          patch.multiple(limiter, LOG=root/'log', LIMITS=root),
                          patch.object(limiter, 'verify_vendor_manifest'), patch.object(proxy, 'verify_pins'),
                          patch.object(limiter, 'transition') as transition,
                          patch.object(jobs, 'paths', return_value=[None, limit]),
                          patch.object(jobs.vendor, 'timer', side_effect=lambda *_: dict(timing)),
                          patch.object(jobs.vendor, 'set_timer', side_effect=lambda n, r, v: timing.update(v)),
                          patch.object(jobs.vendor, 'change') as change):
                        limiter.LOG.write_text(traffic(old, 4)+traffic(now, cap))
                        self.assertEqual(limiter.scan(now)['changed'], [])
                        self.assertNotIn('firstExceededAt', json.loads(evidence.read_text()))
                        self.assertEqual(jobs.sources(policy, {'sample'}, False, now), {'sample': cap})
                        limiter.LOG.write_text(traffic(now, cap+1))
                        self.assertEqual(limiter.scan(now)['changed'], [])
                        jobs.limit(policy, rows, set(), now, False)
                        change.assert_not_called()
                        self.assertEqual(limiter.scan(second)['changed'], [])  # only previous hits
                        limiter.LOG.write_text(traffic(now, cap+1)+traffic(second, cap+1))
                        disabled = dict(policy, xrayIpAutoLock=False)
                        (root/'policy').write_text(json.dumps(disabled))
                        self.assertEqual(limiter.scan(second)['changed'], [])
                        transition.assert_not_called()
                        jobs.limit(disabled, rows, set(), second, False)
                        change.assert_not_called()
                        (root/'policy').write_text(json.dumps(policy))
                        self.assertEqual(limiter.scan(second)['changed'][0]['action'], 'suspend')
                        jobs.limit(policy, rows, set(), second, False)
                        self.assertEqual(change.call_args.args[0], 'lock')
                        lock = restriction_state.restrict(None, 'ip_limit', second, now+dt.timedelta(days=2))
                        lock['phase'] = 'confirmed'
                        (root/'restriction-account-e.json').write_text(json.dumps(lock))
                        (root/'policy').write_text(json.dumps(disabled))
                        self.assertFalse(limiter.scan(second+dt.timedelta(seconds=1199))['changed'])
                        self.assertEqual(limiter.scan(second+dt.timedelta(seconds=1200))['changed'][0]['action'], 'resume')
                        self.assertEqual(transition.call_count, 2)

    def test_xray_switch_preserves_ssh_and_quota_enforcement(self):
        policy = {'xrayIpAutoLock': False}
        now = dt.datetime.now(dt.timezone.utc)
        rows = {'sample': ('ssh', '2030-01-01', 'test')}
        with (patch.object(jobs, 'number', return_value=1),
              patch.object(jobs, 'sources', return_value={'sample': 2}),
              patch.object(jobs.vendor, 'timer', return_value={'warning': now.timestamp()-60}),
              patch.object(jobs.vendor, 'change') as change):
            jobs.limit(policy, rows, set(), now, True)
            self.assertEqual(change.call_args.args[0], 'lock')
        rows['sample'] = ('vmess', '2030-01-01', 'test')
        with (patch.object(jobs.bridge, '_LOCK_FD', None), patch.object(jobs.vendor, 'runtime', return_value=policy),
              patch.object(jobs.vendor, 'config_rows', return_value=(rows, set(), set())),
              patch.object(jobs, 'collect'), patch.object(jobs, 'number', side_effect=[100, 101, 100]),
              patch.object(jobs.vendor, 'change') as change):
            jobs.run('/usr/bin/cron_quota', 1)
            self.assertEqual(change.call_args.args[0], 'lock')
