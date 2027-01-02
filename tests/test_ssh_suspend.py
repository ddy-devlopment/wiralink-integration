import datetime as dt
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'sources'))
import bridge
import expired_cleanup as cleanup
import managed_expiry as expiry
import ssh_sessions as sessions
import ssh_limiter


class SuspendTests(unittest.TestCase):
    def test_proxy_hides_ip_but_does_not_hide_authenticated_session(self):
        now = dt.datetime.now(dt.timezone.utc)
        for address in ('127.0.0.1', '::1'):
            log = f'{now.isoformat()} host sshd[51]: Accepted password for demo from {address} port 1234 ssh2'
            def observe(names, with_pids=False):
                result = sessions.parse_session_report('50 1 /usr/sbin/sshd\n51 50 sshd: demo [priv]',
                    f'ESTAB 0 0 127.0.0.1:22 [{address}]:1234 users:(("sshd",pid=51,fd=3))',
                    'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=50,fd=3))', log, names,
                    process_started={51: now.timestamp()-1}, now=now, with_pids=with_pids)
                return sessions._bind_sessions(result, {51: 42}, names) if with_pids else result
            self.assertEqual(observe(['demo'])['errors'][0]['reason'], 'SSH_PROXY_PEER_UNCONFIRMED')
            with patch.object(sessions, 'observe_session_report', side_effect=observe):
                self.assertEqual(sessions.verified_report('demo')['sessions']['demo'], [[51, 42]])
                with self.assertRaisesRegex(ValueError, 'TERMINATION_UNCONFIRMED'):
                    sessions.require_no_sessions('demo')
                original = log
                for log in ('', original.replace('for demo', 'for someone'), original.replace('1234', '9999')):
                    with self.assertRaises(ValueError):
                        sessions.verified_report('demo')
                log = original.replace(address, 'fe80::1')
                address = 'fe80::1'
                with self.assertRaises(ValueError):
                    sessions.verified_report('demo')

    def test_proxy_report_without_verified_process_cannot_signal_or_confirm(self):
        error = dict(username='demo', reason='SSH_PROXY_PEER_UNCONFIRMED')
        with patch.object(sessions,'observe_session_report') as observe, patch.object(sessions,'_account_uid'), \
                patch.object(sessions,'_snapshot',return_value={51:{'starttime':'43'}}), patch.object(sessions,'_signal_target') as signal:
            for rows, errors in [([], [error]), ([[51,42]], [error,dict(error,reason='SSH_AUTH_UNCONFIRMED')]),
                                 ([[51,42]], [error])]:
                observe.return_value = dict(peers={'demo':[]}, sessions={'demo':rows}, errors=errors)
                with self.assertRaises(ValueError): sessions.terminate_ssh_sessions('demo')
                with self.assertRaises(ValueError): sessions.require_no_sessions('demo')
            signal.assert_not_called()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        self.now = dt.datetime.now(dt.timezone.utc)
        self.policy = dict(nodeId='node', installationId='install', hybrid=True, mutations=True,
            allowedActions=['suspend'], machineId='lab', vendorManifest='manifest', sshLimiterCoverage='direct-ssh-v1',
            sshLimiterEntitlements=[])
        for target, key, value in [(bridge,'STATE',self.state), (bridge,'POLICY',self.state/'policy'),
                (bridge,'LOCK',self.state/'lock')]:
            p = patch.object(target, key, value); p.start(); self.addCleanup(p.stop)
        for target in ['node_identity.validate','bridge.verify_vendor_manifest','ssh_limiter.verify_vendor_manifest',
                       'expired_cleanup.verify_ssh_login_lock','managed_expiry.require_runtime','managed_expiry.legacy_source']:
            p = patch(target); p.start(); self.addCleanup(p.stop)
        for target, value in [('expired_cleanup.policy_for', self.policy), ('managed_expiry_enrollment.check_mutation', True),
                              ('bridge.owned_lock', True), ('bridge.guard','present')]:
            p = patch(target, return_value=value); p.start(); self.addCleanup(p.stop)
        orig = Path.read_text
        def read(path, *args, **kwargs):
            if path == Path('/etc/machine-id'): return 'lab'
            if path.parent == Path('/etc/kyt/limit/ssh/ip'): return '1'
            return orig(path, *args, **kwargs)
        p = patch.object(Path, 'read_text', read); p.start(); self.addCleanup(p.stop)

    def pending(self, name, reason, command):
        deadline = (self.now + dt.timedelta(hours=1 if reason=='admin' else -1)).isoformat()
        account = dict(username=name, protocol='ssh', access='resume', expiry='2099-01-01',
                       entitlementExpiresAt=deadline, data={'password':'demo'})
        lock = dict(reason=reason, generation='one', phase='applying', status='locked', commandId=command,
                    expiresAt=deadline, transition='suspend')
        req = dict(version=1, action='suspend', reason=reason, commandId=command, entitlementId=name,
                   protocol='ssh', username=name)
        self.policy['sshLimiterEntitlements'].append(name)
        bridge.save(bridge.POLICY, self.policy)
        bridge.save(self.state/f'account-{name}.json', account)
        bridge.save(self.state/f'restriction-account-{name}.json', lock)
        bridge.save(self.state/f'command-{command}.json', dict(status='dispatching',hash=cleanup.enrollment.request_hash(req)))
        return account, lock, req

    def test_admin_and_expiry_recover_without_replaying_or_assuming_empty_sessions(self):
        a, lock, _ = self.pending('demo', 'admin', 'op')
        self.pending('other', 'expiry', 'second')
        self.assertIsNotNone(cleanup.ssh_expiry_hold(bridge, 'demo', a, lock))
        with patch.object(bridge,'execute') as execute, patch.object(ssh_limiter, 'observe_session_report',
                return_value=dict(peers={}, transports={}, errors=[])), patch.object(cleanup,'require_no_sessions') as verify:
            verify.side_effect = lambda name: (_ for _ in ()).throw(ValueError()) if name=='demo' else None
            ssh_limiter.scan()
            self.assertEqual(cleanup.read(self.state/'command-op.json')['status'], 'dispatching')
            self.assertEqual(cleanup.read(self.state/'account-other.json')['access'], 'expired')
            verify.side_effect = None
            ssh_limiter.scan()
            self.assertEqual(cleanup.read(self.state/'account-demo.json')['access'], 'suspend')
            self.assertEqual(cleanup.read(self.state/'command-op.json')['result']['restrictions'], ['admin'])
            execute.assert_not_called()

    def call(self, request):
        payload = io.BytesIO(json.dumps(request).encode())
        with patch.object(sys,'stdin',SimpleNamespace(buffer=payload)):
            return bridge.main()

    def test_panel_arriving_during_local_expiry_leaves_no_second_receipt(self):
        instant = (self.now-dt.timedelta(hours=1)).isoformat()
        fields = ['demo','ssh','demo','2099-01-01',instant]
        command = 'expiry-'+hashlib.sha256(json.dumps(fields).encode()).hexdigest()
        _, _, req = self.pending('demo', 'expiry', command)
        panel = dict(req,commandId='panel')
        with patch.object(bridge,'execute',wraps=bridge.execute) as execute, patch.object(cleanup,'require_no_sessions') as verify:
            with self.assertRaisesRegex(ValueError,'RESTRICTION_UNCONFIRMED'): self.call(panel)
            self.assertFalse((self.state/'command-panel.json').exists())
            self.assertEqual(self.call(dict(version=1,action='receipt',commandId='panel')), {'status':'unknown'})
            with bridge.mutation_lock(): result = cleanup.confirm_ssh(bridge,'demo',command)
            lookup = dict(version=1,action='receipt',commandId=command,expectedSuspend=req)
            self.assertEqual(self.call(lookup),result)
            with self.assertRaises(ValueError): self.call(dict(lookup,expectedSuspend=dict(req,reason='admin')))
            # If the first request from Panel arrives after the VPS finished, reuse
            # its verified result without locking or signalling the account again.
            verify.side_effect = ValueError('SSH_SESSION_TERMINATION_UNCONFIRMED')
            with self.assertRaises(ValueError): self.call(panel)
            self.assertFalse((self.state/'command-panel.json').exists())
            verify.side_effect = None
            self.assertEqual(self.call(panel),result)
            self.assertEqual(self.call(dict(lookup,commandId='panel',expectedSuspend=panel)),result)
            execute.assert_not_called()

    def test_fresh_expiry_continues_same_pass_after_verified_ssh_lock(self):
        plan = []
        for name in ('demo', 'other'):
            account, lock, request = self.pending(name, 'expiry', 'cmd-'+name)
            receipt = self.state/('command-cmd-'+name+'.json')
            receipt.unlink()
            (self.state/f'restriction-account-{name}.json').unlink()
            plan.append((self.state/f'account-{name}.json',account,None,receipt,request,cleanup.enrollment.request_hash(request)))
        def execute(req,path):
            first = req['username']=='demo'
            bridge.save(path.with_name('restriction-'+path.name),dict(lock,commandId=req['commandId'],
                expiresAt=cleanup.read(path)['entitlementExpiresAt'],phase='applying' if first else 'confirmed'))
            if first: raise ValueError('SSH_AUTH_UNCONFIRMED')
            return dict(status='success',verified=True,access='suspend',restrictionPhase='confirmed',restrictions=['expiry'])
        with bridge.mutation_lock(), patch.object(bridge,'execute',side_effect=execute):
            expiry.enforce(plan,bridge)
        self.assertEqual([cleanup.read(row[3])['status'] for row in plan], ['dispatching','succeeded'])

    def test_expiry_scan_skips_proven_pending_ssh_only(self):
        a, _, _ = self.pending('demo', 'admin', 'op')
        b = dict(a,username='other',entitlementExpiresAt=(self.now-dt.timedelta(minutes=1)).isoformat())
        bridge.save(self.state/'account-other.json',b)
        accounts = [(x['username'],self.state/('account-'+x['username']+'.json'),x) for x in (a,b)]
        def plan(): return expiry.prepare(b'',self.policy,self.state,None,None,'lab',self.now,bridge)[1]
        with bridge.mutation_lock(), patch.object(expiry,'enrolled',return_value=(accounts,{},[],{})), \
                patch.object(bridge,'owned_lock',side_effect=lambda x:x==a), patch.object(bridge,'shadow_hash',return_value='active'), \
                patch.object(bridge,'observed',return_value=dict(present=True,expiry=b['expiry'])):
            self.assertEqual([x[1]['username'] for x in plan()],['other'])
            for name in ('unknown','op'):
                marker = self.state/f'command-{name}.json'
                bridge.save(marker,dict(hash='wrong',status='dispatching'))
                with self.assertRaises(ValueError): plan()
                marker.unlink()
