import datetime as dt
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'sources'))
import bridge
import expired_cleanup as cleanup
import ssh_sessions


class ExpiryTests(unittest.TestCase):
    def test_cleanup_preflight_and_interrupted_command_leave_files_untouched(self):
        from types import SimpleNamespace
        from io import BytesIO
        import uuid
        import os
        end = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)).isoformat()
        user, secret = 'andi.1-VM101', str(uuid.uuid4())
        req = dict(version=1, commandId='op', entitlementId='acct', protocol='vmess', username=user,
                   action='checkCleanup', category='paid', nodeId='node', installationId='install',
                   restrictionGeneration='one', expiresAt=end, cleanupMode='revoked')
        policy = dict(mutations=True, machineId='fixture', nodeId='node', installationId='install',
                      allowedActions=['cleanup','revoke'], managedExpiryEnabled=True, quotaEntitlements={},
                      xrayLimiterEntitlements=['acct'], sshLimiterEntitlements=[])
        expiry = end[:10]
        account = dict(protocol='vmess', username=user, access='revoke', entitlementExpiresAt=end, expiry=expiry,
                       data={'uuid':secret}, vendorLockOwned=True, blocks=cleanup.vendor.blocks_for(user,'vmess',expiry,secret))
        lock = dict(status='locked', generation='one', phase='confirmed', reason='revoke', expiresAt=end)
        inventory = dict(version=1, generation=2, entries={'acct':dict(state='managed',protocol='vmess',username=user)})
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def paths(proto, name):
                return tuple(root/(proto+'-'+key) for key in ('db','ip','cap','usage'))
            db, ip, cap, _ = paths('vmess',user)
            db.write_text(f'### {user} {expiry} {secret} 0 1\n')
            ip.write_text('1')
            cap.write_text('0')
            (root/'config').write_text('')
            (root/'locks').write_text(f'#vmess\n### {user} {expiry} {secret}\n#vless\n#trojan\n')
            for name, value in [('policy',policy), ('account-acct.json',account), ('restriction-account-acct.json',lock),
                                (cleanup.inventory.FILENAME,inventory)]:
                (root/name).write_text(json.dumps(value))
            def files():
                return {f.name:f.read_bytes() for f in root.iterdir() if f.name!='lock'}
            def check():
                with patch.object(sys,'stdin',SimpleNamespace(buffer=BytesIO(json.dumps(req).encode()))):
                    return bridge.main()
            original_read = Path.read_text
            def read(path, *args, **kwargs):
                return 'fixture' if path==Path('/etc/machine-id') else original_read(path,*args,**kwargs)
            with (patch.object(bridge,'STATE',root), patch.object(bridge,'LOCK',root/'lock'),
                  patch.object(cleanup.enrollment,'LOCK',root/'lock'), patch.object(bridge,'POLICY',root/'policy'),
                  patch.object(bridge,'CONFIG',root/'config'), patch.object(cleanup.vendor,'paths',paths),
                  patch.object(cleanup.vendor,'LOCK_DB',root/'locks'), patch.object(cleanup.vendor,'HISTORY',root/'history'),
                  patch.object(Path,'read_text',read), patch('node_identity.validate'),
                  patch.object(cleanup,'policy_for',side_effect=lambda b:cleanup.read(b.POLICY)),
                  patch.object(bridge,'vendor_lock_row',return_value=(None,None,[user])),
                  patch.object(bridge,'guard',return_value='absent'), patch.object(bridge,'save') as save,
                  patch.object(cleanup.subprocess,'run',return_value=SimpleNamespace(returncode=2)) as run):
                before = files()
                prior = os.umask(0o077)
                try:
                    self.assertEqual(check()['action'],'checkCleanup')
                    self.assertEqual(before,files())
                    (root/'command-other.json').write_text('{"status":"dispatching"}')
                    interrupted = files()
                    with self.assertRaises(ValueError):
                        check()
                    self.assertEqual(interrupted,files())
                    save.assert_not_called()
                    self.assertEqual([c.args[0] for c in run.call_args_list], [['getent',db,user] for db in ('passwd','group')])
                finally:
                    os.umask(prior)

    def test_permanent_revoke_all_known_holds_without_opening_access(self):
        import itertools
        now = dt.datetime.now(dt.timezone.utc)
        end = (now + dt.timedelta(hours=1)).isoformat()
        account = dict(access='revoke', entitlementExpiresAt=end, activatedAt=(now-dt.timedelta(hours=23)).isoformat())
        lock = dict(status='locked', generation='a', phase='confirmed', reason='revoke', expiresAt=end)
        req = dict(expiresAt=end, category='paid', restrictionGeneration='a', cleanupMode='revoked')
        for flags in itertools.product([True,False], repeat=4):
            reasons = ['revoke'] + list(itertools.compress(['admin','quota','ip_limit','expiry'], flags))
            for category in ('paid','free','trial'):
                cleanup.eligible(dict(req,category=category), account, dict(lock,reasons=reasons), now)
        for change in (dict(reasons=['admin']), dict(reasons=['revoke','other']), dict(phase='applying'), dict(generation='b')):
            with self.assertRaises(ValueError):
                cleanup.eligible(req, account, dict(lock,**change), now)
        for change in (dict(cleanupMode='expired'),dict(category='other'),dict(expiresAt=now.isoformat())):
            with self.assertRaises(ValueError):
                cleanup.eligible(dict(req,**change),account,lock,now)
        with self.assertRaises(ValueError):
            cleanup.eligible(req,dict(account,access='expired'),dict(lock,reason='expiry'),now)

    def test_account_hold_is_read_only_and_bound_to_a_finished_ssh_write(self):
        deadline = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)).isoformat()
        account = dict(protocol='ssh', access='active', username='demo', entitlementExpiresAt=deadline, expiry='2099-01-01')
        lock = dict(phase='applying', status='locked', generation='one', expiresAt=deadline, commandId='op', transition='suspend', reason='expiry')
        request = dict(version=1, commandId='op', entitlementId='acct', action='suspend', reason='expiry', username='demo', protocol='ssh')
        pending = dict(status='dispatching', hash=cleanup.enrollment.request_hash(request))
        policy = dict(allowedActions=['suspend'], nodeId='node', installationId='install')
        with tempfile.TemporaryDirectory() as root, patch.object(bridge,'STATE',Path(root)), patch.object(bridge,'LOCK',Path(root)/'lock'), \
                patch.object(cleanup,'policy_for',return_value=policy) as gate, patch.object(cleanup.enrollment,'check_mutation',return_value=True), \
                patch.object(cleanup,'verify_ssh_login_lock') as login, patch.object(bridge,'save') as save:
            for name, data in [('account-acct', account), ('restriction-account-acct', lock), ('command-op', pending)]:
                (Path(root)/(name+'.json')).write_text(json.dumps(data))
            def inspect():
                return cleanup.ssh_expiry_hold(bridge,'acct',account,lock)
            with bridge.mutation_lock():
                self.assertIsNone(inspect())
            self.assertEqual(inspect(), dict(commandId='op',generation='one',nodeId='node',installationId='install',
                                              entitlementId='acct',expiresAt=deadline))
            login.side_effect=ValueError()
            self.assertIsNone(inspect())
            login.side_effect=None
            gate.side_effect=ValueError()
            self.assertIsNone(inspect())
            gate.side_effect=None
            (Path(root)/'command-other.json').write_text(json.dumps(pending))
            self.assertIsNone(inspect())
            (Path(root)/'command-other.json').unlink()
            for change in (dict(hash='wrong'),dict(status='succeeded')):
                (Path(root)/'command-op.json').write_text(json.dumps(dict(pending,**change)))
                self.assertIsNone(inspect())
            save.assert_not_called()

    def test_paid_inclusive_boundary_and_renewed_or_unknown_proof(self):
        expired = dt.datetime.now(dt.timezone.utc)
        end = expired + dt.timedelta(days=30)
        account = dict(access='expired', entitlementExpiresAt=expired.isoformat())
        lock = dict(status='locked', generation='a', phase='confirmed', reason='expiry', expiresAt=expired.isoformat())
        req = dict(expiresAt=expired.isoformat(), category='paid', restrictionGeneration='a')
        with self.assertRaises(ValueError):
            cleanup.eligible(req, account, lock, end)
        after = end + dt.timedelta(milliseconds=1)
        cleanup.eligible(req, account, lock, after)
        cleanup.eligible(dict(req,cleanupMode='expired'),account,dict(lock,reasons=['expiry','ip_limit','quota']),after)
        with self.assertRaises(ValueError):
            cleanup.eligible(dict(req,cleanupMode='expired'),account,dict(lock,reasons=['expiry','quota']),end)
        cleanup.eligible(dict(req, category='free'), account, lock, expired)
        for change in (dict(phase='applying'), dict(generation='b'), dict(reasons=['admin','expiry']), dict(status='unlocked')):
            with self.assertRaises(ValueError):
                cleanup.eligible(req, account, dict(lock, **change), after)
        for change in (dict(access='active'), dict(entitlementExpiresAt=after.isoformat())):
            with self.assertRaises(ValueError):
                cleanup.eligible(req, dict(account, **change), lock, after)

    def test_minutes_require_terminal_trial_and_day_receipt(self):
        start = dt.datetime.now(dt.timezone.utc)
        end = start + dt.timedelta(minutes=30)
        account = dict(access='revoke', activatedAt=start.isoformat(), entitlementExpiresAt=(start+dt.timedelta(days=1)).isoformat())
        lock = dict(status='locked', generation='a', phase='confirmed', reason='revoke', expiresAt=account['entitlementExpiresAt'])
        req = dict(expiresAt=end.isoformat(), category='trial', restrictionGeneration='a')
        cleanup.eligible(req, account, lock, end)
        with self.assertRaises(ValueError):
            cleanup.eligible(req, account, lock, start)
        with self.assertRaises(ValueError):
            cleanup.eligible(req, dict(account,access='expired'), dict(lock,reason='expiry'), end)

    @patch('ssh_sessions.time.sleep')
    @patch('ssh_sessions.observe_session_report')
    def test_ssh_needs_clean_report(self, observe, _sleep):
        empty = dict(errors=[], peers={'a':[]}, sessions={'a':[]})
        bad = dict(empty, errors=[{'reason':'SSH_PROCESS_UNCONFIRMED'}])
        observe.side_effect = [bad, empty]
        ssh_sessions.require_no_sessions('a')
        self.assertEqual(observe.call_count, 2)
        observe.side_effect = None
        for report in (bad, dict(empty,errors=None), dict(empty,sessions={}), dict(empty,sessions={'a':None}),
                       dict(empty,peers={'a':['peer']}), dict(empty,sessions={'a':[123]})):
            observe.return_value = report
            with self.assertRaises(ValueError):
                ssh_sessions.require_no_sessions('a')

    def test_usage_error_only(self):
        import io, tempfile
        with tempfile.TemporaryDirectory() as temp, patch.object(bridge,'STATE',Path(temp)/'state'), \
                patch.object(bridge,'POLICY',Path(temp)/'policy.json'), patch('os.geteuid',return_value=0), \
                patch('backup_export.collect',side_effect=ValueError('BACKUP_USAGE_REQUIRED')):
            bridge.POLICY.write_text(json.dumps({'nodeId':'a'}))
            with patch.object(sys, 'stdin', io.TextIOWrapper(io.BytesIO(b'{"version":1,"nodeId":"a","action":"account-backup"}'))):
                self.assertEqual(bridge.main(),dict(status='needs_reconciliation',code='BACKUP_USAGE_REQUIRED'))
