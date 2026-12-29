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
