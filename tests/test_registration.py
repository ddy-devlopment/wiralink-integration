import json
import io
from contextlib import nullcontext
import sys
import tempfile
import unittest
from uuid import uuid4
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'sources'))
import bridge
import recovery_guard


OLD_HOST, NEW_HOST = ('.'.join([octet] * 4) for octet in ('8', '1'))


def fixture_identity():
    return dict(nodeId=str(uuid4()), installationId=str(uuid4()), machineId=uuid4().hex)


def call(**request):
    with patch.object(sys,'stdin',io.TextIOWrapper(io.BytesIO(json.dumps(dict(version=1,**request)).encode()))):
        return bridge.main()


class Registration(unittest.TestCase):
    def test_registration_entry_uses_fixed_files_and_rejects_linked_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            node=root/'wiralink-vpn'
            stage=root/'wiralink-integration-stage'
            node.mkdir();stage.mkdir()
            identity=fixture_identity()
            common=dict(host=OLD_HOST,nodeId=identity['nodeId'])
            paths=[root/'integration-settings.json',stage/'settings.json',node/'installation.json',node/'policy.json']
            for path in paths[:2]:bridge.save(path,dict(common,hybrid=True))
            bridge.save(paths[2],dict(identity,host=common['host'],profile='fresh-vendor-v1'))
            bridge.save(paths[3],dict(identity,host=common['host'],mutations=True,installationProfile='fresh-vendor-v1',vendorManifest='fixture'))
            (root/'machine-id').write_text(identity['machineId'])
            request=dict(identity,action='updateRegistration',previousHost=common['host'],host=NEW_HOST)
            def location(s):
                return root/'machine-id' if s=='/etc/machine-id' else root/str(s).removeprefix('/root/')
            with patch.multiple(bridge,STATE=node/'state',POLICY=paths[-1],Path=location),patch.object(bridge,'mutation_lock',return_value=nullcontext()), \
                 patch.object(bridge,'verify_vendor_manifest'),patch.object(bridge.subprocess,'check_output',return_value=json.dumps([{'addr_info':[{'local':NEW_HOST}]}]).encode()):
                stage.rename(root/'other');stage.symlink_to(root/'other')
                with self.assertRaises(ValueError):call(**request)
                self.assertEqual(json.loads(paths[0].read_text())['host'],common['host'])
                stage.unlink();(root/'other').rename(stage)
                self.assertEqual(call(**request)['status'],'success')
                self.assertTrue(all(json.loads(p.read_text())['host']==request['host'] for p in paths))

    def test_observe_xray_ownership_conflict_and_open_runtime(self):
        with tempfile.TemporaryDirectory() as folder:
            state=Path(folder);config=state/'config.json';lock=state/'etc/xray/.lock.db';lock.parent.mkdir(parents=True)
            block=dict(anchor='#demo',marker='#! fixture 2099-01-01',entry='},{"email":"fixture","password":"example"')
            account=dict(protocol='trojan',username='fixture',access='revoke',expiry='2099-01-01',data=dict(uuid='example'),blocks=[block])
            path=state/'account-id.json'
            bridge.save(path,account)
            bridge.save(state/'restriction-account-id.json',dict(phase='confirmed',status='locked',reason='revoke',generation='x'))
            lock.write_text(block['marker']+' example\n')
            start='{"inbounds":[{"protocol":"trojan","tag":"demo","settings":{"clients":[{\n#demo\n'
            end='} ]}}]}'
            config.write_text(start+end)
            def observe():
                return call(action='observe',entitlementId='id',protocol='trojan',username='fixture',snapshot=account,verifyRevocation=True)
            with patch.multiple(bridge,STATE=state,POLICY=state/'policy',CONFIG=config,guard=lambda a,c,**kw:recovery_guard.guard(a,c,state,**kw)), \
                 patch.object(bridge,'service_ok',return_value=True),patch.object(bridge,'vendor_lock_row',return_value=(lock,[],[0])), \
                 patch.object(bridge.subprocess,'run') as runtime:
                self.assertEqual(observe()['revocationEvidence'],'external_lock_absent')
                self.assertNotIn('vendorLockOwned',json.loads(path.read_text()))
                bridge.save(path,dict(account,vendorLockOwned=True))
                self.assertEqual(observe()['revocationEvidence'],'owned_lock')
                lock.unlink();bridge.save(path,account)
                self.assertEqual(observe()['access'],'needs_reconciliation')
                config.write_text(start+block['marker']+'\n'+block['entry']+'\n'+end)
                runtime.return_value.stdout=b'{"users":[]}'
                self.assertNotIn('revocationEvidence',observe())
                runtime.return_value.stdout=b'{"users":[{"email":"fixture","account":{"password":"example"}}]}'
                self.assertEqual(observe()['revocationEvidence'],'open')
                config.write_text(config.read_text().replace('example','different'))
                self.assertEqual(observe()['access'],'identity_conflict')

    def test_ssh_reapply_requires_same_identity_and_checked_result(self):
        with tempfile.TemporaryDirectory() as folder:
            state=Path(folder);policy=state/'policy.json'
            installation=str(uuid4())
            bridge.save(policy,dict(host=OLD_HOST,machineId=Path('/etc/machine-id').read_text().strip(),installationProfile='fresh-vendor-v1',
                installationId=installation,nodeId=str(uuid4()),mutations=True,allowedActions=['revoke']))
            account=dict(username='fixture',protocol='ssh',access='revoke',expiry='2099-01-01',data=dict(password='fixture'))
            bridge.save(state/'account-id.json',account)
            bridge.save(state/'restriction-account-id.json',dict(phase='confirmed',status='locked',reason='revoke',generation='x'))
            args=dict(entitlementId='id',username='fixture',protocol='ssh',snapshot=account)
            with patch.multiple(bridge,STATE=state,POLICY=policy),patch.object(bridge,'mutation_lock',return_value=nullcontext()), \
                 patch.object(bridge,'service_ok',return_value=True),patch.object(bridge,'guard',return_value='present'), \
                 patch.object(bridge,'observed',side_effect=lambda *_:dict(present=True,expiry=account['expiry'])),patch.object(bridge,'owned_lock',return_value=False) as owned, \
                 patch.object(bridge,'shadow_hash',return_value='fixture'),patch.object(bridge,'execute') as execute:
                self.assertEqual(call(action='observe',verifyRevocation=True,**args)['revocationEvidence'],'open')
                correction=dict(args,action='revoke',commandId='demo',reapplyRevocation=installation)
                with self.assertRaises(ValueError):call(**dict(correction,reapplyRevocation='other'))
                with self.assertRaises(ValueError):call(**dict(correction,username='different'))
                execute.assert_not_called()
                def lock(*a,**kw):
                    owned.return_value=True
                    return dict(status='success',verified=True,access='revoke',restrictionPhase='confirmed',restrictions=['revoke'])
                execute.side_effect=lock
                self.assertEqual(call(**correction)['revocationEvidence'],'owned_lock')
                self.assertEqual(call(**correction)['revocationEvidence'],'owned_lock')
                execute.assert_called_once()

    def test_resume_same_machine_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp)/name for name in ('settings','stage','installation','policy')]
            old, new = OLD_HOST, NEW_HOST
            identity = fixture_identity()
            for path in paths:
                bridge.save(path,dict(identity,host=old,mutations=True,installationProfile='fresh-vendor-v1',keep=7))
            request=dict(identity,host=new,previousHost=old)
            for changed,local in [({'machineId':'2'*32},[new]),({'installationId':'other'},[new]),({},[old])]:
                with self.assertRaises(ValueError):
                    bridge.update_registration(paths,dict(request,**changed),identity['machineId'],local)
            self.assertTrue(all(json.loads(p.read_text())['host']==old for p in paths))
            bridge.save(paths[0],dict(json.loads(paths[0].read_text()),host=new))
            for _ in range(2):
                bridge.update_registration(paths,request,identity['machineId'],[new])
            for path in paths:
                self.assertEqual((json.loads(path.read_text())['host'],json.loads(path.read_text())['keep']),(new,7))

    def test_foreign_lock_is_observed_only(self):
        account=dict(protocol='trojan',username='fixture',access='revoke')
        result=dict(access='locked_unknown',present=False,restrictionPhase='confirmed',restrictions=['revoke'])
        with patch.object(bridge,'validate_snapshot',return_value=('trojan','fixture','fixture')), \
             patch.object(bridge,'vendor_lock_row',return_value=(None,None,[1])),patch.object(bridge,'guard',return_value='absent'), \
             patch.object(bridge,'save',side_effect=AssertionError):
            self.assertEqual(bridge.revocation_evidence(account,account,result),'external_lock_absent')
            self.assertNotIn('vendorLockOwned',account)
            self.assertIsNone(bridge.revocation_evidence(account,account,dict(result,present=True)))
            self.assertIsNone(bridge.revocation_evidence(account,account,dict(result,access='identity_conflict')))
