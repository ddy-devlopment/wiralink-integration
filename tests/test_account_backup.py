import base64
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'sources'))
import backup_export as export
import fresh_baseline
from managed_expiry_inventory import FILENAME


class AccountBackup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.limit = self.root/'etc/vmess/demoVM123'
        self.usage = self.root/'etc/limit/vmess/demoVM123'
        self.usage.parent.mkdir(parents=True)
        for path in ('.lock.db', 'config.json'):
            self.write('etc/xray/'+path, b'')
        self.write('etc/vmess/.vmess.db', b'')
        self.write('etc/kyt/limit/vmess/ip/demoVM123', b'1')
        self.limit.write_bytes(b'0\n')
        self.account = dict(protocol='vmess', username='demoVM123', access='active')
        self.state = {FILENAME: json.dumps(dict(version=1, generation=1, entries={
            'sample': dict(protocol='vmess', username='demoVM123', state='managed')})).encode()}

    def write(self, name, data):
        file = self.root/name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)

    def backup(self):
        self.state['account-sample.json'] = json.dumps(self.account).encode()
        rows = [dict(path=k, size=len(v), data=base64.b64encode(v).decode(), sha256=export.hashlib.sha256(v).hexdigest())
                for k,v in self.state.items()]
        payload = dict(version=4, host='.'.join(['8']*4), machineId=uuid.uuid4().hex, nodeId=str(uuid.uuid4()),
                       installationId=str(uuid.uuid4()), installationProfile='fresh-vendor-v1', createdAt='2026-01-01T00:00:00Z',
                       files=rows, directories=[], fileCount=len(rows), totalBytes=sum(r['size'] for r in rows),
                       manifestSha256=export.manifest_hash(rows, []))
        key = fresh_baseline.X25519PrivateKey.generate()
        packet = export.seal_account_pair(payload, key.public_key().public_bytes_raw(), self.root)
        decoded = fresh_baseline.decrypt(packet['archive'], key.private_bytes_raw())
        self.assertEqual(decoded['identity'], packet['identity'])
        return {k:base64.b64decode(v['data']) for k,v in decoded['files'].items()}

    def test_unlimited_without_counter_preserves_absence(self):
        files = self.backup()
        self.assertNotIn('vendor/etc/limit/vmess/demoVM123', files)
        self.assertEqual(files['vendor/etc/vmess/demoVM123'], b'0\n')
        self.assertFalse(self.usage.exists())
        self.assertEqual(files['integration/account-sample.json'], self.state['account-sample.json'])

    def test_existing_counter_is_always_preserved(self):
        self.usage.write_bytes(b'123\n')
        for limit in (b'0', b'1073741824'):
            self.limit.write_bytes(limit)
            self.assertEqual(self.backup()['vendor/etc/limit/vmess/demoVM123'], b'123\n')

    def test_missing_counter_requires_unambiguous_unlimited(self):
        for limit in (b'1073741824', b'', b'unknown'):
            self.limit.write_bytes(limit)
            with self.assertRaises((FileNotFoundError, ValueError)):
                self.backup()
        self.limit.write_bytes(b'0')
        self.account['quotaPeriodId'] = 'period'
        with self.assertRaises((FileNotFoundError, ValueError)):
            self.backup()
        del self.account['quotaPeriodId']
        self.state['quota-sample.json'] = b'{}'
        with self.assertRaises((FileNotFoundError, ValueError)):
            self.backup()

    def test_appearing_counter_invalidates_snapshot(self):
        original = export.read_file
        def read(fd, name):
            try:
                return original(fd, name)
            except FileNotFoundError:
                self.usage.write_bytes(b'57')
                raise
        with patch.object(export, 'read_file', read), self.assertRaisesRegex(ValueError, 'BACKUP_SOURCE_CHANGED'):
            self.backup()
