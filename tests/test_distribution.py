"""Archive rejection and fresh-only boundaries; no network or live installation."""
import base64
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from unittest import mock
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'sources'), str(ROOT / 'tools')]
import bootstrap
import integration_release
import node_identity


def _sample_keys():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    x_pub = base64.b64encode(
        X25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    ).decode('ascii')
    ed_pub = (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        .decode('ascii')
    )
    return x_pub, ed_pub


def _ipv4(*octets):
    return '.'.join(str(part) for part in octets)


class DistributionTests(unittest.TestCase):
    def test_identity_requires_fresh_policy(self):
        policy = dict(machineId='1' * 32, host=_ipv4(8, 8, 4, 4), nodeId=str(uuid.uuid4()),
                      installationId=str(uuid.uuid4()), installationProfile='fresh-vendor-v1')
        self.assertEqual(node_identity.require_runtime(policy, '1' * 32), policy['host'])
        with self.assertRaises(ValueError):
            node_identity.require_runtime(policy, '2' * 32)
        del policy['installationProfile']
        with self.assertRaises(ValueError):
            node_identity.require_runtime(policy, '1' * 32)

    def test_real_package_tamper_and_extract_boundaries(self):
        with tempfile.TemporaryDirectory() as temp:
            built = integration_release.build(ROOT / 'vendor-engine', temp)
            archive = Path(built['path'])
            descriptor = dict(tag=built['version'], archiveSha256=built['sha256'], manifestSha256=built['manifestSha256'])
            files = bootstrap.archive_files(archive, descriptor)
            self.assertIn('install.py', files)
            self.assertIn('sources/panel-entry.py', files)
            for name in ('replacement_restore', 'replacement_batch', 'replacement_quota', 'replacement_vmess_candidate'):
                self.assertIn('sources/' + name + '.py', files)
            with self.assertRaisesRegex(ValueError, 'MANIFEST_INVALID'):
                bootstrap.archive_files(archive, dict(descriptor, tag='v0.0.0-rc'))
            self.assertNotIn('sources/verify_historical_fixture_closeout.py', files)
            original = archive.read_bytes()
            archive.write_bytes(original + b'changed')
            with self.assertRaisesRegex(ValueError, 'ARCHIVE_HASH_MISMATCH'):
                bootstrap.archive_files(archive, descriptor)
            archive.write_bytes(original)
            for name, symlink in (('../outside', False), ('wiralink-integration/link', True)):
                with tarfile.open(archive, 'w:gz') as tar:
                    member = tarfile.TarInfo(name)
                    if symlink:
                        member.type = tarfile.SYMTYPE
                        member.linkname = '/etc/shadow'
                    else:
                        member.size = 1
                    tar.addfile(member, None if symlink else io.BytesIO(b'x'))
                descriptor['archiveSha256'] = hashlib.sha256(archive.read_bytes()).hexdigest()
                with self.assertRaisesRegex(ValueError, 'ARCHIVE_PATH_INVALID'):
                    bootstrap.archive_files(archive, descriptor)

    def test_hash_manifest_cannot_hide_payload_change(self):
        with tempfile.TemporaryDirectory() as temp:
            built = integration_release.build(ROOT / 'vendor-engine', temp)
            archive = Path(built['path'])
            descriptor = dict(tag=built['version'], archiveSha256=built['sha256'], manifestSha256=built['manifestSha256'])
            files = bootstrap.archive_files(archive, descriptor)
            files['install.py'] += b'\n# changed\n'
            with tarfile.open(archive, 'w:gz') as tar:
                for name, raw in files.items():
                    entry = tarfile.TarInfo('wiralink-integration/' + name)
                    entry.size = len(raw)
                    tar.addfile(entry, io.BytesIO(raw))
            descriptor['archiveSha256'] = hashlib.sha256(archive.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, 'PAYLOAD_HASH_MISMATCH'):
                bootstrap.archive_files(archive, descriptor)

    def test_detect_global_ipv4_ignores_non_global_and_handles_multi_ip(self):
        pub_a = _ipv4(8, 8, 4, 4)
        pub_b = _ipv4(1, 1, 1, 1)
        priv = _ipv4(10, 0, 0, 5)
        doc_ip = _ipv4(198, 51, 100, 10)
        payload = json.dumps([
            {'ifname': 'lo', 'addr_info': [{'local': '127.0.0.1'}]},
            {'ifname': 'eth1', 'addr_info': [{'local': priv}]},
            {'ifname': 'eth2', 'addr_info': [{'local': doc_ip}]},
            {'ifname': 'eth0', 'addr_info': [{'local': pub_a}, {'local': pub_a}]},
        ]).encode()
        with mock.patch.object(bootstrap.subprocess, 'check_output', return_value=payload):
            detected = bootstrap.detect_global_ipv4s()
        self.assertEqual(detected, [pub_a])
        self.assertEqual(bootstrap.resolve_host('', detected), pub_a)
        with self.assertRaisesRegex(ValueError, 'GLOBAL_IPV4_NOT_DETECTED'):
            bootstrap.resolve_host('', [])
        with self.assertRaisesRegex(ValueError, 'MULTIPLE_GLOBAL_IPV4_SPECIFY_HOST'):
            bootstrap.resolve_host('', [pub_a, pub_b])
        self.assertEqual(bootstrap.resolve_host(pub_b, [pub_a, pub_b]), pub_b)

    def test_noninteractive_configure_creates_private_settings_and_blocks_overwrite(self):
        pub_ip = _ipv4(8, 8, 4, 4)
        x_pub, ed_pub = _sample_keys()
        args = types.SimpleNamespace(
            host='',
            node_id='',
            backup_recipient=x_pub,
            panel_ssh_key=ed_pub,
            ensure_deps=False,
        )
        with tempfile.TemporaryDirectory() as temp:
            sp = Path(temp) / 'integration-settings.json'
            out = bootstrap.configure(ROOT, args, settings_path=sp, detector=lambda: [pub_ip])
            self.assertEqual(out['status'], 'configured')
            self.assertEqual(out['host'], pub_ip)
            self.assertTrue(sp.is_file())
            saved = json.loads(sp.read_text(encoding='utf-8'))
            self.assertEqual(saved['host'], pub_ip)
            self.assertEqual(saved['backupRecipient'], x_pub)
            self.assertEqual(saved['panelSshPublicKey'], ed_pub)
            self.assertEqual(str(uuid.UUID(saved['nodeId'])), saved['nodeId'])
            with self.assertRaisesRegex(ValueError, 'SETTINGS_EXISTS_PRESERVED'):
                bootstrap.configure(ROOT, args, settings_path=sp, detector=lambda: [pub_ip])

    def test_quickstart_refuses_existing_state_without_replay(self):
        x_pub, ed_pub = _sample_keys()
        args = types.SimpleNamespace(
            host='',
            node_id='',
            backup_recipient=x_pub,
            panel_ssh_key=ed_pub,
            ensure_deps=False,
        )
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            sp = base / 'integration-settings.json'
            st = base / 'stage'
            lr = base / 'lab'
            st.mkdir()
            with self.assertRaisesRegex(ValueError, 'EXISTING_STATE_INSPECT_STATUS'):
                bootstrap.quickstart(
                    ROOT,
                    {'manifestSha256': 'a' * 64},
                    args,
                    settings_path=sp,
                    stage_path=st,
                    node_root=lr,
                )

    def test_ssh_host_fingerprint_and_quickstart_happy_path(self):
        pub_ip = _ipv4(1, 1, 1, 1)
        x_pub, ed_pub = _sample_keys()
        _, host_ed_pub = _sample_keys()
        expected_fp, expected_key = bootstrap.ssh_ed25519_fingerprint(host_ed_pub + ' root@vps\n')
        self.assertTrue(expected_fp.startswith('SHA256:'))
        self.assertEqual(expected_key, host_ed_pub)

        args = types.SimpleNamespace(
            hybrid=True,
            host='',
            node_id='',
            backup_recipient=x_pub,
            panel_ssh_key=ed_pub,
            ensure_deps=False,
        )
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            sp = base / 'integration-settings.json'
            st = base / 'stage'
            lr = base / 'lab'
            mp = base / 'machine-id'
            hp = base / 'ssh_host_ed25519_key.pub'
            mp.write_text('9' * 32 + '\n', encoding='utf-8')
            hp.write_text(host_ed_pub + ' root@test\n', encoding='utf-8')
            calls = []

            def fake_runner(root, action_args):
                calls.append(action_args)
                action = action_args[0]
                if action == 'preflight':
                    return subprocess.CompletedProcess([], 0, stdout='{"status":"preflight-passed"}', stderr='')
                if action == 'install':
                    return subprocess.CompletedProcess([], 0, stdout='{"status":"submitted"}', stderr='')
                return subprocess.CompletedProcess(
                    [],
                    0,
                    stdout=json.dumps({'status': 'activated', 'readyForSales': False, 'automaticReplayAllowed': False}),
                    stderr='',
                )

            buf = io.StringIO()
            with mock.patch.object(bootstrap, 'missing_dependencies', return_value=[]), \
                 mock.patch.object(sys, 'stdout', buf):
                rc = bootstrap.quickstart(
                    ROOT,
                    {'manifestSha256': 'b' * 64},
                    args,
                    settings_path=sp,
                    stage_path=st,
                    node_root=lr,
                    machine_id_path=mp,
                    host_pub_path=hp,
                    runner=fake_runner,
                    unit_state_fn=lambda: 'active',
                    detector=lambda: [pub_ip],
                )
            self.assertEqual(rc, 0)
            self.assertEqual([c[0] for c in calls], ['preflight', 'install', 'status'])
            out = json.loads(buf.getvalue())
            self.assertEqual(out['status'], 'activated')
            self.assertEqual(out['nodeRegistration']['host'], pub_ip)
            self.assertEqual(out['nodeRegistration']['machineId'], '9' * 32)
            self.assertEqual(out['nodeRegistration']['sshHostKeyFingerprint'], expected_fp)
            self.assertEqual(out['nodeRegistration']['sshHostPublicKey'], host_ed_pub)
            settings = json.loads(sp.read_bytes())
            self.assertTrue(settings['hybrid'])
            self.assertNotIn('aopPublicChain', settings)
            with mock.patch.object(sys, 'stdout', io.StringIO()) as terminal:
                bootstrap.summary(out)
            self.assertIn('Node ID: ' + settings['nodeId'], terminal.getvalue())
            self.assertIn('Fingerprint SSH server (ED25519): ' + expected_fp, terminal.getvalue())
            self.assertNotIn(host_ed_pub, terminal.getvalue())
            self.assertNotIn(out['nodeRegistration']['machineId'], terminal.getvalue())

    def test_target_files_preserves_immutable_and_append_only_flags(self):
        import fresh_install_support as support

        _, admin_pub = _sample_keys()
        _, panel_pub = _sample_keys()
        with tempfile.TemporaryDirectory() as temp:
            fs = Path(temp)
            ssh_dir = fs / 'root/.ssh'
            cron_dir = fs / 'etc/cron.d'
            backup = fs / 'backup'
            ssh_dir.mkdir(parents=True, mode=0o700)
            cron_dir.mkdir(parents=True, mode=0o755)
            backup.mkdir(mode=0o700)
            ak = ssh_dir / 'authorized_keys'
            ak.write_text(admin_pub + ' admin\n', encoding='utf-8')
            ak.chmod(0o600)

            active_flags = {str(ak): {'i', 'a'}}
            orig_write = support.release.write

            def fake_which(cmd):
                return '/usr/bin/' + cmd if cmd in ('lsattr', 'chattr') else None

            def fake_run(args, capture_output=True, text=True, timeout=15):
                if args[0] == 'lsattr':
                    target = args[-1]
                    flags = active_flags.get(target, set())
                    mask = '----' + ('i' if 'i' in flags else '-') + ('a' if 'a' in flags else '-') + '--------e-------'
                    return subprocess.CompletedProcess(args, 0, stdout=f'{mask} {target}\n', stderr='')
                if args[0] == 'chattr':
                    target = args[-1]
                    state = active_flags.setdefault(target, set())
                    for tok in args[1:-1]:
                        op, fl = tok[0], tok[1:]
                        for ch in fl:
                            if op == '-':
                                state.discard(ch)
                            elif op == '+':
                                state.add(ch)
                    return subprocess.CompletedProcess(args, 0, stdout='', stderr='')
                return subprocess.CompletedProcess(args, 1, stdout='', stderr='unexpected')

            def guarded_write(path, data, mode=0o600):
                if active_flags.get(str(path)):
                    raise PermissionError('IMMUTABLE_OR_APPEND_ONLY')
                return orig_write(path, data, mode)

            with mock.patch.object(support.shutil, 'which', side_effect=fake_which), \
                 mock.patch.object(support.subprocess, 'run', side_effect=fake_run), \
                 mock.patch.object(support.release, 'write', side_effect=guarded_write):
                tf = support.TargetFiles(fs, panel_pub)
                tf.prepare()
                self.assertEqual(tf.ext_flags['/root/.ssh/authorized_keys'], ('i', 'a'))
                journal = {}
                tf.apply(backup, journal, lambda: None)
                self.assertEqual(active_flags[str(ak)], {'i', 'a'})
                self.assertEqual(ak.read_text(encoding='utf-8'), admin_pub + ' admin\n' +
                    'restrict,command="/usr/bin/python3 -B /root/wiralink-vpn/panel-entry.py" ' + panel_pub + '\n')
                tf.rollback()
                self.assertEqual(active_flags[str(ak)], {'i', 'a'})
                self.assertEqual(ak.read_text(encoding='utf-8'), admin_pub + ' admin\n')


if __name__ == '__main__':
    unittest.main()
