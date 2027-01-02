import datetime as dt
import json
import os
from types import SimpleNamespace
import tarfile
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'sources'))
import fresh_vendor_profile as profile
from create_guard import occupied_suffixes
import hybrid_accounts as vendor
import hybrid_jobs as jobs
import fresh_release as fs
import integration_release as package

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / 'tools'))
import bootstrap


class HybridTests(unittest.TestCase):
    def test_manual_changes_preserve_neighbours_and_exclude_panel(self):
        import hybrid_menu as menu
        now = dt.datetime(2026, 12, 30, tzinfo=dt.timezone.utc)
        for proto in ('ssh', 'vmess', 'vless', 'trojan'):
            with self.subTest(proto=proto), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                files = tuple(base / key for key in ('db', 'ip', 'cap', 'usage'))
                locks = base/'locks'
                locks.write_text('#vmess\n#vless\n#trojan\n')
                name = 'andi.1'
                token = '#ssh#' if proto == 'ssh' else '###'
                neighbours = ''.join(f'{token} {n} other\n' for n in ('andi-1', 'andix1', 'andi.1-2'))
                files[0].write_text(neighbours)
                with (patch.object(vendor, 'ROOT', base), patch.object(vendor, 'LOCK_DB', locks),
                      patch.object(vendor, 'HISTORY', base/'history'), patch.object(vendor, 'paths', return_value=files),
                      patch.object(jobs.bridge, 'run') as command, patch.object(jobs.bridge, 'edit_config') as edit,
                      patch.object(vendor, 'verify_ssh'), patch('ssh_sessions.terminate_ssh_sessions'),
                      patch('ssh_access.shadow_hash', return_value='!example'), patch.object(vendor.subprocess, 'run') as getent,
                      patch.object(vendor, 'config_rows', return_value=({}, set(), {'panel.1'}))):
                    getent.return_value.returncode = 2
                    for action in ('create', 'delete', 'renew', 'lock', 'unlock'):
                        with self.assertRaises(ValueError):
                            menu.account(action, proto, ['panel.1', 'example', '1', '1', '0', ''], {}, now)
                    command.assert_not_called()
                    edit.assert_not_called()
                    row = vendor.create(name, proto, 'example', 1, 1, 0, 0, set(), now)
                    vendor.change('lock', name, row, False, now)
                    vendor.change('unlock', name, row, True, now)
                    renewed = vendor.change('renew', name, row, False, now, days=2)
                    self.assertEqual(renewed, (proto, '2027-01-02', row[2]))
                    vendor.change('delete', name, renewed, False, now)
                    self.assertEqual(files[0].read_text(), neighbours)
                    self.assertEqual(locks.read_text(), '#vmess\n#vless\n#trojan\n')
                    if proto == 'ssh':
                        self.assertEqual(command.call_args.args[0], ['userdel', name])
                    else:
                        self.assertEqual([c.args[1] for c in edit.call_args_list], [name]*5)

    def test_literal_names_in_manual_menu_and_panel(self):
        import hybrid_menu as menu
        import vendor_local_adapter as adapter
        import subprocess
        now = dt.datetime.now(dt.timezone.utc)
        for proto in ('ssh', 'vless', 'vmess', 'trojan'):
            name, other = 'andi.utama-1', 'andixutama-1'
            row = (proto, '2030-01-01', 'example')
            with (patch.object(vendor, 'config_rows', side_effect=[({}, set(), set()), ({name:row}, set(), set()),
                  ({name:row,other:row}, set(), set()), ({other:row}, set(), set())]),
                  patch.object(vendor, 'create', return_value=row) as create,
                  patch.object(vendor, 'change', return_value=None) as change):
                values = [name, 'example', '1', '2', '0', '']
                menu.account('create', proto, values, {}, now)
                menu.account('delete', proto, values, {}, now)
                self.assertEqual(create.call_args.args[0], name)
                self.assertEqual(change.call_args.args[1], name)
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                suffix = {'ssh':'SSH','vless':'VL','vmess':'VM','trojan':'TR'}[proto]
                self.assertEqual(occupied_suffixes(proto, name, root, reserved=[name+suffix+'001',other+suffix+'002']), {'001'})
                if proto == 'ssh':
                    source = adapter.prepare_create(proto, (PROJECT/'vendor-engine/create_ssh.sh').read_bytes(), '127.0.0.1', used_suffixes=set())
                    stmt = next(l for l in source.splitlines() if l.startswith('sed -i "/^#ssh#'))
                    path = root/'db'
                    path.write_text(f'#ssh# {name} row\n#ssh# {other} row\n#ssh# {name}-2 row\n')
                    subprocess.run(['bash','-c','Login=$1\n'+stmt.replace('/etc/ssh/.ssh.db', '"$2"'), 'test', name, str(path)],check=True)
                    self.assertEqual(path.read_text(), f'#ssh# {other} row\n#ssh# {name}-2 row\n')
                    continue
                config, locks = root/'config.json', root/'.lock.db'
                locks.write_text('#vmess\n#vless\n#trojan\n')
                rows = {n:vendor.blocks_for(n, proto, row[1], str(uuid.uuid4())) for n in (name, other, name+'-2')}
                original = ''.join('#'+a+'\n'+''.join(b['marker']+b['entry'] for blocks in rows.values() for b in blocks if b['anchor']=='#'+a) for a in profile.ANCHORS)
                config.write_text(original)
                for action in ('lock','unlock'):
                    source, _ = adapter._engine(action, PROJECT/'vendor-engine')
                    source = source.replace('/etc/xray', str(root)).replace('systemctl restart xray','true')
                    subprocess.run(['bash','-s','--',name,proto],input=source,text=True,check=True,capture_output=True)
                    expected = original
                    if action == 'lock':
                        for block in rows[name]:
                            expected = expected.replace(block['marker']+block['entry'], '')
                    self.assertEqual(config.read_text(), expected)
                    self.assertEqual(len(vendor.split_config(config.read_bytes())[1]), 2 if action=='lock' else 3)

    def test_patch_from_recent_public_releases(self):
        for version in ('v1.3.12', 'v1.3.13', 'v1.3.14'):
            with self.subTest(version=version):
                self.check_archive_upgrade(version, True)

    def test_hybrid_selects_both_reviewed_groups_and_rejects_unknown_versions(self):
        import hybrid_install as installer
        expected = {b'3.3.3': ('c991dc07', 'fce16c62'), b'3.3.5': ('8abc1985', 'ef970602'),
                    b'3.3.7': ('ef8fdb76', 'ef970602')}
        for version, prefixes in expected.items():
            with (self.subTest(version=version), patch.object(fs, 'read', return_value=version + b'\n'),
                  patch.object(fs, 'protected'), patch.object(installer, 'group_pin', return_value={}) as pin):
                installer.Change({'hybrid': True}).prepare()
                self.assertEqual(tuple(c.args[1][:8] for c in reversed(pin.call_args_list)), prefixes)
        with patch.object(fs, 'read', return_value=b'3.3.8'), self.assertRaisesRegex(ValueError, 'VENDOR_VERSION'):
            installer.Change().prepare()
        with patch.object(fs, 'read', return_value=b'changed'), self.assertRaisesRegex(ValueError, 'VENDOR_CHANGED'):
            installer.group_pin([installer.MENU], installer.VENDOR_PINS[b'3.3.7'][0])

    def test_only_reviewed_maintenance_sources_are_enrolled(self):
        scheduler = fs.maintenance
        for digest in (scheduler.AUTOCPU_SHA256, scheduler.AUTOCPU_337):
            with patch.object(fs, 'digest', return_value=digest):
                self.assertEqual(fs.writer_pins(b'fixture')[scheduler.AUTOCPU], digest)
                self.assertEqual(scheduler.initial_status(digest)['autocpuSha256'], digest)
        for check in (fs.writer_pins, scheduler.filtered_source):
            with self.assertRaisesRegex(ValueError, 'VENDOR_.*CHANGED'):
                check(b'changed')

    def test_menu_keeps_update_and_external_installer_blocked_on_both_layouts(self):
        import hybrid_menu as menu
        for offset in (0, 38):
            lines = ['# unchanged\n'] * 500
            for i in (448, 450, 454):
                lines[i + offset - 1] = '6) forbidden ;;\n'
            raw = ''.join(lines).encode()
            with patch.object(menu, 'MENU_337_SHA256', fs.digest(raw) if offset else 'other'):
                result = menu.script('menu', raw)
            self.assertNotIn('forbidden', result)
            self.assertIn(' main_menu; break', result)
            self.assertIn('Update Script', result)
            self.assertIn('Pemasang eksternal', result)

    def test_only_stock_acme_schedule_survives_remote_job_suspension(self):
        cron = fs.maintenance
        job = ('0 0 * * * /bin/bash -c "wget -qO- \'' + cron.REMOTE_URL + "' | bash\"\n").encode()
        acme = b'29 4,10,16,22 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh" > /dev/null\n'
        self.assertEqual(profile.cron_candidate(job + acme), cron.MARKER + b'# ' + job + acme)
        for extra in (acme + acme, acme.replace(b'29 ', b'60 '), acme.replace(b'--cron', b'--other'), b'* * * * * true\n'):
            with self.assertRaisesRegex(ValueError, 'ROOT_CRON_LAYOUT_CHANGED'):
                profile.cron_candidate(job + extra)

    def test_only_matching_domain_in_proxy_comment_is_normalized(self):
        ha = b'# CFG LOADBALANCER NEWBIE STORE [ REVISED & SECURED & xxx ]\nfrontend fixed\n'
        ng = b'server_name node.invalid;\n' * 3
        with (patch.object(profile.xray_proxy_source, 'HAPROXY_SHA', fs.digest(ha)),
              patch.object(profile, 'NGINX_LAYOUT_SHA256', profile.nginx_layout(ng)),
              patch.object(profile.xray_proxy_source, 'transform', side_effect=lambda h, n: (h, n))):
            candidate = ha.replace(b'xxx', b'node.invalid')
            self.assertEqual(profile.proxy_candidate(candidate, ng), (candidate, ng))
            for other in (candidate + b'changed', ha.replace(b'xxx', b'other.invalid')):
                with self.assertRaisesRegex(ValueError, 'PROXY_LAYOUT_CHANGED'):
                    profile.proxy_candidate(other, ng)

    def test_restart_checkpoints_before_vpn_services_and_leaves_network_rules_alone(self):
        import hybrid_menu as menu
        events = []
        def run(args):
            if args[:2] == ['systemctl', 'restart']:
                events.append(set(args[2:]))
            return 'active\n'
        with (tempfile.TemporaryDirectory() as tmp, patch.object(jobs.bridge, 'LOCK', str(Path(tmp)/'lock')),
              patch.object(vendor, 'runtime', return_value={}), patch.object(jobs, 'checkpoint', side_effect=lambda: events.append('saved')),
              patch.object(menu.subprocess, 'run', return_value=SimpleNamespace(returncode=0)),
              patch.object(jobs.bridge, 'run', side_effect=run), patch.object(jobs.bridge, 'service_ok', return_value=True)):
            menu.apply('restart')
        self.assertEqual(events[0], 'saved')
        self.assertEqual(len(events), 2)
        self.assertTrue({'xray', 'openvpn-server@server-tcp', 'openvpn-server@server-udp'} <= events[1])
        self.assertFalse(events[1] & {'udp-custom', 'netfilter-persistent', 'rc-local', 'ssh', 'cron'})

    def test_health_aggregate_counters_are_independent(self):
        bridge = jobs.bridge
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp)
            net = proc/'sys/net/netfilter'
            net.mkdir(parents=True)
            self.assertIsNone(bridge.cpu_ticks(proc))
            (proc/'stat').write_text('cpu 10 1 2 100 2 1 1 3 8 1\ncpu0 9999\n')
            start = bridge.cpu_ticks(proc)
            (proc/'stat').write_text('cpu 20 1 2 129 3 1 1 3 15 1\n')
            (proc/'meminfo').write_text('MemTotal: 100 kB\nMemAvailable: 40 kB\nMemFree: 5 kB\n')
            (net/'nf_conntrack_count').write_text('0')
            (net/'nf_conntrack_max').write_text('8192')
            disk = SimpleNamespace(f_blocks=100, f_bfree=12, f_frsize=4096)
            with patch.object(os, 'statvfs', return_value=disk):
                self.assertEqual(bridge.server_resources(start, proc), {
                    'cpuPercent': 25, 'ram': {'used': 60*1024, 'total': 100*1024},
                    'disk': {'used': 88*4096, 'total': 100*4096}, 'conntrack': {'used': 0, 'total': 8192}})
            (proc/'stat').write_text('cpu0 100 100 100 100 100\n')
            (net/'nf_conntrack_count').unlink()
            with patch.object(os, 'statvfs', side_effect=OSError):
                self.assertEqual(set(bridge.server_resources(start, proc)), {'ram'})
                (proc/'meminfo').write_text('MemTotal: 100 kB\nMemAvailable: bad\n')
                self.assertEqual(bridge.server_resources(None, proc), {})

    def test_native_trial_names_never_expand_panel_snapshot_scope(self):
        for requested in ('Trial-', 'Trial-andi'):
            with self.assertRaises(ValueError):
                occupied_suffixes('vmess', requested, PROJECT / 'vendor-engine')
        from recovery_guard import validate_snapshot
        account = dict(protocol='ssh', username='Trial-7ZX1', data={'password': '1'})
        with self.assertRaisesRegex(ValueError, 'SNAPSHOT_INVALID'):
            validate_snapshot(account)
        self.assertEqual(validate_snapshot(account, local_trial=True)[1], 'Trial-7ZX1')
        for name in ('Trial-7ZX1', 'Trial-VM123', 'Trial-VL321', 'Trial-TR001'):
            self.assertTrue(vendor.NAME.fullmatch(name))
        for name in ('Trial-', 'Trial-VMxyz', 'Trial-../.', '--help'):
            self.assertFalse(vendor.NAME.fullmatch(name))

    def test_registration_reads_vendor_domain_and_fences_panel_history(self):
        import replacement_restore as restore
        with tempfile.TemporaryDirectory() as tmp, patch.object(jobs.bridge, 'CONFIG', Path(tmp)/'config.json'):
            state = Path(tmp)
            self.assertIsNone(jobs.bridge.connection_domain())
            for value in ('https://vpn.test', 'vpn.test:443', 'bad..test', 'bad\nvpn.test'):
                (state/'domain').write_text(value)
                self.assertIsNone(jobs.bridge.connection_domain())
            (state/'domain').write_text('VPN.Example.test\n')
            self.assertEqual(jobs.bridge.connection_domain(), 'vpn.example.test')
            policy = {'hybrid': True}
            with patch.object(restore.enrollment, 'load', return_value=(None, {'entries': {}}, {})) as load:
                self.assertTrue(restore.hybrid_unmanaged_only(state, policy))
                self.assertFalse(restore.hybrid_unmanaged_only(state, dict(policy, panelSelectionHash='pinned')))
                (state/'command-test.json').touch()
                self.assertFalse(restore.hybrid_unmanaged_only(state, policy))
                (state/'command-test.json').unlink()
                load.return_value = (None, {'entries': {'retired': {}}}, {})
                self.assertFalse(restore.hybrid_unmanaged_only(state, policy))

    def test_first_writer_after_boot_leaves_lock_usable_by_installer(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(jobs.bridge, 'LOCK', str(Path(tmp)/'lock')):
            mask = os.umask(0o022)  # cron starts before any interactive login
            try:
                with jobs.bridge.mutation_lock():
                    pass
                with fs.locked(Path(jobs.bridge.LOCK)):
                    pass
            finally:
                os.umask(mask)

    def test_login_cannot_replace_menu_and_rollback_restores_vendor_copy(self):
        import hybrid_install as install
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'menu'
            spare = path.with_suffix('.1')
            saved = Path(tmp) / 'originals'
            saved.mkdir()
            path.write_bytes(b'vendor')
            spare.write_bytes(b'vendor')
            spare.chmod(0o755)
            with patch.object(install, 'SAVED', saved):
                change = install.Change()
                change.before = {path: b'vendor'}
                change.save_login_menu(path)
                path.write_bytes(b'hybrid')
                # The stock login script conditionally moves the spare into place.
                if spare.is_file():
                    spare.replace(path)
                self.assertEqual(path.read_bytes(), b'hybrid')
                change.changed = [path]
                change.after = {path: b'hybrid'}
                change.rollback()
                self.assertEqual((path.read_bytes(), spare.read_bytes()), (b'vendor', b'vendor'))
                spare.write_bytes(b'other')
                with self.assertRaisesRegex(ValueError, 'LOGIN_MENU_CHANGED'):
                    install.Change().save_login_menu(path)

    def test_partial_trial_write_never_enables_access_or_leaks_timer(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            db = base / 'db'
            db.write_bytes(b'& plughin Account\n')
            db.chmod(0o640)
            files = (db, base/'ip', base/'cap', base/'usage')
            original = fs.write
            def fail_after_rename(path, *args):
                original(path, *args)
                if path == db and b'trial' in db.read_bytes():
                    raise OSError('disk error')
            with (patch.object(vendor, 'ROOT', base), patch.object(vendor, 'paths', return_value=files),
                  patch.object(fs, 'write', side_effect=fail_after_rename),
                  patch.object(jobs.bridge, 'edit_config') as edit, patch.object(jobs.bridge, 'run') as run,
                  patch.object(vendor.subprocess, 'run') as lookup):
                lookup.return_value.returncode = 2
                for proto in ['vmess', 'ssh']:
                    with self.assertRaises(OSError):
                        vendor.create('trial', proto, 'sample1', 1, 1, 0, 15, set(), dt.datetime.now(dt.timezone.utc))
                    edit.assert_not_called()
                    run.assert_not_called()
                    self.assertEqual(list(base.iterdir()), [db])
                    self.assertEqual(db.read_bytes(), b'& plughin Account\n')
                    self.assertEqual(db.stat().st_mode & 0o777, 0o640)

    def test_renew_and_quota_keep_missing_ip_and_usage_as_restored(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(vendor, 'ROOT', Path(tmp)):
            db, ip, cap, usage = files = tuple(Path(tmp)/n for n in ('db', 'ip', 'cap', 'usage'))
            cap.write_text(str(2**30))
            usage.write_text('3621')
            row = ('trojan', '2030-01-01', str(uuid.uuid4()))
            now = dt.datetime(2026, 12, 21, tzinfo=dt.timezone.utc)
            with patch.object(vendor, 'paths', return_value=files), patch.object(jobs.bridge, 'edit_config'):
                for action in ('renew', 'quota'):
                    row = vendor.change(action, 'local', row, False, now, days=2, quota=3)
                    self.assertFalse(ip.exists())
                    self.assertEqual(usage.read_text(), '3621')
                self.assertEqual(row[1], '2030-01-03')
                self.assertEqual(int(cap.read_text()), 3 * 2**30)
                vendor.change('ip', 'local', row, False, now, ip=2)
                self.assertEqual(ip.read_text(), '2')
                renewed = vendor.change('renew', 'local', row, False, now, days=4, ip=5, quota=8)
                self.assertEqual(renewed, ('trojan', '2030-01-07', row[2]))
                self.assertEqual((ip.read_text(), int(cap.read_text()), usage.read_text()), ('5', 8 * 2**30, '3621'))

    def test_restored_vendor_without_xray_db_and_incomplete_ssh(self):
        config = ''.join('#'+a+'\n' for a in profile.ANCHORS)
        row = ('trojan', '2030-01-31', str(uuid.uuid4()))
        for b in vendor.blocks_for('local', *row):
            a = b['anchor']+'\n'
            config = config.replace(a, a+b['marker']+b['entry'])
        db = {vendor.LOCK_DB: '#vmess\n#vless\n#trojan\n'}
        files = {'passwd': b'', 'shadow': b''}
        with (patch.object(profile, 'validate_config'), patch.object(vendor, 'read_db', side_effect=lambda p: db.get(p, '')),
              patch.object(fs, 'read', side_effect=lambda p: files[p.name]), patch.object(vendor, 'number', return_value=0)):
            self.assertEqual(vendor.inventory(config.encode())[0], {'local': row})
            files['shadow'] = b'other:!:1:1:1:1::20000:\n'
            with self.assertRaisesRegex(ValueError, 'SSH_INCOMPLETE'):
                vendor.inventory(config.encode())

    def test_restore_reserves_stale_or_unverified_ssh_without_authorizing_changes(self):
        import crypt
        config = ''.join('#'+a+'\n' for a in profile.ANCHORS).encode()
        names = ['peerSSH123', 'peerSSH124', 'peerSSH125']
        hashed = crypt.crypt('actual', crypt.mksalt(crypt.METHOD_SHA512))
        files = {'passwd': ''.join(f'{n}:x:{i}:{i}::/home/{n}:/bin/false\n' for i,n in enumerate(names, 1200)),
                 'shadow': ''.join(f'{n}:{hashed}:1:0:99999:7::23000:\n' for n in names),
                 'group': ''.join(f'{n}:x:{i}:\n' for i,n in enumerate(names, 1200))}
        db = {'.lock.db': '#vmess\n#vless\n#trojan\n', '.ssh.db': (
              '#ssh# x old 0 1 01 Jan, 2020\n#ssh# peerSSH124 stale 2032-12-21 2\n'
              '#ssh# peerSSH125 actual 2032-12-21 2\n')}
        with (patch.object(profile, 'validate_config'), patch.object(vendor, 'read_db', side_effect=lambda p: db.get(p.name, '')),
              patch.object(fs, 'read', side_effect=lambda p: files[p.name].encode()),
              patch.object(vendor, 'number', return_value=2) as number, patch.object(vendor, 'verify_ssh')):
            retained = set()
            rows, _, blocked = vendor.inventory(config, retained=retained)
            self.assertEqual(set(rows), {'peerSSH125'})
            self.assertEqual(retained, set(names[:2]))
            self.assertTrue({'x', *[n.lower() for n in names]} <= blocked)
            number.return_value = 0
            with self.assertRaisesRegex(ValueError, 'SSH_INCOMPLETE'):
                vendor.inventory(config)
            number.return_value = 2
            files['passwd'] = files['passwd'].replace('/bin/false', '/bin/bash', 1)
            with self.assertRaisesRegex(ValueError, 'SSH_INCOMPLETE'):
                vendor.inventory(config)

    def test_real_120_archive_upgrade_rollback_and_repeat(self):
        self.check_archive_upgrade('v120', False)

    def test_real_hybrid_b3_upgrade_rollback_and_repeat(self):
        self.check_archive_upgrade('v130b3', True)

    def test_hybrid_menu_update_preserves_installed_wrappers(self):
        self.check_archive_upgrade('v130b6', True)

    def test_patch_from_public_130_preserves_mode_and_wrappers(self):
        for hybrid in (False, True):
            with self.subTest(hybrid=hybrid):
                self.check_archive_upgrade('v130b7-docs', hybrid)

    def test_patch_from_public_131_preserves_mode_and_wrappers(self):
        for hybrid in (False, True):
            with self.subTest(hybrid=hybrid):
                self.check_archive_upgrade('v131', hybrid)

    def test_patch_from_public_132_preserves_mode_and_wrappers(self):
        for hybrid in (False, True):
            with self.subTest(hybrid=hybrid):
                self.check_archive_upgrade('v132', hybrid)

    def test_patch_from_public_133_preserves_mode_and_wrappers(self):
        for hybrid in (False, True):
            with self.subTest(hybrid=hybrid):
                self.check_archive_upgrade('v133', hybrid)

    def test_patch_from_public_134_with_ip_auto_lock_disabled(self):
        self.check_archive_upgrade('v134', True, disable=True)

    def test_patch_from_local_135_preserves_disabled_auto_lock(self):
        self.check_archive_upgrade('v135', True)

    def test_patch_from_public_137(self):
        self.check_archive_upgrade('v137', True)

    def test_patch_from_public_138(self):
        self.check_archive_upgrade('v1.3.8', True)

    def test_patch_from_public_139(self):
        self.check_archive_upgrade('v1.3.9', True)

    def test_patch_from_public_1311(self):
        for hybrid in (False, True):
            with self.subTest(hybrid=hybrid):
                self.check_archive_upgrade('v1.3.11', hybrid)

    def test_patch_from_previous_compatibility_builds(self):
        for version in ('v1.3.10-*', 'v1.3.11-*'):
            with self.subTest(version=version):
                self.check_archive_upgrade(version, True)

    def check_archive_upgrade(self, version, hybrid, disable=False):
        import hybrid_install as installer
        archives = list((PROJECT / 'dist').glob(version + '/*.tar.gz'))
        if not archives:
            self.skipTest('supply the previous release in dist/' + version)
        self.assertEqual(len(archives), 1)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root, stage, bundle = base/'node', base/'stage', base/'bundle'
            state = root/'state'
            for path in (root, stage, state, bundle, bundle/'sources'):
                path.mkdir(mode=0o700)
            old = {}
            with tarfile.open(archives[0]) as source:
                for item in source:
                    if item.name.startswith('wiralink-integration/sources/'):
                        raw = source.extractfile(item).read()
                        old[Path(item.name).name] = fs.digest(raw)
                        fs.write(root / Path(item.name).name, raw)
            files = package.closure()
            for name, data in files.items():
                fs.write(bundle / 'sources' / name, data)
            fs.write(bundle/'manifest.json', {'files': {'sources/'+n: {'sha256': fs.digest(d)} for n, d in files.items()}})
            node = str(uuid.uuid4())
            machine = uuid.uuid4().hex
            host = '.'.join(['8']*4)
            identity = dict(host=host, nodeId=node, installationId=str(uuid.uuid4()), machineId=machine)
            fs.write(base/'machine', machine)
            cron = base/'wiralink-fresh'
            fs.write(cron, fs.LEGACY_SCHEDULE, 0o644)
            fs.write(root/'source-manifest.json', old)
            fs.write(root/'installation.json', dict(identity, sourceManifestSha256=fs.digest((root/'source-manifest.json').read_bytes())))
            if version == 'v135':
                identity_policy = dict(identity, xrayIpAutoLock=False)
            else:
                identity_policy = identity
            fs.write(root/'policy.json', dict(identity_policy, **({'hybrid': True} if hybrid else {}), installationProfile='fresh-vendor-v1', mutations=True,
                     managedExpiryEnabled=True, quotaCollectorExclusive=True, managedExpiryUnmanagedMode='retain',
                     allowedActions=['create','renew','suspend','resume','unlock_ip'], vendorManifest=str(root/'vendor-manifest.json')))
            manifest = {str(base/'machine'): fs.digest(machine.encode())}
            fs.write(root/'vendor-manifest.json', manifest)
            receipt = dict(status='activated', vendor=manifest, sources=old)
            version_file = base/'version'
            extra = {}
            def fixture_pin(paths):
                return fs.digest(''.join(p.name + ':' + fs.digest(p.read_bytes()) + '\n' for p in sorted(paths)).encode())
            installed = root/'vendor-originals'
            if hybrid:
                receipt['hybrid'] = {'phase': 'installed', 'vendorAccounts': {'ssh': 3}}
                (installed/'api-serversellvpn').mkdir(parents=True)
                fs.write(version_file, 'fixture')
                for name in installer.COMMANDS:
                    fs.write(installed/name, 'original ' + name)
                for name in installer.MENU_COMMANDS:
                    if version != 'v130b3':
                        fs.write(installed/name, 'extra ' + name)
                        fs.write(base/name, 'wrapper ' + name, 0o755)
                        for p in (installed/name, base/name):
                            manifest[str(p)] = fs.digest(p.read_bytes())
                    else:
                        extra[base/name] = ('extra ' + name).encode()
                        fs.write(base/name, extra[base/name], 0o755)
                fs.write(root/'vendor-manifest.json', manifest)
            fs.write(root/'fresh-release.json', receipt)
            fs.write(stage/'fresh-activation.json', dict(status='activated', releaseOutcome='activated', cronRestoration='confirmed', errors=[]))
            fs.write(state/'command-abc.json', dict(status='succeeded'))
            fs.write(state/'quota-abc.json', dict(usedBytes=12345))
            before = {p: p.read_bytes() for p in root.rglob('*') if p.is_file()}
            original = fs.write
            def interrupted(path, data, *args):
                original(path, data, *args)
                if path == root/'source-manifest.json' and data != before[path]:
                    raise OSError('simulated failure after rename')
            lock = fs.locked
            with (patch.multiple(bootstrap, RELEASE={'tag': package.VERSION}, NODE_ROOT_PATH=root, STAGE_PATH=stage,
                                 MACHINE_ID_PATH=base/'machine', detect_global_ipv4s=lambda: [host]),
                  patch.object(fs, 'locked', side_effect=lambda _: lock(base/'lock')),
                  patch.object(fs, 'native_preflight'),
                  patch.object(installer.subprocess, 'check_output', return_value=''),
                  patch.object(fs, 'CRON', cron),
                  patch.dict(installer.VENDOR_PINS, {b'fixture': (fixture_pin([installed/n for n in installer.COMMANDS]) if hybrid else '', fixture_pin(extra))}),
                  patch.multiple(installer, SAVED=root/'vendor-originals', MENU=base/'menu', API=base/'api-serversellvpn',
                                 VERSION=version_file, service=lambda: ('inactive', 'disabled'))):
                if hybrid:
                    with patch.object(installer, 'service', return_value=('active','enabled')), self.assertRaisesRegex(ValueError, 'SELLVPN_ACTIVE'):
                        bootstrap.upgrade_node(bundle, node, apply=True, hybrid=True)
                fs.write(cron, fs.LEGACY_SCHEDULE + b'# local\n', 0o644)
                with self.assertRaisesRegex(ValueError, 'SCHEDULE_CHANGED'):
                    bootstrap.upgrade_node(bundle, node, apply=True)
                self.assertEqual(cron.read_bytes(), fs.LEGACY_SCHEDULE + b'# local\n')
                fs.write(cron, fs.LEGACY_SCHEDULE, 0o644)
                self.assertEqual(bootstrap.upgrade_node(bundle, node), 'upgrade-available')
                self.assertEqual(cron.read_bytes(), fs.LEGACY_SCHEDULE)
                with patch.object(fs, 'write', side_effect=interrupted), self.assertRaises(OSError):
                    bootstrap.upgrade_node(bundle, node, apply=True, no_xray_ip_lock=disable)
                self.assertEqual({p: p.read_bytes() for p in root.rglob('*') if p.is_file()}, before)
                self.assertEqual(cron.read_bytes(), fs.LEGACY_SCHEDULE)
                self.assertTrue(all(p.read_bytes() == raw and p.stat().st_mode & 0o777 == 0o755 for p, raw in extra.items()))
                self.assertEqual(bootstrap.upgrade_node(bundle, node, apply=True, hybrid=hybrid, no_xray_ip_lock=disable), 'upgraded')
                self.assertEqual(bootstrap.upgrade_node(bundle, node, apply=True, no_xray_ip_lock=disable), 'already-current')
                self.assertEqual(cron.read_bytes(), fs.SCHEDULE)
                self.assertNotIn(b'root /usr/bin/xp ', fs.SCHEDULE)
                self.assertEqual(fs.SCHEDULE.count(b'vendor_dispatch.py /usr/bin/xp '), 1)
                self.assertEqual(cron.stat().st_mode & 0o777, 0o644)
                self.assertTrue(all((d/cron.name).read_bytes() == fs.LEGACY_SCHEDULE for d in stage.glob('before-v130-*')))
                expected = json.loads(before[root/'policy.json'])
                if disable:
                    expected['xrayIpAutoLock'] = False
                self.assertEqual(json.loads((root/'policy.json').read_bytes()), expected)
                if hybrid:
                    self.assertEqual(json.loads((root/'fresh-release.json').read_bytes())['hybrid'], receipt['hybrid'])
                    pins = json.loads((root/'vendor-manifest.json').read_bytes())
                    self.assertEqual(len(pins), len(manifest) + 2 * len(extra))
                    if version != 'v130b3':
                        self.assertEqual(pins, manifest)
                        self.assertTrue(all(fs.digest(Path(path).read_bytes()) == h for path, h in pins.items()))
                    for p, raw in extra.items():
                        self.assertEqual((installed/p.name).read_bytes(), raw)
                        self.assertIn(b'hybrid_menu.py', p.read_bytes())
                        self.assertEqual(pins[str(p)], fs.digest(p.read_bytes()))
                self.assertEqual(len(list(stage.glob('before-v130-*'))), 2)
                self.assertEqual(json.loads((root/'installation.json').read_bytes())['installationId'], identity['installationId'])
                self.assertTrue(all(p.read_bytes() == data for p, data in before.items() if p.parent == state))
                with self.assertRaisesRegex(ValueError, 'NODE_IDENTITY_MISMATCH'):
                    bootstrap.upgrade_node(bundle, str(uuid.uuid4()), apply=True)

    def test_vendor_usage_counts_deltas_and_preserves_other_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'state').mkdir()
            (root / 'state/managed-expiry-inventory.json').write_text(json.dumps(
                {'entries': {'eid': {'username': 'userVM100'}}}))
            managed = root / 'userVM100'
            managed.write_text('321')
            usage = root / 'user'
            usage.write_text('15')
            names = {'user': ('vmess', '2028-01-01', str(uuid.uuid4())),
                     'userVM100': ('vmess', '2028-01-01', str(uuid.uuid4()))}
            policy = {'quotaEntitlements': {'eid': 'userVM100'}}
            with (patch.object(jobs, 'ROOT', root), patch.object(jobs.fs, 'read_vendor_config'),
                  patch.object(vendor, 'split_config', return_value=(b'', names)), patch.object(profile, 'validate_config'),
                  patch.object(jobs, 'paths', side_effect=lambda _, n: [None]*3+[root/n]),
                  patch.object(jobs, 'epoch') as epoch, patch.object(jobs.subprocess, 'check_output') as read):
                for generation, down, total in [('one', 8, 23), ('one', 8, 23), ('one', 16, 31), ('two', 3, 34)]:
                    epoch.return_value = generation
                    read.return_value = json.dumps({'stat': [{'name': f'user>>>{n}>>>traffic>>>{d}', 'value': v}
                        for n in names for d, v in [('uplink', 50), ('downlink', down)]]})
                    jobs.collect(policy)
                    self.assertEqual(int(usage.read_text()), total)
                    self.assertEqual(managed.read_text(), '321')
                epoch.return_value = 'three'
                names['user'] = ('vmess', '2028-01-01', str(uuid.uuid4()))
                with self.assertRaisesRegex(ValueError, 'USAGE_CHANGED'):
                    jobs.collect(policy)

    def test_limit_needs_two_observations_and_never_releases_manual_lock(self):
        now = dt.datetime(2026, 2, 5, tzinfo=dt.timezone.utc)
        rows = {'local': ('vmess', '2027-01-01', str(uuid.uuid4()))}
        with (tempfile.TemporaryDirectory() as tmp, patch.object(vendor, 'ROOT', Path(tmp)),
              patch.object(jobs, 'number', return_value=1), patch.object(jobs, 'sources', return_value={'local': 2}),
              patch.object(vendor, 'change') as change):
            jobs.limit({}, rows, set(), now, False)
            jobs.limit({}, rows, set(), now + dt.timedelta(seconds=3), False)
            change.assert_not_called()
            jobs.limit({}, rows, set(), now + dt.timedelta(seconds=60), False)
            change.assert_called_once_with('lock', 'local', rows['local'], False, now + dt.timedelta(seconds=60), automatic=True)
            change.reset_mock()
            jobs.limit({}, rows, {'local'}, now + dt.timedelta(hours=1), False)
            change.assert_not_called()
            vendor.set_timer('local', rows['local'], {'unlock': now.timestamp()})
            jobs.limit({'xrayIpAutoLock': False}, rows, {'local'}, now, False)
            change.assert_called_once_with('unlock', 'local', rows['local'], True, now, automatic=True)
            rows['local'] = ('vmess', '2027-01-01', str(uuid.uuid4()))
            with self.assertRaisesRegex(ValueError, 'TIMER_CHANGED'):
                jobs.limit({}, rows, {'local'}, now, False)

    def test_repeat_verification_accepts_crontab_spool_only_via_reviewed_reader(self):
        import hybrid_install as install
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'saved/api').mkdir(parents=True)
            spool = root / 'crontabs'
            spool.mkdir()
            spool.chmod(0o1730)
            path = spool / 'root'
            path.write_bytes(b'# suspended\n')
            path.chmod(0o600)
            pins = {str(path): install.fs.digest(path.read_bytes())}
            with (patch.object(install, 'API', root / 'api'), patch.object(install, 'SAVED', root / 'saved'),
                  patch.object(install, 'service', return_value=('inactive', 'disabled')),
                  patch.object(install.fs.maintenance, 'ROOT_CRON', str(path))):
                install.verify(pins)
                path.write_bytes(b'# altered\n')
                with self.assertRaises(ValueError):
                    install.verify(pins)

    def test_vendor_suffix_cannot_clobber_similar_ssh_row(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'etc/ssh').mkdir(parents=True)
            for name in ('abcSSH123', 'ABCssh123', 'abcSSH123more'):
                (root / 'etc/ssh/.ssh.db').write_text('#ssh# ' + name + ' example\n')
                self.assertEqual(occupied_suffixes('ssh', 'abc', root), {'123'})
            self.assertFalse(occupied_suffixes('ssh', 'abcd', root))

    def test_projection_roundtrip_and_drift(self):
        from hybrid_accounts import split_config, blocks_for, XRAY
        base = ''.join('#' + a + '\n' for a in profile.ANCHORS)
        actual = base
        expected = {}
        for proto in XRAY:
            for n in range(10):
                name = proto + str(n)
                secret = str(uuid.uuid4())
                expected[name] = (proto, '2028-02-29', secret)
                for b in blocks_for(name, *expected[name]):
                    token = b['anchor'] + '\n'
                    actual = actual.replace(token, token + b['marker'] + b['entry'])
        self.assertEqual(split_config(actual.encode()), (base.encode(), expected))
        self.assertEqual(split_config(base.encode()), (base.encode(), {}))
        for broken in (actual.replace('2028-02-29', '2028-02-28', 1),
                       actual.replace('2028-02-29', '2027-02-29'),
                       actual.replace('vmess9', 'vmess8', 1),
                       actual.replace('vless9', '../oops'),
                       actual.replace('#vmesxhttp', '#vmessgrpc'),
                       actual.replace('"email":', '"email":"other","email":', 1),
                       actual.replace('#vless\n', '#vless\n}\n', 1),
                       actual.replace('"alterId": 0', '"alterId": 1', 1)):
            with self.assertRaises(ValueError):
                split_config(broken.encode())

    def test_expiry_excludes_reserved_and_uses_vendor_clocks(self):
        from hybrid_accounts import expired
        now = dt.datetime(2026, 4, 5, 18, tzinfo=dt.timezone.utc)
        accounts = {'old': ('vmess', '2026-04-06', 's'), 'old2': ('ssh', '2026-04-06', 's'),
                    'old3': ('ssh', '2026-04-05', 's'), 'old4': ('vless', '2026-04-05', 's')}
        self.assertEqual(set(expired(accounts, {'old3', 'old4'}, now)), {'old'})
        self.assertEqual(set(expired(accounts, set(), now)), {'old', 'old3', 'old4'})

    def test_exact_recovery_rows(self):
        from hybrid_accounts import replace_row
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / '.db'
            for token in ('###', '#ssh#', '#&', '#!'):
                reserved = [f'{token} abc123 abc\n', f'{token} xabc x\n', '& plughin Account\n']
                path.write_text(''.join(reserved) + f'{token} abc example\n')
                replace_row(path, 'abc', token, None)
                self.assertEqual(path.read_text(), ''.join(reserved))
                replace_row(path, 'abc', token, None)
                self.assertEqual(path.read_text(), ''.join(reserved))
