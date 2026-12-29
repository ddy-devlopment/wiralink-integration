"""One reversible local vendor change for both first installation and v1.2 upgrade."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess

import fresh_release as fs
from hybrid_accounts import check, inventory, ROOT

COMMANDS = ('menu add-ssh add-xray lock unlock lock-xray unlock-xray renew-ssh renew-xray del-ssh del-xray '
            'trial-ssh trial-xray trial3 m-ssh m-xray ganti-ip-ssh change-ip-xray change-quota-xray '
            'restore restorepot recover recovery-xray limitssh-on-off limit-on-off limitssh-ip apisellvpn').split()
MENU_COMMANDS = 'ceklim user-ssh delexp check-xray cek-xray m-ftr m-bot reset m-bkp'.split()
# Each reviewed version pins the original COMMANDS and MENU_COMMANDS as a pair.
VENDOR_PINS = {
    b'3.3.3': ('c991dc073ba8e30c61904e04953ce1e5aa7a001e24d025cc4af9d95383bb1134',
               'fce16c62d98fa144e1fa987abd0e650ae12d774907a66e581d2fbc928f57cca3'),
    b'3.3.5': ('8abc198546f75793d44172a6c2123c7fcd33785647fb61cc04b79558e849f381',
               'ef9706025750f89815d7ba324b55eb4e7f58fe339ec48f8ebe5a20b35d292901'),
    b'3.3.7': ('ef8fdb764aa4dd3785025896a00b4d132c494bbb471abce99499ff2b370ac217',
               'ef9706025750f89815d7ba324b55eb4e7f58fe339ec48f8ebe5a20b35d292901'),
}
CRON_PIN = '6fb8c9448372e5f249762626f08b0e8b5f126a8d9cde333815c175f80ebbcf60'
API = Path('/usr/bin/api-serversellvpn')
SAVED = ROOT / 'vendor-originals'
UNIT = 'apisellvpn.service'
IP_JOB = Path('/etc/cron.d/limitip_xray')
MENU = Path('/usr/bin/menu')
VERSION = Path('/opt/.ver')


def system(*args):
    return subprocess.run(['systemctl', *args], capture_output=True, text=True, check=True, timeout=45).stdout.strip()


def service():
    data = system('show', UNIT, '--property=ActiveState,UnitFileState,FragmentPath,DropInPaths')
    values = dict(line.split('=', 1) for line in data.splitlines())
    check(values['FragmentPath'] == '/etc/systemd/system/' + UNIT and not values['DropInPaths'] and
          fs.digest(fs.read(Path(values['FragmentPath']))) == '045e4eff7261eec2780c09f76b6201586079f310c9fc8cd4062ac18bf6272c25',
          'SELLVPN_UNIT')
    result = values['ActiveState'], values['UnitFileState']
    check(result[0] in ('active', 'inactive') and result[1] in ('enabled', 'disabled'), 'SELLVPN_STATE')
    return result


def group_pin(paths, expected):
    raw = {p: fs.read(p) for p in sorted(paths)}
    index = ''.join(p.name + ':' + fs.digest(data) + '\n' for p, data in raw.items())
    check(fs.digest(index.encode()) == expected, 'VENDOR_CHANGED')
    return raw


class Change:
    def __init__(self, policy=None):
        self.policy = policy
        self.extend = bool(policy and policy.get('hybrid'))
        self.saved = []
        self.changed = []
        self.moved = self.stopped = False
        self.login_menu = None

    def save_login_menu(self, menu):
        # verify_login may rename this extra stock copy over our menu after OTP.
        # Leave the login/OTP flow intact; only move a byte-identical spare.
        spare = menu.with_suffix('.1')
        if os.path.lexists(spare):
            info = fs.protected(spare)
            check(fs.read(spare) == fs.read(menu) and stat.S_IMODE(info.st_mode) == 0o755
                  and info.st_gid == 0 and not os.listxattr(spare), 'LOGIN_MENU_CHANGED')
            spare.rename(SAVED / spare.name)
            self.login_menu = spare

    def prepare(self):
        version = fs.read(VERSION).strip()
        check(version in VENDOR_PINS, 'VENDOR_VERSION')
        commands_pin, menu_pin = VENDOR_PINS[version]
        extra = group_pin([MENU.with_name(n) for n in MENU_COMMANDS], menu_pin)
        if self.extend:
            # A b3 installation already owns the first group and the schedules.
            fs.protected(SAVED, directory=True)
            group_pin([SAVED / n for n in COMMANDS], commands_pin)
            check(not any(os.path.lexists(SAVED / p.name) for p in extra), 'WRITER_CONFLICT')
            self.before = extra
            self.wrappers()
            return
        check(not os.path.lexists(SAVED) and not os.path.lexists('/etc/cron.d/limitsship'), 'WRITER_CONFLICT')
        check(fs.protected(API, directory=True).st_dev == Path('/root').stat().st_dev, 'API_LOCATION')
        self.initial = service()
        self.before = group_pin([MENU.with_name(n) for n in COMMANDS], commands_pin)
        self.before.update(extra)
        if os.path.lexists(MENU.with_suffix('.1')):
            check(fs.read(MENU.with_suffix('.1')) == self.before[MENU], 'LOGIN_MENU_CHANGED')
        schedules = group_pin([IP_JOB, IP_JOB.with_name('quota_xray'), IP_JOB.with_name('xp_otm')], CRON_PIN)
        self.before[IP_JOB] = schedules[IP_JOB]
        self.wrappers()
        self.after[IP_JOB] = (schedules[IP_JOB].replace(b'* */10 * * *', b'* * * * *') +
                              b'* * * * * root /usr/bin/limitsship >/dev/null 2>&1\n')
        self.pins.update({str(p): fs.digest(raw) for p, raw in schedules.items() if p != IP_JOB})
        self.pins[str(IP_JOB)] = fs.digest(self.after[IP_JOB])
        check(not subprocess.check_output(['atq'], timeout=15).strip(), 'PENDING_JOBS')
        retained = set()
        rows, _, _ = inventory(fs.read_vendor_config(Path('/etc/xray/config.json')), self.policy,
                               ROOT / 'state', retained=retained)
        counts = {p: sum(r[0] == p for r in rows.values()) for p in ('ssh', 'vmess', 'vless', 'trojan')}
        if retained:
            counts['sshRetained'] = len(retained)
        return counts

    def wrappers(self):
        self.after = {}
        for p in self.before:
            info = p.stat()
            check(info.st_gid == 0 and stat.S_IMODE(info.st_mode) == (0o644 if p == IP_JOB else 0o755)
                  and not os.listxattr(p), 'WRITER_METADATA')
            self.after[p] = f'#!/bin/bash\nexec /usr/bin/python3 -B {ROOT}/hybrid_menu.py {p.name} "$@"\n'.encode()
        self.pins = {str(p): fs.digest(raw) for p, raw in self.after.items()}
        self.pins.update({str(SAVED / p.name): fs.digest(raw) for p, raw in self.before.items()})

    def apply(self):
        if not self.extend:
            SAVED.mkdir(mode=0o700)
        for p, raw in self.before.items():
            check(not os.path.lexists(SAVED / p.name), 'WRITER_CONFLICT')
            self.saved.append(p)
            fs.write(SAVED / p.name, raw)
        if not self.extend:
            fs.write(SAVED / 'service.json', json.dumps(self.initial))
            check(service() == self.initial, 'SELLVPN_CHANGED')
            self.stopped = True
            system('disable', '--now', UNIT)
        check(service() == ('inactive', 'disabled'), 'SELLVPN_ACTIVE')
        tasks = subprocess.check_output(['ps', '-eo', 'args='], text=True, timeout=15)
        check(not any(re.search(r'(^|\s)(/usr/bin/)?(' + '|'.join(COMMANDS + MENU_COMMANDS) + r'|api\.js)(\s|$)|/api-serversellvpn/', line)
                      for line in tasks.splitlines()), 'VENDOR_BUSY')
        if not self.extend:
            check(not subprocess.check_output(['atq'], timeout=15).strip(), 'PENDING_JOBS')
            inventory(fs.read_vendor_config(Path('/etc/xray/config.json')), self.policy, ROOT / 'state')
            self.save_login_menu(MENU)
            API.rename(SAVED / API.name)
            self.moved = True
        for p, raw in self.after.items():
            check(fs.read(p) == self.before[p] and fs.read(SAVED / p.name) == self.before[p], 'WRITER_CHANGED')
            self.changed.append(p)
            fs.write(p, raw, 0o644 if p == IP_JOB else 0o755)
        verify(self.pins)

    def rollback(self):
        for p in reversed(self.changed):
            check(fs.read(p) in (self.before[p], self.after[p]), 'ROLLBACK_CONFLICT')
            fs.write(p, self.before[p], 0o644 if p == IP_JOB else 0o755)
            check(fs.read(p) == self.before[p], 'ROLLBACK_UNCONFIRMED')
        if self.extend:
            for p in self.saved:
                original = SAVED / p.name
                if os.path.lexists(original):
                    check(fs.read(original) == self.before[p], 'ROLLBACK_CONFLICT')
                    fs.remove(original)
            return
        if self.login_menu:
            check(not os.path.lexists(self.login_menu), 'ROLLBACK_CONFLICT')
            (SAVED / self.login_menu.name).rename(self.login_menu)
        if self.moved:
            check(not os.path.lexists(API), 'ROLLBACK_CONFLICT')
            (SAVED / API.name).rename(API)
        if self.stopped:
            if self.initial[1] == 'enabled':
                system('enable', UNIT)
            if self.initial[0] == 'active':
                system('start', UNIT)
            check(service() == self.initial, 'ROLLBACK_UNCONFIRMED')
        if SAVED.is_dir():
            SAVED.rename(SAVED.with_name('vendor-rollback-' + os.urandom(6).hex()))


def verify(pins):
    check(not os.path.lexists(MENU.with_suffix('.1')), 'LOGIN_MENU_CHANGED')
    check(service() == ('inactive', 'disabled') and not os.path.lexists(API) and (SAVED / API.name).is_dir(),
          'SELLVPN_ACTIVE')
    for path, digest in pins.items():
        raw = (fs.maintenance.read_cron(Path(path))['raw'] if path == fs.maintenance.ROOT_CRON
               else fs.read(Path(path)))
        check(fs.digest(raw) == digest, 'WRITER_CHANGED')
