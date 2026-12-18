"""Small proxy publication bracket used by fresh_release's existing rollback."""
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import stat
import subprocess

import fresh_release as release
import fresh_vendor_profile as profile


def _ext_flags(path, directory=False):
    if shutil.which('lsattr') is None or not os.path.lexists(path):
        return ()
    args = ['lsattr', '-d', str(path)] if directory else ['lsattr', str(path)]
    result = subprocess.run(args, capture_output=True, text=True, timeout=15)
    if result.returncode != 0 or not result.stdout.strip():
        return ()
    attrs = result.stdout.split()[0]
    return tuple(flag for flag in ('i', 'a') if flag in attrs)


def _set_ext_flags(path, flags, enable, directory=False):
    if not flags or not os.path.lexists(path):
        return
    prefix = '+' if enable else '-'
    result = subprocess.run(['chattr', *(prefix + f for f in flags), str(path)],
                            capture_output=True, text=True, timeout=15)
    release.require(result.returncode == 0, 'TARGET_ATTR_COMMAND_FAILED')
    if enable:
        release.require(_ext_flags(path, directory=directory) == tuple(flags), 'TARGET_ATTR_RESTORE_UNCONFIRMED')


@contextmanager
def _mutable_target(path, expected_file_flags=None):
    parent_flags = _ext_flags(path.parent, directory=True)
    file_flags = _ext_flags(path, directory=False)
    restore_file_flags = tuple(expected_file_flags) if expected_file_flags is not None else file_flags
    if parent_flags:
        _set_ext_flags(path.parent, parent_flags, False, directory=True)
    if file_flags:
        _set_ext_flags(path, file_flags, False, directory=False)
    try:
        yield
    finally:
        if restore_file_flags and os.path.lexists(path):
            _set_ext_flags(path, restore_file_flags, True, directory=False)
        if parent_flags and os.path.lexists(path.parent):
            _set_ext_flags(path.parent, parent_flags, True, directory=True)


class ProxyChange:
    def __init__(self, filesystem=Path('/')):
        self.fs = Path(filesystem)
        self.paths = ('/etc/haproxy/haproxy.cfg', '/etc/nginx/conf.d/xray.conf')
        self.before, self.after, self.metadata = {}, {}, {}
        self.changed = []
        self.reload_attempted = False

    def at(self, name):
        return self.fs / name.lstrip('/')

    def command(self, args):
        result = subprocess.run(args, capture_output=True, timeout=45)
        release.require(result.returncode == 0, 'PROXY_COMMAND_FAILED')

    def prepare(self):
        for name in self.paths:
            path = self.at(name)
            # Reviewed nginx vendor files can be group writable. Their parents
            # must still be root-owned; retain their exact uid/gid/mode on replace.
            release.protected(path.parent, directory=True)
            info = path.lstat()
            release.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == 0
                            and not info.st_mode & 0o002 and not os.listxattr(path), 'PROXY_METADATA_UNSUPPORTED')
            self.before[name] = path.read_bytes()
            self.metadata[name] = (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid)
        values = profile.proxy_candidate(*(self.before[n] for n in self.paths))
        self.after = dict(zip(self.paths, values))
        for name in ('nginx', 'haproxy', 'xray'):
            self.command(['systemctl', 'is-active', '--quiet', name])

    def write(self, name, raw):
        path = self.at(name)
        mode, uid, gid = self.metadata[name]
        # fresh_release.write is root:root; this profile only accepts root:root.
        release.require(uid == gid == 0, 'PROXY_OWNER_UNSUPPORTED')
        release.write(path, raw, mode)

    def reload(self):
        self.command(['nginx', '-t'])
        self.command(['haproxy', '-c', '-f', '/etc/haproxy/haproxy.cfg'])
        for service in ('nginx', 'haproxy'):
            self.command(['systemctl', 'reload', service])
        for service in ('nginx', 'haproxy', 'xray'):
            self.command(['systemctl', 'is-active', '--quiet', service])

    def apply(self, backup, journal, persist):
        for index, name in enumerate(self.paths):
            release.require(self.at(name).read_bytes() == self.before[name], 'PROXY_CHANGED')
            release.write(backup / ('proxy-' + str(index)), self.before[name])
        journal['proxy'] = {'phase': 'intent', 'before': {n: profile.sha(r) for n, r in self.before.items()},
                            'after': self.pins(), 'metadata': self.metadata}
        persist()
        for name in self.paths:
            self.changed.append(name)
            self.write(name, self.after[name])
        self.command(['nginx', '-t'])
        self.command(['haproxy', '-c', '-f', '/etc/haproxy/haproxy.cfg'])
        journal['proxy']['phase'] = 'reload-intent'
        persist()
        self.reload_attempted = True
        self.reload()
        journal['proxy']['phase'] = 'reloaded'
        persist()

    def pins(self):
        return {n: profile.sha(r) for n, r in self.after.items()}

    def rollback(self):
        errors = []
        for name in reversed(self.changed):
            try:
                release.require(self.at(name).read_bytes() in (self.before[name], self.after[name]), 'PROXY_ROLLBACK_CONFLICT')
                self.write(name, self.before[name])
            except BaseException:
                errors.append(name)
        if not errors and self.reload_attempted:
            self.reload()
        release.require(not errors, 'PROXY_ROLLBACK_UNCONFIRMED')


class TargetFiles:
    """Retain admin access and disable only the exact reviewed hourly reboot job."""
    def __init__(self, filesystem, public):
        self.fs, self.public = Path(filesystem), public
        self.paths = ('/root/.ssh/authorized_keys', '/etc/cron.d/reboot_otomatis')
        self.before, self.after, self.modes, self.ext_flags, self.changed = {}, {}, {}, {}, []

    def at(self, name):
        return self.fs / name.lstrip('/')

    def prepare(self):
        # A fresh vendor may omit the historical reboot job entirely. Preserve
        # absence; never create a schedule merely to disable it.
        reboot = self.at('/etc/cron.d/reboot_otomatis')
        release.protected(reboot.parent, directory=True)
        if not os.path.lexists(reboot):
            self.paths = ('/root/.ssh/authorized_keys',)
        for name in self.paths:
            path = self.at(name)
            self.before[name] = release.read(path)
            self.modes[name] = stat.S_IMODE(path.stat().st_mode)
            self.ext_flags[name] = _ext_flags(path, directory=False)
            release.require(path.stat().st_gid == 0 and not os.listxattr(path), 'TARGET_METADATA_UNSUPPORTED')
        auth = self.before[self.paths[0]]
        token = self.public.split()[1].encode()
        release.require(not any(token in line.split() for line in auth.splitlines()), 'PANEL_KEY_ALREADY_PRESENT')
        forced = b'restrict,command="/usr/bin/python3 -B /root/wiralink-vpn/panel-entry.py" '
        self.after[self.paths[0]] = auth + (b'\n' if auth and not auth.endswith(b'\n') else b'') + forced + self.public.encode() + b'\n'
        if len(self.paths) == 1:
            return
        disabled = b'# Disabled by operator: hourly reboot.\n'
        release.require(profile.sha(self.before[self.paths[1]]) in (
            'dca13002565e734ea60f1b98314998b1d445b4ab643784781020882f2fc221c5',
            '1fd4c5091433d78bfe98df6b59e1c9299486d146f5169c5ea820a182849e7e0a'), 'REBOOT_SCHEDULE_CHANGED')
        self.after[self.paths[1]] = disabled

    def apply(self, backup, journal, persist):
        if len(self.paths) == 1:
            release.require(not os.path.lexists(self.at('/etc/cron.d/reboot_otomatis')), 'REBOOT_SCHEDULE_CHANGED')
        for index, name in enumerate(self.paths):
            release.require(release.read(self.at(name)) == self.before[name], 'TARGET_CHANGED')
            release.write(backup / ('target-' + str(index)), self.before[name])
        journal['targetFiles'] = {'phase': 'intent', 'before': {n: profile.sha(r) for n, r in self.before.items()},
            'after': {n: profile.sha(r) for n, r in self.after.items()}, 'modes': self.modes}
        persist()
        for name in self.paths:
            self.changed.append(name)
            with _mutable_target(self.at(name), self.ext_flags.get(name, ())):
                release.write(self.at(name), self.after[name], self.modes[name])
        journal['targetFiles']['phase'] = 'installed'
        persist()

    def rollback(self):
        errors = []
        for name in reversed(self.changed):
            try:
                path = self.at(name)
                current = release.read(path)
                release.require(current in (self.before[name], self.after[name]), 'TARGET_ROLLBACK_CONFLICT')
                flags = self.ext_flags.get(name, ())
                if current == self.before[name] and stat.S_IMODE(path.stat().st_mode) == self.modes[name]:
                    if flags and _ext_flags(path, directory=False) != tuple(flags):
                        _set_ext_flags(path, flags, True, directory=False)
                else:
                    with _mutable_target(path, flags):
                        release.write(path, self.before[name], self.modes[name])
            except BaseException:
                errors.append(name)
        release.require(not errors, 'TARGET_ROLLBACK_UNCONFIRMED')
