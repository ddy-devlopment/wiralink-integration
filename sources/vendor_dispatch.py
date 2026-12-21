#!/usr/bin/env python3
"""Serialize enrolled vendor writers, including nested shell invocations."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT = Path('/root/wiralink-vpn')
LOCK = '/run/lock/wiralink-vpn.lock'


def acquire():
    # Reuse only an inherited descriptor referring to this exact lock inode.
    # The environment variable alone never grants a lock bypass.
    value = os.environ.get('WIRALINK_LOCK_FD', '')
    if value.isdigit():
        fd = int(value)
        try:
            own, wanted = os.fstat(fd), os.stat(LOCK)
            if (own.st_dev, own.st_ino) == (wanted.st_dev, wanted.st_ino):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.set_inheritable(fd, True)
                return fd
        except (OSError, ValueError):
            pass
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    os.set_inheritable(fd, True)
    return fd


def main():
    if os.geteuid() != 0:
        raise ValueError('ROOT_REQUIRED')
    requested = sys.argv[1]
    fd = acquire()
    manifest = json.loads((ROOT / 'writer-enrollment.json').read_text())
    if requested not in manifest['writers']:
        raise ValueError('WRITER_NOT_ENROLLED')
    # Read policy/fences only after taking the same lock as bridge/coordinator.
    # The dispatcher has a fixed state root; request/environment cannot pick it.
    from xray_loaded_config import legacy_writer_guard
    legacy_writer_guard(ROOT / 'state')
    row = manifest['writers'][requested]
    source = Path(row['source'])
    source_bytes = source.read_bytes()
    if hashlib.sha256(source_bytes).hexdigest() != row['sha256']:
        raise ValueError('VENDOR_VERSION_CHANGED')
    os.environ['WIRALINK_LOCK_FD'] = str(fd)
    if requested == '/usr/bin/autocpu':
        from vendor_maintenance_scheduler import filtered_source
        filtered = filtered_source(source_bytes)
        script_fd = os.memfd_create('wiralink-maintenance-filter', flags=0)
        with os.fdopen(os.dup(script_fd), 'wb') as stream:
            stream.write(filtered.encode())
        os.lseek(script_fd, 0, os.SEEK_SET)
        os.set_inheritable(script_fd, True)
        os.execv('/bin/bash', ['/bin/bash', '/proc/self/fd/' + str(script_fd), *sys.argv[2:]])
        return
    if requested == '/usr/bin/xp':
        from managed_expiry import dispatch_source
        filtered = dispatch_source(source_bytes, ROOT, fd)
        if json.loads((ROOT / 'policy.json').read_text()).get('hybrid') is True:
            from hybrid_jobs import run
            return run(requested, fd)
        script_fd = os.memfd_create('wiralink-managed-expiry-filter', flags=0)
        with os.fdopen(os.dup(script_fd), 'wb') as stream:
            stream.write(filtered.encode())
        os.lseek(script_fd, 0, os.SEEK_SET)
        os.set_inheritable(script_fd, True)
        os.execv('/bin/bash', ['/bin/bash', '/proc/self/fd/' + str(script_fd), *sys.argv[2:]])
        return
    if requested in ('/usr/bin/cron_quota', '/usr/bin/cron_limitip', '/usr/bin/limitsship'):
        from vendor_job_ownership import dispatch_source
        policy = json.loads((ROOT / 'policy.json').read_text())
        if policy.get('hybrid') is True:
            from hybrid_jobs import run
            return run(requested, fd)
        filtered = dispatch_source(requested, source_bytes, policy, ROOT / 'state')
        script_fd = os.memfd_create('wiralink-managed-job-filter', flags=0)
        with os.fdopen(os.dup(script_fd), 'wb') as stream:
            stream.write(filtered.encode())
        os.lseek(script_fd, 0, os.SEEK_SET)
        os.set_inheritable(script_fd, True)
        os.execv('/bin/bash', ['/bin/bash', '/proc/self/fd/' + str(script_fd), *sys.argv[2:]])
        return
    os.execv('/bin/bash', ['/bin/bash', str(source), *sys.argv[2:]])


if __name__ == '__main__':
    main()
