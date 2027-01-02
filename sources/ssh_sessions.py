"""Read-only direct SSH attribution; proxy peers never represent end clients.

direct-ssh-v1 requires live daemon/listener/socket evidence AND a successful
authentication within the current PID lifetime. Bounded/rotated/missing logs can
make coverage unconfirmed; they never turn an unknown connection into zero users.
No WS, HAProxy or SlowDNS end-client attribution is claimed.
"""
import ctypes
import datetime as dt
import ipaddress
import os
from pathlib import Path
import platform
import re
import signal
import subprocess
import time


def peer_ip(endpoint):
    host, port = endpoint.rsplit(':', 1)
    if not port.isdigit() or not 0 < int(port) <= 65535:
        raise ValueError('SSH_PEER_UNCONFIRMED')
    address = ipaddress.ip_address(host.strip('[]'))
    return str(address.ipv4_mapped or address) if isinstance(address, ipaddress.IPv6Address) else str(address)


def direct_peer(address):
    ip = ipaddress.ip_address(address)
    return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local)


def parse_sessions(processes, sockets, usernames):
    owners = {}
    for line in processes.splitlines():
        match = re.match(r'\s*(\d+)\s+(\d+)\s+(.*)', line)
        if not match:
            continue
        pid, command = int(match[1]), match[3]
        owner = re.fullmatch(r'sshd: (' + NAME + r')(?: \[priv\]|@.*)', command)
        if owner and owner[1] in usernames:
            owners[pid] = owner[1]
    # OpenSSH may expose the accepted socket on the privileged parent process.
    result = {name: set() for name in usernames}
    for line in sockets.splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[0] != 'ESTAB':
            continue
        pids = [int(p) for p in re.findall(r'pid=(\d+)', line)]
        matched = {owners[p] for p in pids if p in owners}
        if not matched:
            continue
        if len(matched) != 1:
            raise ValueError('SSH_PEER_UNCONFIRMED')
        address = peer_ip(fields[4])
        # Ignore server-side forwarding sockets: only established inbound SSH
        # sessions accepted on the configured SSH port count toward the limit.
        local_port = fields[3].rsplit(':', 1)[1]
        if local_port != '22':
            continue
        if not direct_peer(address):
            raise ValueError('SSH_PROXY_PEER_UNCONFIRMED')
        result[next(iter(matched))].add(address)
    return {name: sorted(peers) for name, peers in result.items()}


def observe_sessions(usernames):
    processes = subprocess.run(['ps', '-eo', 'pid=,ppid=,args='], capture_output=True, text=True, timeout=10, check=True).stdout
    sockets = subprocess.run(['ss', '-Htnp', 'state', 'established'], capture_output=True, text=True, timeout=10, check=True).stdout
    # With an explicit state filter ss omits the state column.
    sockets = '\n'.join('ESTAB ' + line if line and line.split()[0].isdigit() else line for line in sockets.splitlines())
    return parse_sessions(processes, sockets, usernames)


NAME = r'[A-Za-z0-9_][A-Za-z0-9_.-]{2,31}'
OWNER = re.compile(r'(?:sshd|sshd-session): (' + NAME + r')(?: \[priv\]|@.*)')
DAEMON = re.compile(r'(?:/\S*/)?(dropbear|sshd)(?:\s|$)')


def process_table(text):
    result = {}
    for line in text.splitlines():
        match = re.fullmatch(r'\s*(\d+)\s+(\d+)\s+(.+)', line)
        if match:
            pid, parent = int(match[1]), int(match[2])
            if pid in result:
                raise ValueError('SSH_PROCESS_UNCONFIRMED')
            result[pid] = (parent, match[3])
    return result


def log_time(line, now):
    """Native RFC3164 local time or RFC3339 rsyslog timestamps; no guessed age."""
    try:
        first = line.split()[0]
        if re.match(r'\d{4}-', first):
            value = dt.datetime.fromisoformat(first.replace('Z', '+00:00'))
            return value if value.tzinfo is not None else None
        match = re.match(r'([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s', line)
        if not match:
            return None
        value = dt.datetime.strptime(str(now.year) + ' ' + match[1], '%Y %b %d %H:%M:%S').replace(tzinfo=now.tzinfo)
        if value > now + dt.timedelta(days=1):
            value = value.replace(year=value.year - 1)
        return value
    except (ValueError, IndexError):
        return None


def auth_records(text, started, now):
    records = {}
    for line in text.splitlines():
        event = re.match(r'^(?:\S+|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+(sshd|sshd-session|dropbear)\[(\d+)\]: (.*)$', line)
        if not event:
            continue
        daemon, pid, message = event[1], int(event[2]), event[3]
        when = log_time(line, now)
        if pid not in started or when is None or not started[pid] - 1 <= when.timestamp() <= now.timestamp() + 1:
            continue
        if daemon == 'dropbear':
            match = re.fullmatch(r"(?:Password|Pubkey) auth succeeded for '?(" + NAME + r")'?(?: with \S+(?: \S+)*)? from (\S+)", message)
            if match:
                try:
                    endpoint = (peer_ip(match[2]), int(match[2].rsplit(':', 1)[1]))
                except ValueError:
                    records[pid] = None
                    continue
                records[pid] = (match[1], endpoint, 'dropbear')
            elif message.startswith(('Child connection from ', 'Exit ', 'Early exit:', 'Exit:')):
                records[pid] = None
        else:
            match = re.match(r'Accepted (?:password|publickey|keyboard-interactive/pam) for (' + NAME + r') from (\S+) port (\d+) ssh2(?:$|:)', message)
            if match:
                try:
                    endpoint = (peer_ip('[' + match[2] + ']:' + match[3]), int(match[3]))
                except ValueError:
                    records[pid] = None
                    continue
                records[pid] = (match[1], endpoint, 'openssh')
            elif message.startswith(('Disconnected from ', 'Connection closed by ', 'Received disconnect from ')):
                records[pid] = None
    return records


def parse_session_report(processes, sockets, listeners, auth_log, usernames, *, process_started, now, with_pids=False):
    """Pure evidence join. Unknown Dropbear owner fences all requested identities.

    OpenSSH titles identify the account but not successful authentication. Dropbear
    titles do not identify accounts at all; only a fresh native auth record does.
    A listener port alone never attributes an outgoing forwarding socket.

    with_pids=True adds attributed pids as bare numbers; the observing wrapper
    (_bind_sessions) is what attaches each pid's verified start ticks, because
    a bare pid is not enough to detect reuse against a later /proc snapshot.
    """
    table = process_table(processes)
    auth = auth_records(auth_log, process_started, now)
    peers = {name: set() for name in usernames}
    errors = set()
    transports = {name: set() for name in usernames}
    ports = {'openssh': set(), 'dropbear': set()}
    owners = {pid: OWNER.fullmatch(command)[1] for pid, (_, command) in table.items() if OWNER.fullmatch(command)}
    def kind(pid):
        command = table.get(pid, (0, ''))[1]
        match = DAEMON.match(command)
        if match:
            return 'dropbear' if match[1] == 'dropbear' else 'openssh'
        return 'openssh' if command.startswith(('sshd:', 'sshd-session:')) else None
    for line in listeners.splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[0] != 'LISTEN':
            continue
        for pid in map(int, re.findall(r'pid=(\d+)', line)):
            daemon = kind(pid)
            if daemon:
                ports[daemon].add(int(fields[3].rsplit(':', 1)[1]))

    def uncertain(name, reason):
        for target in ([name] if name in peers else peers):
            errors.add((target, reason))

    seen = set()
    attributed = {}
    for line in sockets.splitlines():
        fields = line.split()
        if fields and fields[0].isdigit():
            fields.insert(0, 'ESTAB')
        if len(fields) < 5 or fields[0] != 'ESTAB':
            continue
        pids = set(map(int, re.findall(r'pid=(\d+)', line)))
        candidates = {pid for pid in pids if kind(pid)}
        if not candidates:
            # Missing process visibility on a known SSH listening port cannot be
            # interpreted as an empty account list.
            if (not pids or re.search(r'"(?:sshd|sshd-session|dropbear)"', line)) and int(fields[3].rsplit(':', 1)[1]) in ports['openssh'] | ports['dropbear']:
                uncertain(None, 'SSH_PROCESS_UNCONFIRMED')
            continue
        socket_names = {owners[pid] for pid in candidates if pid in owners}
        socket_names.update(auth[pid][0] for pid in candidates if auth.get(pid))
        if len(socket_names) > 1:
            for name in socket_names & set(peers):
                uncertain(name, 'SSH_AUTH_IDENTITY_CHANGED')
            continue
        for pid in candidates:
            daemon = kind(pid)
            if not ports[daemon]:
                uncertain(owners.get(pid), 'SSH_LISTENER_UNCONFIRMED')
                continue
            local_port = int(fields[3].rsplit(':', 1)[1])
            if local_port not in ports[daemon]:
                continue  # forwarding sockets are not accepted SSH connections
            name = owners.get(pid)
            record = auth.get(pid)
            # OpenSSH's unprivileged child may be the only ss owner. Follow only
            # same-account ssh ancestors, never a listener's unrelated sessions.
            parent = table[pid][0]
            visited = {pid}
            while not record and name and parent in table and parent not in visited and owners.get(parent) == name:
                visited.add(parent)
                record = auth.get(parent)
                parent = table[parent][0]
            if daemon == 'openssh' and not name:
                continue  # [net]/[accepted]/unknown preauth children are not users
            if record:
                if name and name != record[0]:
                    uncertain(name, 'SSH_AUTH_IDENTITY_CHANGED')
                    continue
                name = record[0]
            if name is not None and name not in peers:
                continue
            if not record or record[2] != daemon:
                uncertain(name, 'SSH_AUTH_UNCONFIRMED')
                continue
            seen.update(visited)
            attributed.update({p: name for p in visited})
            endpoint = (peer_ip(fields[4]), int(fields[4].rsplit(':', 1)[1]))
            if endpoint != record[1]:
                uncertain(name, 'SSH_CONNECTION_CHANGED')
            elif not direct_peer(endpoint[0]):
                # Only a loopback hop is eligible for per-process teardown.
                if with_pids and not ipaddress.ip_address(endpoint[0]).is_loopback:
                    uncertain(name, 'SSH_PEER_UNCONFIRMED')
                else:
                    uncertain(name, 'SSH_PROXY_PEER_UNCONFIRMED')
            else:
                peers[name].add(endpoint[0])
                transports[name].add(daemon + '-direct')
    # A named active process without its accepted socket is an incomplete scan.
    for pid, name in owners.items():
        if name in peers and pid not in seen:
            # A privileged parent can hold the socket for a same-account child.
            parent = table[pid][0]
            if parent not in seen or owners.get(parent) != name:
                uncertain(name, 'SSH_CONNECTION_UNCONFIRMED')
    body = {'coverage': 'direct-ssh-v1', 'peers': {name: sorted(values) for name, values in peers.items()},
            'transports': {name: sorted(values) for name, values in transports.items()},
            'errors': [{'username': name, 'reason': reason} for name, reason in sorted(errors)]}
    if with_pids:
        body['sessions'] = {name: sorted(p for p, n in attributed.items() if n == name) for name in usernames}
    return body


def read_auth_log():
    path = Path('/var/log/auth.log')
    if not path.exists():
        path = Path('/var/log/secure')
    with path.open('rb') as stream:
        size = stream.seek(0, os.SEEK_END)
        stream.seek(max(0, size - 4 * 1024 * 1024))
        if size > 4 * 1024 * 1024:
            stream.readline()  # discard partial first record
        return stream.read(4 * 1024 * 1024).decode('utf-8', errors='replace')


def process_birth(pid):
    # Linux start ticks survive exec and identify PID reuse independently of logs.
    return int(Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19])


def _bind_sessions(report, births, usernames):
    """Bind each attributed pid to the observer's verified start ticks.

    A bare pid leaves a reuse window between the observer's evidence pass and
    the teardown's own /proc snapshot: a process could exit and its pid be
    handed to someone else, which the pidfd pin later cannot detect because it
    only pins from the snapshot onward. The bound tick closes that window.
    """
    sessions = {}
    for name in usernames:
        bound = []
        for pid in report.get('sessions', {}).get(name, ()):
            if pid not in births:
                raise ValueError('SSH_PROCESS_UNCONFIRMED')
            bound.append([pid, births[pid]])
        sessions[name] = bound
    report['sessions'] = sessions
    return report


def observe_session_report(usernames, with_pids=False):
    if not usernames:
        return {'coverage': 'direct-ssh-v1', 'peers': {}, 'transports': {}, 'errors': [],
                **({'sessions': {}} if with_pids else {})}
    def run(args):
        return subprocess.run(args, capture_output=True, text=True, timeout=10, check=True).stdout
    def relevant(table):
        return {pid: (parent, command) for pid, (parent, command) in table.items()
                if (DAEMON.match(command) and DAEMON.match(command)[1] == 'dropbear')
                or (OWNER.fullmatch(command) and OWNER.fullmatch(command)[1] in usernames)}
    try:
        processes = run(['ps', '-eo', 'pid=,ppid=,args='])
        table = process_table(processes)
        pids = relevant(table)
        births = {pid: process_birth(pid) for pid in pids}
        boot = int(next(line.split()[1] for line in Path('/proc/stat').read_text().splitlines() if line.startswith('btime ')))
        ticks = os.sysconf('SC_CLK_TCK')
        listeners = run(['ss', '-Hlnpt'])
        sockets = run(['ss', '-Htnp', 'state', 'established'])
        log = read_auth_log()
        if (relevant(process_table(run(['ps', '-eo', 'pid=,ppid=,args=']))) != pids
                or any(process_birth(pid) != birth for pid, birth in births.items())):
            raise ValueError('SSH_PROCESS_UNCONFIRMED')
        report = parse_session_report(processes, sockets, listeners, log, usernames,
            process_started={pid: boot + birth / ticks for pid, birth in births.items()}, now=dt.datetime.now().astimezone(),
            with_pids=with_pids)
        if with_pids:
            report = _bind_sessions(report, births, usernames)
        return report
    except (OSError, ValueError, StopIteration, subprocess.SubprocessError):
        return {'coverage': 'direct-ssh-v1', 'peers': {name: [] for name in usernames}, 'transports': {},
                'errors': [{'username': name, 'reason': 'SSH_OBSERVATION_UNCONFIRMED'} for name in sorted(usernames)],
                **({'sessions': {name: [] for name in usernames}} if with_pids else {})}


# ---------------------------------------------------------------------------
# Verified session teardown (F-94526b4562): never a blanket process kill.
#
# Attribution comes exclusively from the trusted observer above, which joins
# ps/ss/auth-log/starttime evidence independent of process UID, so a root-run
# session process is either attributed to its account or its ambiguity fences
# the teardown. The observer binds every attributed pid to its start ticks;
# the teardown re-verifies those ticks against its own /proc snapshot before
# anything is pinned, closing the observer-to-snapshot reuse window. /proc is
# then only used to re-verify identity immediately before each signal and to
# prove every target exited. Signals travel through pidfds so a reused PID can
# never receive one. Anything unverifiable raises and the bridge reconciles
# instead of guessing.
# ---------------------------------------------------------------------------

PIDFD_SEND_SIGNAL = {'x86_64': 424, 'amd64': 424, 'aarch64': 424, 'arm64': 424}
MAX_ANCESTRY = 64


def _parse_stat(text):
    """(comm, state, ppid, starttime). Comm may contain spaces and parens."""
    try:
        comm = text[text.index('(') + 1:text.rindex(')')]
        fields = text[text.rindex(')') + 1:].split()
        return comm, fields[0], int(fields[1]), fields[19]
    except (ValueError, IndexError):
        raise ValueError('SSH_PROC_TABLE_UNCONFIRMED') from None


def _parse_status_euid(text):
    """Effective UID (/proc/<pid>/status Uid field 2); real UID is never read."""
    for line in text.splitlines():
        if line.startswith('Uid:'):
            try:
                return int(line.split()[2])
            except (ValueError, IndexError):
                raise ValueError('SSH_PROC_TABLE_UNCONFIRMED') from None
    raise ValueError('SSH_PROC_TABLE_UNCONFIRMED')


def _account_uid(username, root):
    if not re.fullmatch(NAME, username):
        raise ValueError('SSH_IDENTITY_UNCONFIRMED')
    passwd = root / 'etc/passwd'
    if not passwd.is_file():
        raise ValueError('SSH_UID_UNCONFIRMED')
    rows = [line for line in passwd.read_text().splitlines() if line.split(':')[0] == username]
    if len(rows) != 1:
        raise ValueError('SSH_UID_UNCONFIRMED')
    try:
        uid = int(rows[0].split(':')[2])
    except (ValueError, IndexError):
        raise ValueError('SSH_UID_UNCONFIRMED') from None
    if uid <= 0:
        # A root-owned account has no trustworthy session boundary here.
        raise ValueError('SSH_UID_UNCONFIRMED')
    return uid


def _snapshot(root):
    """One pass over /proc; a process that exits mid-scan is already gone."""
    try:
        names = os.listdir(root / 'proc')
    except OSError:
        raise ValueError('SSH_PROC_TABLE_UNCONFIRMED') from None
    table = {}
    for name in names:
        if not name.isdigit():
            continue
        pid = int(name)
        directory = root / 'proc' / name
        try:
            comm, state, ppid, starttime = _parse_stat((directory / 'stat').read_text())
            euid = _parse_status_euid((directory / 'status').read_text())
        except FileNotFoundError:
            continue
        except OSError:
            raise ValueError('SSH_PROC_TABLE_UNCONFIRMED') from None
        table[pid] = {'comm': comm, 'state': state, 'ppid': ppid, 'euid': euid, 'starttime': starttime}
    return table


def _descendants(leaders, table):
    """Session-tree descendants of the attributed leaders; bounded.

    A leader nested inside another leader's tree (OpenSSH attributes both the
    privileged parent and its session child) is already attributed and skipped.
    A duplicate reach or an over-deep tree is ambiguous and fences the
    teardown rather than guessing which processes belong to the session.
    """
    children = {}
    for pid, entry in table.items():
        children.setdefault(entry['ppid'], []).append(pid)
    discovered = {pid: 'leader' for pid in leaders}
    stack = list(leaders)
    while stack:
        parent = stack.pop()
        for child in children.get(parent, ()):
            if child in discovered:
                if discovered[child] == 'leader':
                    continue
                raise ValueError('SSH_SESSION_ATTRIBUTION_UNCONFIRMED')
            discovered[child] = 'descendant'
            if len(discovered) > MAX_ANCESTRY:
                raise ValueError('SSH_SESSION_ATTRIBUTION_UNCONFIRMED')
            stack.append(child)
    return discovered


def _pidfd_send_signal(fd, sig):
    """Signal through the pinned pidfd; a reused PID can never receive it."""
    number = PIDFD_SEND_SIGNAL.get(platform.machine())
    if number is None:
        raise ValueError('SSH_SESSION_SIGNAL_UNCONFIRMED')
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.syscall(number, ctypes.c_int(fd), ctypes.c_int(int(sig)), ctypes.c_void_p(), ctypes.c_int(0)) != 0:
            if ctypes.get_errno() == 3:  # ESRCH: the target exited first
                return False
            raise OSError(ctypes.get_errno(), 'pidfd_send_signal')
    except OSError:
        raise ValueError('SSH_SESSION_SIGNAL_UNCONFIRMED') from None
    return True


def _signal_target(root, table, pid):
    """Pin first, verify identity, then signal. Never kill by a bare PID."""
    directory = root / 'proc' / str(pid)
    previous = table[pid]
    try:
        fd = os.pidfd_open(pid)
    except AttributeError:
        # Without pidfd_open, a bare-PID kill races PID reuse; refuse it.
        raise ValueError('SSH_SESSION_SIGNAL_UNCONFIRMED') from None
    except ProcessLookupError:
        return 'gone'
    except OSError:
        raise ValueError('SSH_SESSION_SIGNAL_UNCONFIRMED') from None
    try:
        # The pidfd pins whatever held this PID at open time. Re-reading /proc
        # after the pin proves the pinned process is still the verified target;
        # if the PID moved on, identity mismatches and nothing is signalled.
        try:
            comm, state, _, starttime = _parse_stat((directory / 'stat').read_text())
            euid = _parse_status_euid((directory / 'status').read_text())
        except FileNotFoundError:
            return 'gone'
        except OSError:
            raise ValueError('SSH_SESSION_SIGNAL_UNCONFIRMED') from None
        if (comm, euid, starttime) != (previous['comm'], previous['euid'], previous['starttime']):
            raise ValueError('SSH_SESSION_SIGNAL_UNCONFIRMED')
        if state == 'Z':
            return 'zombie'
        try:
            if _pidfd_send_signal(fd, signal.SIGTERM):
                return 'signaled'
        except OSError:
            raise ValueError('SSH_SESSION_SIGNAL_UNCONFIRMED') from None
        return 'gone'
    finally:
        os.close(fd)


def _target_closed(root, previous, pid):
    try:
        _, state, _, starttime = _parse_stat((root / 'proc' / str(pid) / 'stat').read_text())
    except FileNotFoundError:
        return True
    except (OSError, ValueError):
        return False
    # A reused PID with a different start time is a different process; the old
    # target is gone. A zombie has already terminated.
    return starttime != previous['starttime'] or state == 'Z'


def verified_report(username):
    # An established socket can disappear between ss and ps. Retry only the read.
    for attempt in range(3):
        report = observe_session_report([username], with_pids=True)
        errors = report.get('errors')
        if not isinstance(errors, list) or not all(isinstance(report.get(k), dict) and
                isinstance(report[k].get(username), list) for k in ('sessions', 'peers')):
            raise ValueError('SSH_SESSION_UNCONFIRMED')
        # A matched proxy socket proves the session owner, not the client IP.
        # Only teardown consumes this report. IP accounting still sees the error.
        if not errors or (report['sessions'][username] and all(
                e.get('username') == username and e.get('reason') == 'SSH_PROXY_PEER_UNCONFIRMED' for e in errors)):
            return report
        if attempt == 2 or any(e['reason'] != 'SSH_PROCESS_UNCONFIRMED' for e in errors):
            raise ValueError(errors[0]['reason'])
        time.sleep(0.15)

def require_no_sessions(username):
    report = verified_report(username)
    if report['sessions'][username] or report['peers'][username]:
        raise ValueError('SSH_SESSION_TERMINATION_UNCONFIRMED')

def terminate_ssh_sessions(username, root=Path('/'), grace=2.0):
    """Close one account's live SSH sessions; verified attribution only.

    The trusted observer attributes established sessions independent of process
    UID, so root-run session processes are covered and, when they cannot be
    attributed, the observer's errors fence the teardown instead of guessing.
    A zero-session confirmation requires a clean report, never an empty UID
    scan. The observer binds each attributed pid to its start ticks and the
    teardown re-verifies those ticks against its own /proc snapshot, so a pid
    reused between the observer and the snapshot fences the teardown before
    anything is signalled. Every target is then pinned with a pidfd,
    identity-checked and re-verified after the grace period, and the observer
    is the post-condition: a session it still attributes survived and the
    teardown fails closed.
    """
    _account_uid(username, root)
    before = verified_report(username)
    leaders = {pid: ticks for pid, ticks in before['sessions'][username]}
    if not leaders:
        if before['peers'][username]:
            # A clean report with peers but no attributed pids is a contract break.
            raise ValueError('SSH_SESSION_ATTRIBUTION_UNCONFIRMED')
        return {'status': 'confirmed', 'sessions': 0, 'signaled': 0}
    table = _snapshot(root)
    for pid, ticks in leaders.items():
        # The observer bound each attributed pid to its verified start ticks.
        # A missing pid, or different ticks, means the pid was reused (or the
        # session vanished) between the observer's evidence pass and this
        # snapshot; nothing may be signalled on an unverifiable target.
        entry = table.get(pid)
        if entry is None or entry['starttime'] != str(ticks):
            raise ValueError('SSH_SESSION_ATTRIBUTION_UNCONFIRMED')
    targets = _descendants(leaders, table)
    # Descendants first so session leaders outlive their children while closing.
    ordered = sorted(targets, key=lambda p: (targets[p] == 'leader', p))
    signaled = 0
    for pid in ordered:
        if _signal_target(root, table, pid) == 'signaled':
            signaled += 1
    deadline = time.monotonic() + grace
    while True:
        alive = [pid for pid in ordered if not _target_closed(root, table[pid], pid)]
        if not alive:
            break
        if time.monotonic() >= deadline:
            raise ValueError('SSH_SESSION_TERMINATION_UNCONFIRMED')
        time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
    require_no_sessions(username)
    return {'status': 'confirmed', 'sessions': len(leaders), 'signaled': signaled}
