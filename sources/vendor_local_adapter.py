"""Pinned local dispatch of captured vendor create and lock/unlock engines.

This module owns neither lifecycle policy nor a listener. The caller must hold
the node mutation lock across precheck, dispatch, verification and durable receipt
publication. It must persist restriction intent and the exact recovery snapshot
before calling, and leave the intent unconfirmed on every failure (including a
timeout: the engine may already have mutated state). Never retry blindly.

Both callbacks receive (action, independent_snapshot_copy) and must return the
literal True. precheck must check generation/expiry/revoke authority, lock
ownership, exact remote identity and vendor layout/data compatibility. verify
must freshly check the resulting access state, retained identity/expiry/limits,
and, for Xray, the loaded configuration; stdout is never proof. SSH session
termination remains a caller responsibility. Vendor-generated Xray blocks must
not replace the saved blocks, even when verification fails.

Engine-only installation needs just lock_user.sh and unlock_user.sh at the
configured engine directory, with the digests below, plus Bash and their native
tools: tr, getent/chage/passwd (SSH); grep/cut/awk, uniq/head/sort/tail,
mkdir/touch/sed and systemctl with the existing Xray layout (Xray). No API JS,
npm package, API service, installer, or menu wrapper is needed. Xray lock needs
the protocol section anchors already present in /etc/xray/.lock.db; touch alone
does not create them. Unlock rebuilds fixed blocks, including the vendor's
#vmesxhttp spelling. The caller must reject incompatible layout/client fields,
ambiguous usernames and
foreign or malformed lock rows before dispatch.

The originals asynchronously send AUTH_KEY/account state to BACKEND_URL and
optionally Telegram using /etc/bot/.bot.db. After verifying the *original* bytes,
we remove the eight pinned notification dispatch lines and require a field
boundary in unlock's sed deletion. No curl call is then reachable. A clean
environment also avoids inherited Bash startup files/functions and credentials.
Notification delivery, if wanted, belongs after the caller's verified receipt.

Six-script staging (create_{ssh,vmess,vless,trojan} plus this pair) is a separate
caller/install concern: pass that private directory as engine_dir. Captured
creates have no notification-disable switch: each sends two Telegram messages,
including credentials, using .bot.db. prepare_create removes those pinned spans
and substitutes a validated local IPv4 for discovery. Google Date and the GitHub
checking_sc licensing function are preserved; that function is defined but never
invoked by these originals. Xray creates do not write protocol recovery DBs or
.userall.db, and merely print account-download URLs, not their artifacts. Their
plain-text Remark/Key/Password labels match bridge.parse_output. Native creation
additionally needs date/cat/base64/clear, useradd/groupadd/passwd, random devices,
host metadata, writable limit paths and the vendor's exact config anchors.

Do not install raw engines at stock callers' missing paths as a way to enable
managed operations: stock cron_quota still deletes usage/truncates limits after
its call, SSH limiter schedules a 15-minute unlock, and the Xray limiter schedules
a malformed SSH unlock (main inventory). Enabling these callers is not fixed by
pinning the callee. Stage originals privately and use lifecycle-aware dispatch.
"""
import copy
import datetime as dt
import hashlib
import ipaddress
from pathlib import Path
import re
import subprocess

from recovery_guard import validate_snapshot


ENGINE_DIR = Path('/usr/bin/api-serversellvpn')
ENGINE_SHA256 = {
    'lock': '7c5502f9a6c41819234f84d72157a491d6c349668508a3a631e355b233ab5a39',
    'unlock': '41a38b8b67ec1cd6943fb81475320b8696285d9311eb720120caff1108ad4fe5',
}
CREATE_SHA256 = {
    'ssh': '35bceb78fec35f922afd797ce1dd3b76cb6ec416ca7172089e242f3d8c91c73b',
    'trojan': 'fe195a3c862e320b1b2c486a171a0494a2a70038591a5bcb445a121dd088110b',
    'vless': '5a7064ecba58b4b1519481fde3f2555dd983de8dc5f3194cc7af5236481c8082',
    'vmess': '54b6ef7d0f72a4530f22d11282596f9a51201ccbb3c848427a5ca2d7ae100873',
}
# Inclusive source line spans, valid only after the complete original byte pin.
CREATE_NOTIFICATIONS = {
    'ssh': ((145, 145), (160, 160)),
    'trojan': ((121, 166), (181, 181)),
    'vless': ((121, 167), (182, 182)),
    'vmess': ((276, 281), (296, 296)),
}
LOCK_DB = Path('/etc/xray/.lock.db')
REASONS = {'admin', 'expiry', 'quota', 'ip_limit', 'revoke'}


class VendorAdapterError(ValueError):
    """A refused or unconfirmed transition; never a rollback guarantee."""


def _require(ok, code):
    if not ok:
        raise VendorAdapterError(code)


def _read_engine(path):
    try:
        with Path(path).open('rb') as stream:
            return stream.read(65537)
    except OSError:
        raise VendorAdapterError('VENDOR_ENGINE_UNAVAILABLE') from None


def check_lock_db(path=LOCK_DB):
    """Require initialized, unambiguous vendor sections; never create/repair DB."""
    try:
        lines = Path(path).read_text(encoding='utf-8').splitlines()
    except (OSError, UnicodeError):
        raise VendorAdapterError('VENDOR_LOCK_DB_INCOMPATIBLE') from None
    _require(all(lines.count(anchor) == 1 for anchor in ('#vmess', '#vless', '#trojan')),
             'VENDOR_LOCK_DB_INCOMPATIBLE')


def prepare_create(protocol, source, ip, *, used_suffixes):
    """Return pinned create source with notifications removed and local IPv4.

    source must be original bytes. Licensing definitions, invocations and the
    Google Date lookup are untouched, including checking_sc's existing behavior.
    No credentials are accepted or interpolated here. This is source preparation,
    not permission to execute or evidence of account creation.
    """
    _require(isinstance(protocol, str) and protocol in CREATE_SHA256, 'VENDOR_PROTOCOL_INVALID')
    _require(isinstance(source, bytes) and
             hashlib.sha256(source).hexdigest() == CREATE_SHA256[protocol], 'VENDOR_ENGINE_DRIFT')
    try:
        _require(isinstance(ip, str), 'VENDOR_IP_INVALID')
        local_ip = str(ipaddress.IPv4Address(ip))
    except ValueError:
        raise VendorAdapterError('VENDOR_IP_INVALID') from None
    lines = source.decode('utf-8').splitlines(keepends=True)
    removed = set()
    for first, last in CREATE_NOTIFICATIONS[protocol]:
        _require(len(lines) >= last and lines[first - 1].startswith('curl '),
                 'VENDOR_ENGINE_INCOMPATIBLE')
        removed.update(range(first - 1, last))
    prepared = ''.join(line for index, line in enumerate(lines) if index not in removed)
    if protocol == 'ssh':
        # A dot is literal in a login. Compare complete fields, never a regex prefix.
        prepared = prepared.replace('egrep "^$Login" /etc/passwd', 'grep -F -x "$Login" < <(cut -d: -f1 /etc/passwd)')
        prepared = prepared.replace('^#ssh# $Login/d', r'^#ssh# ${Login//./[.]} /d')
        discovery = ('IP=$(curl -s -f --connect-timeout 5 ipv4.icanhazip.com 2>/dev/null)\n'
                     'if [[ -z "$IP" || ! "$IP" =~ ^[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}$ ]]; then\n'
                     '    IP=$(cat /usr/bin/.ipvps 2>/dev/null)\nfi\n')
    else:
        discovery = 'IP=$(curl -sS ipv4.icanhazip.com)\n'
    _require(prepared.count(discovery) == 1, 'VENDOR_ENGINE_INCOMPATIBLE')
    # Repeat only Newbie's original assignment, never its account writes.
    # The source hash above pins the variable and line for each engine.
    name = 'Login' if protocol == 'ssh' else 'user'
    draw = lines[13 if protocol == 'ssh' else 11]
    _require(draw.startswith(name + '=') and prepared.count(draw) == 1, 'VENDOR_ENGINE_INCOMPATIBLE')
    _require(isinstance(used_suffixes, set) and len(used_suffixes) < 1000 and
             all(re.fullmatch('[0-9]{3}', s) for s in used_suffixes), 'VENDOR_SUFFIX_INVALID')
    retry = '|'.join(sorted(used_suffixes))
    guarded = ('while :; do\n' + draw + '  case "${' + name + ': -3}" in\n'
               + (f'    {retry}) continue ;;\n' if retry else '')
               + '    [0-9][0-9][0-9]) break ;;\n    *) exit 1 ;;\n  esac\ndone\n')
    return prepared.replace(discovery, 'IP=' + local_ip + '\n').replace(draw, guarded)


def run_create(protocol, username, *, days, ip_limit, ip, used_suffixes, password=None, quota_gib=0,
               runner=subprocess.run, engine_dir=ENGINE_DIR, lock_db=LOCK_DB):
    """Dispatch only; return CompletedProcess for caller-owned creation diagnostics.

    Caller must hold the mutation lock, check writer policy and occupied suffixes,
    persist creation intent, and verify identity/expiry/limits/loaded configuration
    before publishing success. runner may inject pass_fds for the held lock; it
    must honor the clean environment. Nonzero exits remain unconfirmed errors.
    stdout/stderr may contain credentials: keep them in protected diagnostics,
    never general logs. SSH password goes only through stdin, not argv, source,
    environment, exception text or an output interpolation performed here.
    """
    _require(isinstance(protocol, str) and protocol in CREATE_SHA256, 'VENDOR_PROTOCOL_INVALID')
    _require(isinstance(username, str) and re.fullmatch(r'(?!Trial-)[A-Za-z0-9_][A-Za-z0-9_.-]{2,19}', username),
             'VENDOR_USERNAME_INVALID')
    _require(type(days) is int and 1 <= days <= 366 and
             type(ip_limit) is int and 1 <= ip_limit <= 2147483647 and
             type(quota_gib) is int and 0 <= quota_gib <= 8388607, 'VENDOR_LIMIT_INVALID')
    _require(callable(runner), 'VENDOR_RUNNER_REQUIRED')
    if protocol == 'ssh':
        _require(isinstance(password, str) and
                 re.fullmatch(r'[A-Za-z0-9@#$!_-]{6,32}', password) and quota_gib == 0,
                 'VENDOR_PASSWORD_INVALID')
    else:
        _require(password is None, 'VENDOR_PASSWORD_INVALID')
    source = prepare_create(protocol, _read_engine(Path(engine_dir) / ('create_' + protocol + '.sh')), ip,
                            used_suffixes=used_suffixes)
    if protocol != 'ssh':
        check_lock_db(lock_db)
    args = [username, str(days), str(ip_limit), str(quota_gib)]
    stdin = ''
    if protocol == 'ssh':
        # -c gives read its own stdin without sharing Bash's source parser.
        source = ('IFS= read -r WIRALINK_CREATE_PASSWORD || exit 1\n'
                  'set -- "$1" "$WIRALINK_CREATE_PASSWORD" "$2" "$3"\n'
                  'unset WIRALINK_CREATE_PASSWORD\n' + source)
        args = [username, str(ip_limit), str(days)]
        stdin = password + '\n'
    try:
        result = runner(['/bin/bash', '--noprofile', '--norc', '-c', source,
                         'wiralink-vendor-create', *args], input=stdin,
                        capture_output=True, text=True, timeout=125,
                        env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'TERM': 'dumb'})
    except (OSError, subprocess.SubprocessError):
        raise VendorAdapterError('VENDOR_EXECUTION_UNCONFIRMED') from None
    _require(type(getattr(result, 'returncode', None)) is int and result.returncode == 0,
             'VENDOR_EXECUTION_UNCONFIRMED')
    _require(isinstance(getattr(result, 'stdout', None), str), 'VENDOR_EXECUTION_UNCONFIRMED')
    return result


def _engine(action, directory):
    path = Path(directory) / (action + '_user.sh')
    source = _read_engine(path)
    digest = hashlib.sha256(source).hexdigest()
    _require(digest == ENGINE_SHA256[action], 'VENDOR_ENGINE_DRIFT')
    # This transform is valid only for the exact reviewed bytes above. Do not
    # generalize it into a parser or accept caller-supplied compatibility pins.
    for notification in (b'        send_telegram &\n', b'        send_webhook &\n'):
        _require(source.count(notification) == 4, 'VENDOR_ENGINE_INCOMPATIBLE')
        source = source.replace(notification, b'')
    if action == 'unlock':
        _require(source.count(b' $user/d') == 3, 'VENDOR_ENGINE_INCOMPATIBLE')
        source = source.replace(b' $user/d', b' $user /d')
    # Keep literal names in inserts. Only grep/sed selectors need regex quoting.
    text = source.decode('utf-8').replace('user="$1"', 'user="$1"\nselector=${user//./[.]}')
    for marker in ('###', '#&', '#!'):
        text = text.replace(f'grep -qwE "^{marker} $user"', f'grep -qE "^{marker} $selector "')
        text = text.replace(f'grep -wE "^{marker} $user"', f'grep -E "^{marker} $selector "')
        text = text.replace(f'sed -i "/^{marker} $user ', f'sed -i "/^{marker} $selector ')
    text = text.replace('grep -wE "${user}"', 'grep -E "^[^ ]+ $selector "')
    text = text.replace('grep -i -w -q "$user"', 'grep -iqE "^[^ ]+ $selector "')
    text = text.replace('"${user}"', '"${selector}"')
    return text, digest


def _snapshot(account):
    try:
        snapshot = copy.deepcopy(account)
        protocol, username, secret = validate_snapshot(snapshot)
        expiry = snapshot.get('expiry')
        _require(isinstance(expiry, str) and
                 re.fullmatch(r'\d{4}-\d{2}-\d{2}', expiry), 'VENDOR_SNAPSHOT_INVALID')
        dt.date.fromisoformat(expiry)
        if protocol != 'ssh':
            # Vendor interpolates these values read from its DB/config into sed
            # programs. The precheck must prove those values match this snapshot.
            _require(re.fullmatch(r'[A-Za-z0-9_-]{1,128}', secret), 'VENDOR_SNAPSHOT_INVALID')
            _require(all(block['marker'].split()[2] == expiry
                         for block in snapshot['blocks']), 'VENDOR_SNAPSHOT_INVALID')
    except (ValueError, TypeError, AttributeError, KeyError):
        raise VendorAdapterError('VENDOR_SNAPSHOT_INVALID') from None
    return snapshot, protocol, username


def transition(action, account, *, reason='admin', precheck, verify,
               runner=subprocess.run, engine_dir=ENGINE_DIR, lock_db=LOCK_DB):
    """Run one engine transition; runner follows subprocess.run's contract.

    Bridge integration supplies a runner that rechecks writer_guard and inherits
    its held mutation-lock FD via pass_fds. It must honor argv/input/env/timeout
    and return a CompletedProcess (bridge.run_vendor currently returns only text,
    so it cannot be passed directly). No snapshot or password is placed in argv.
    The returned snapshot is an untouched deep copy, not a newly captured identity.
    """
    _require(isinstance(action, str) and action in ENGINE_SHA256, 'VENDOR_ACTION_INVALID')
    _require(isinstance(reason, str) and reason in REASONS, 'VENDOR_REASON_INVALID')
    _require(callable(precheck) and callable(verify) and callable(runner), 'VENDOR_CHECK_REQUIRED')
    snapshot, protocol, username = _snapshot(account)
    source, digest = _engine(action, engine_dir)
    if protocol != 'ssh':
        check_lock_db(lock_db)
    _require(precheck(action, copy.deepcopy(snapshot)) is True, 'VENDOR_PRECHECK_FAILED')
    # Execute the very bytes checked above, not a pathname Bash could reopen
    # after replacement. -- keeps every validated account field positional.
    try:
        result = runner(
            ['/bin/bash', '--noprofile', '--norc', '-s', '--', username, protocol, reason],
            input=source, text=True, capture_output=True, timeout=125,
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'},
        )
    except (OSError, subprocess.SubprocessError):
        raise VendorAdapterError('VENDOR_EXECUTION_UNCONFIRMED') from None
    _require(type(getattr(result, 'returncode', None)) is int and result.returncode == 0,
             'VENDOR_EXECUTION_UNCONFIRMED')
    _require(verify(action, copy.deepcopy(snapshot)) is True, 'VENDOR_RESULT_UNCONFIRMED')
    return {'status': 'success', 'verified': True, 'action': action,
            'engineSha256': digest, 'snapshot': snapshot}
