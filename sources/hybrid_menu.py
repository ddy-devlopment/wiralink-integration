"""Run the installed Newbie UI. Only the write between its prompts and result is serialized."""
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import bridge
import fresh_release as fs
import hybrid_accounts as vendor
import hybrid_jobs as jobs
from hybrid_accounts import ROOT, check
from hybrid_install import SAVED, COMMANDS, MENU_COMMANDS

ENV = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/root',
       'TERM': os.environ.get('TERM') or 'xterm', 'LC_ALL': 'C.UTF-8'}
HELPER = f'/usr/bin/python3 -B {ROOT}/hybrid_menu.py --apply'
MENU_337_SHA256 = 'f8d4735e5a15446a41f067f102384598a1f8422f2dd382eea1d148d1230c4eac'
PACKED = {
    'm-ssh': '1e58d2f3b076f683d8e02d903ab76ee106831b1e6e6a478be9c2dbbd2e1dd034',
    'renew-ssh': 'a3f85308868cbedb4e8ecbee7bbb151732e8618550d31eaa940a817d04aac685',
    'ganti-ip-ssh': 'c5a85fb2eb226986cc179ea02d7314e34ef0d757a10b53b7f6312cb6f0f7d938',
    'delexp': '5aa0d84c0d845ecba445f70c0cd9698df84c17f1c3db766ca9983696c6ae6627',
    'limitssh-ip': 'c03cc98854b78ba9c7d94a22c1c2e677f047f639f6476db4747a5f2b7290a8ce',
}
LOCAL_TOOLS = {
    'main_menu': 'cb2e23f0492e0ccb6bd72edfb227136843ed344fb1eabfa1fc384cf984b56375',
    'clearlog': '72f3372206af9605fafff8ce81dcad4e32e917077adcdfac66035e723f3ccbb6',
}


def original(name):
    path = SAVED / name
    raw = fs.read(path)
    pins = json.loads(fs.read(ROOT / 'vendor-manifest.json'))
    check(fs.digest(raw) == pins[str(path)], 'MENU_CHANGED')
    if name in PACKED:
        # The pinned executables start Bash with a literal script. Stop at
        # the first clear, before any prompt/write. Never store the body on disk.
        fd = os.memfd_create('newbie')
        try:
            os.write(fd, raw)
            env = {**ENV, 'BASH_FUNC_clear%%': '() { builtin printf "%s" "$BASH_EXECUTION_STRING"; exit 0; }'}
            raw = subprocess.check_output([f'/proc/self/fd/{fd}'], pass_fds=(fd,), env=env,
                                          stdin=subprocess.DEVNULL, timeout=10)
        finally:
            os.close(fd)
        check(fs.digest(raw) == PACKED[name], 'MENU_CHANGED')
    return raw


def number(text):
    check(re.fullmatch('[0-9]{1,10}', text), 'INPUT')
    return int(text)


def account(action, proto, values, policy, now):
    name, secret, days, ip, quota, minutes = values
    check(vendor.NAME.fullmatch(name), 'USERNAME')
    rows, locked, blocked = vendor.config_rows(policy)
    if action in ('create', 'trial'):
        duration = number(minutes) if action == 'trial' else 0
        check(action != 'trial' or duration > 0, 'INPUT')
        result = vendor.create(name, proto, secret, number(days), number(ip), number(quota or '0'),
                               duration, blocked, now)
    else:
        check(name in rows and rows[name][0] == proto, 'NOT_VENDOR')
        if action == 'details':
            _, ip_file, limit, _ = vendor.paths(proto, name)
            ip = str(vendor.number(ip_file)) if ip_file.exists() else '-'
            quota = str(vendor.number(limit) // 2**30) if proto != 'ssh' and limit.exists() else '-'
            return rows[name][1], rows[name][2], ip, quota
        result = vendor.change(action, name, rows[name], name in locked, now, days=number(days),
                               ip=number(ip) if ip else None, quota=number(quota or '0') if proto != 'ssh' else None)
    after, held, _ = vendor.config_rows(policy)
    check(after.get(name) == result and (name in held) == (action == 'lock' or name in locked and
          action not in ('unlock', 'delete')), 'UNCONFIRMED')
    return (result or rows[name])[1:]


def exceeded(policy, rows, locked, now):
    limits = {n: vendor.number(vendor.paths('ssh', n)[1]) for n, r in rows.items() if r[0] == 'ssh' and n not in locked}
    names = {n for n, limit in limits.items() if limit}
    counts = jobs.sources(policy, names, True, now) if names else {}
    return {n: (limits[n], count) for n, count in counts.items() if count > limits[n]}


def apply(action, proto='ssh'):
    # Read the entire pipe before acquiring the lock. No credentials in argv or
    # exported environment, and no shell evaluation of the returned values.
    values = sys.stdin.read(4097).splitlines() if action not in ('restart', 'expired', 'multi') else []
    with bridge.mutation_lock():
        policy = vendor.runtime()
        now = dt.datetime.now(dt.timezone.utc)
        if action == 'restart':
            services = ['haproxy', 'nginx', 'xray', 'dropbear', 'ws']
            # The Newbie UDP Custom executable inserts an INPUT rule and
            # rewrites PREROUTING every time it starts, even on a plain restart.
            for unit in ('openvpn-server@server-tcp', 'openvpn-server@server-udp', 'badvpn1', 'badvpn2',
                         'badvpn3', 'slowdns'):
                if subprocess.run(['systemctl', 'is-active', '--quiet', unit], timeout=5).returncode == 0:
                    services.append(unit)
            jobs.checkpoint()
            bridge.run(['systemctl', 'restart', *services])
            check(bridge.service_ok() and all(bridge.run(['systemctl', 'is-active', s]).strip() == 'active'
                                              for s in services), 'SERVICE')
        elif action in ('expired', 'multi', 'lock-exceeded'):
            rows, locked, _ = vendor.config_rows(policy)
            if action == 'expired':
                for name in vendor.expired(rows, set(), now):
                    if rows[name][0] == 'ssh':
                        vendor.change('delete', name, rows[name], name in locked, now)
                        print(name, rows[name][1])
            else:
                for name, (limit, count) in exceeded(policy, rows, locked, now).items():
                    if action == 'multi':
                        print(name, limit, count)
                    elif name in values:
                        vendor.change('lock', name, rows[name], False, now)
        else:
            print(*account(action, proto, values, policy, now), sep='\t')


def commit(action, user='user', *, days='0', ip='', quota='', minutes='0', password=''):
    fields = ' '.join('"' + v + '"' for v in ('$' + user, password, days, ip, quota, minutes))
    return (f'wl=$(printf "%s\\n" {fields} | {HELPER} {action} "${{MODE:-ssh}}") || wl_back\n'
            'IFS=$\'\\t\' builtin read -r exp uuid wl_ip wl_quota <<< "$wl"\n'
            'expe=$(date -d "$exp" +"%d %b, %Y"); exp4=$exp; Expiration_Display=${expe/,/}\n')


def script(name, raw):
    """Line ranges are from the original, group-pinned Newbie scripts only."""
    lines = raw.decode().splitlines(keepends=True)

    def part(first, last=None):
        return ''.join(lines[first-1:last]) + '\n'

    back = 'm-xray' if name.endswith('-xray') else 'm-ssh'
    if name == 'reset':
        back = 'm-ftr'
    head = ('wl_back() { read -rp "Tekan Enter untuk kembali ke menu..." || exit 1; exec /usr/bin/' + back + '; }\n')
    # Keep original menus, option numbers and normal destinations. Only intercept
    # branches that replace pinned files, jobs, or install a second account writer.
    if name == 'm-ssh':
        return part(1)
    if name in ('menu', 'm-xray', 'm-bot', 'm-ftr', 'm-bkp'):
        if name == 'menu':
            offset = 38 if fs.digest(raw) == MENU_337_SHA256 else 0
            lines[447 + offset] = '6) clear; ' + HELPER.replace(' --apply', '') + ' main_menu; break ;;\n'
            blocked = {450 + offset: 'Update Script akan menimpa integrasi. Gunakan upgrade WiraLink.',
                       454 + offset: 'Pemasang eksternal dapat mengganti layanan VPS.'}
        elif name == 'm-xray':
            blocked = {577: 'OneRing mengganti binary Xray dan penghitung kuota.'}
        elif name == 'm-bot':
            blocked = {i: 'Bot dan API lama dapat menulis akun di luar Hybrid.' for i in (246, 247, 250, 251, 252, 253, 254)}
        elif name == 'm-ftr':
            blocked = {i: 'Tindakan ini mengganti konfigurasi atau layanan yang dipakai Hybrid.'
                       for i in (329, 330, 334, 336, 337, 338)}
            lines[327] = '6) clear; /usr/bin/xp && echo "Pemeriksaan akun kedaluwarsa selesai."; wl_back ;;\n'
            lines[339] = '18) clear; ' + HELPER.replace(' --apply', '') + ' clearlog; wl_back ;;\n'
        else:
            blocked = {209: 'Restore massal menimpa akun dan jadwal Hybrid.', 210: 'Restore massal menimpa akun dan jadwal Hybrid.'}
        for i, message in blocked.items():
            lines[i-1] = lines[i-1].split(')', 1)[0] + f') echo "{message}"; wl_back ;;\n'
        return head.replace('/usr/bin/' + back, '/usr/bin/' + name) + part(1)
    if name == 'main_menu':
        return part(1, 289) + part(293)  # keep the SSH known_hosts file
    if name == 'clearlog':
        return part(1).replace('== *auth.log', '== *auth.log || "$log" == /var/log/xray/access.log || -L "$log"')
    if name == 'reset':
        return head + part(1, 168) + part(197, 199) + HELPER + ' restart || wl_back\n' + part(201)
    if name == 'ceklim':
        return (part(1, 127) + part(132, 132) + part(140)).replace('|| echo "2"', '|| echo "-"')
    if name == 'cek-xray':
        return (part(1, 132) + part(177)).replace('${iplimit:-2}', '${iplimit:--}').replace(
            '|| echo 0)', '|| echo -)').replace('local -i bytes=$1;', '[[ $1 == - ]] && { echo -; return; }; local -i bytes=$1;')
    if name == 'limitssh-ip':
        return (head + part(1, 129) + part(188, 188) + part(192, 197) + f'wl=$({HELPER} multi) || wl_back\n'
                'while read -r user limitip cekcek; do [[ -n $user ]] || continue\n' + part(203, 204) +
                'done <<< "$wl"\n' + part(208, 219) + 'printf "%s\\n" "${exceeded_users[@]}" | ' +
                HELPER + ' lock-exceeded || wl_back\n' + part(238))
    if name == 'delexp':
        return (head + part(1, 126) + f'wl=$({HELPER} expired) || wl_back\n'
                'while read -r username exp; do [[ -n $username ]] || continue\n'
                'tgl=$(date -d "$exp" +%d); bulantahun=$(date -d "$exp" +"%b %Y")\n' + part(154, 154) +
                'done <<< "$wl"\n' + part(164))
    if name == 'user-ssh':
        return (head + part(1, 178) + commit('details') + 'Login=$user; Pass=$uuid; Quota=0; iplimit=$wl_ip\n' +
                part(185, 192) + part(234, 261) + part(263, 287) + 'Sc_Credit\n')
    if name == 'check-xray':
        return (head + part(1, 161) + part(163, 181) + '[[ $choice =~ ^[0-9]+$ ]] || choice=0\n' +
                part(182, 211) + commit('details') + 'iplimit=$wl_ip; Quota=$wl_quota\n' + part(226, 315) +
                part(373, 413) + part(415))
    if name == 'add-ssh':
        return (head + part(1, 261) + part(273, 276) + commit('create', 'Login', password='$Pass', days='$masaaktif', ip='$iplimit') +
                part(385, 429) + part(431))
    if name == 'trial-ssh':
        return (head + part(1, 151) + part(158, 167) + part(175, 178) + part(192, 197) +
                commit('trial', 'Login', password='$Pass', days='1', ip='$iplimit', minutes='$pup') + part(274, 314) + part(316))
    if name == 'del-ssh':
        return head + part(1, 141) + commit('delete') + part(157, 159)
    if name in ('lock', 'unlock'):
        cut = 239 if name == 'lock' else 240
        return head + part(1, cut-1) + commit(name, 'User') + part(cut+1)
    if name == 'renew-ssh':
        return head + part(1, 155) + commit('renew', 'User', days='$Days') + part(189, 202)
    if name == 'ganti-ip-ssh':
        return (head + part(1, 160) + 'current_iplimit=$(cat "$limit_file" 2>/dev/null || echo -)\n' +
                part(164, 191) + commit('ip', ip='$new_iplimit') + part(193, 207))
    # Sc_Credit normally restarts Xray a second time, even on invalid input.
    lines = ['' if l.strip().startswith('systemctl restart xray') else l for l in lines]
    if name == 'add-xray':
        return (head + part(1, 182) + part(201, 203) + 'Quota=${Quota:-0}\n' +
                commit('create', days='$masaaktif', ip='$iplimit', quota='$Quota') +
                part(252, 327) + part(355, 371) + part(448))
    if name == 'trial-xray':
        return (head + part(12, 169) + part(178, 180) +
                commit('trial', days='1', ip='$iplimit', quota='$Quota', minutes='$waktu_ekspirasi_menit') +
                part(224, 295) + part(321, 337) + part(398))
    if name == 'renew-xray':
        return (head + part(1, 196) + part(208, 211) + 'Quota=${Quota:-0}; [[ -n $iplim ]] || wl_back\n' +
                commit('renew', days='$masaaktif', ip='$iplim', quota='$Quota') + part(260, 268))
    if name == 'del-xray':
        return head + part(1, 198) + commit('delete') + part(238, 245)
    if name in ('lock-xray', 'unlock-xray'):
        start = 231 if name == 'lock-xray' else 234
        return head + part(1, 196) + commit(name.split('-')[0]) + part(start, start+7)
    if name in ('change-ip-xray', 'change-quota-xray'):
        prompt = head + part(1, 190) + '[[ $user =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{2,31}$ ]] || wl_back\n' + part(199, 200)
        if name == 'change-ip-xray':
            return prompt + part(202, 229) + commit('ip', ip='$new_iplimit') + part(233)
        return prompt + part(202, 230) + commit('quota', quota='$new_quota') + part(235)
    raise ValueError('HYBRID_COMMAND')


def main(name, args):
    os.umask(0o077)
    check(os.geteuid() == 0, 'DISABLED')
    if name == '--apply':
        return apply(*args)
    if name in LOCAL_TOOLS:
        raw = fs.read(Path('/usr/bin') / name)
        check(fs.digest(raw) == LOCAL_TOOLS[name], 'MENU_CHANGED')
    else:
        check(name in COMMANDS + MENU_COMMANDS, 'COMMAND')
        raw = original(name)
    if name in ('restore', 'restorepot', 'recovery-xray', 'recover', 'trial3', 'limitssh-on-off', 'limit-on-off', 'apisellvpn'):
        if name in ('restore', 'restorepot'):
            back, reason = 'm-bkp', 'Restore massal menimpa akun dan jadwal Hybrid.'
        elif name in ('limitssh-on-off', 'limit-on-off'):
            back, reason = ('m-ssh' if name.startswith('limitssh') else 'm-ftr'), 'Batas IP dan kuota sudah dijalankan oleh Hybrid.'
        else:
            back, reason = ('m-xray' if name.endswith('xray') else 'm-ssh'), 'Tindakan ini menulis akun di luar Hybrid.'
        print(reason, flush=True)
        if sys.stdin.isatty():
            input('Tekan Enter untuk kembali ke menu...')
            os.execve('/usr/bin/' + back, [back], ENV)
        return
    source = script(name, raw)
    # EOF on a disconnected terminal must not loop or submit a partial form.
    source = re.sub(r'(?m)^([ \t]*read -[^\n]+)$', r'\1 || exit 0', source)
    source = re.sub(r'(?m)^([ \t]*)(?:clear; )?(m-ssh|m-xray|m-ftr|m-bkp|menu)(?:; break \|\| exit[ 01]*)?[ \t]*$',
                    r'\1exec /usr/bin/\2', source)
    # Transfer control instead of accumulating a parent shell on each return.
    if name in ('menu', 'm-ssh', 'm-xray', 'm-ftr', 'm-bot', 'm-bkp'):
        source = re.sub(r'\bclear\s*;\s*(menu|m-ssh|m-xray|m-ftr|m-bkp|m-bot)\s*; break',
                        r'clear; exec /usr/bin/\1; break', source)
        source = re.sub(r'(?m)^([ \t]*)(' + '|'.join(COMMANDS + MENU_COMMANDS) + r')(?= |$)',
                        r'\1exec /usr/bin/\2', source)
    os.execve('/bin/bash', ['bash', '--noprofile', '--norc', '-c', source, '/usr/bin/' + name, *args], ENV)


if __name__ == '__main__':
    try:
        main(sys.argv[1], sys.argv[2:])
    except (KeyboardInterrupt, EOFError):
        raise SystemExit(1)
    except Exception as error:
        code = str(error) if re.fullmatch(r'HYBRID_[A-Z_]+', str(error)) else 'HYBRID_UNCONFIRMED'
        reason = {'HYBRID_NOT_VENDOR': 'Akun tidak ditemukan di akun manual. Akun panel dikelola lewat panel.',
                  'HYBRID_USERNAME': 'Gunakan 3–32 karakter: huruf, angka, _, titik atau tanda hubung. Awali dengan huruf, angka atau _.',
                  'HYBRID_NAME_RESERVED': 'Username sudah terpakai.', 'HYBRID_INPUT': 'Periksa angka yang dimasukkan.'}
        print(reason.get(code, 'Periksa status akun atau layanan sebelum mencoba lagi.'), code, file=sys.stderr)
        raise SystemExit(1)
