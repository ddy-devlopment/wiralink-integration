"""Reviewed fresh-vendor layout, independent of the target's generated identity."""
import hashlib
import ipaddress
import json
import re
import uuid
from zoneinfo import ZoneInfo

import xray_proxy_source
import vendor_maintenance_scheduler as maintenance

XRAY_LAYOUT_SHA256 = '9c77e67a70f03371448f648aaba60a83b066cc3d097092d1abd68bbade08ec16'
NGINX_LAYOUT_SHA256 = '415cc66fc83ef0f1b3d1e76211da9cec848251df77a1c4ceb86bac5b62cea7cc'
ANCHORS = ('vless', 'vmess', 'trojanws', 'ssws', 'vlessgrpc', 'vmessgrpc',
           'trojangrpc', 'ssgrpc', 'vlesshttpupgrade', 'vmesshttpupgrade',
           'trojanhttpupgrade', 'sshttpupgrade', 'vlessxhttp', 'vmesxhttp',
           'trojanxhttp', 'ssxhttp')


def require(ok, code):
    if not ok:
        raise ValueError('FRESH_VENDOR_' + code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def unique(pairs):
    value = {}
    for name, item in pairs:
        require(name not in value, 'DUPLICATE_KEY')
        value[name] = item
    return value


def xray_layout(raw):
    text = raw.decode()
    comments = [line.strip() for line in text.splitlines() if line.lstrip().startswith('#')]
    require(sorted(comments) == sorted('#' + n for n in ANCHORS), 'XRAY_NOT_FRESH')
    value = json.loads('\n'.join(line for line in text.splitlines()
                                if not line.lstrip().startswith(('#', '//'))), object_pairs_hook=unique)
    for inbound in value['inbounds']:
        if inbound['protocol'] not in ('vmess', 'vless', 'trojan', 'shadowsocks'):
            continue
        clients = inbound['settings']['clients']
        require(len(clients) == 1, 'EXISTING_ACCOUNTS')
        client = clients[0]
        key = 'id' if inbound['protocol'] in ('vmess', 'vless') else 'password'
        expected = {'id', 'alterId'} if inbound['protocol'] == 'vmess' else (
            {'method', 'password'} if inbound['protocol'] == 'shadowsocks' else {key})
        require(set(client) == expected and isinstance(client[key], str) and 1 <= len(client[key]) <= 256,
                'BOOTSTRAP_CLIENT_INVALID')
        client[key] = '<target-generated>'
    return sha(canonical(value))


def nginx_layout(raw):
    text = raw.decode()
    names = re.findall(r'(?m)^(\s*server_name )([^;\s]+);$', text)
    require(len(names) == 3 and len({n[1] for n in names}) == 1, 'DOMAIN_LAYOUT_CHANGED')
    domain = names[0][1]
    require(re.fullmatch(r'(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?', domain)
            and '..' not in domain, 'DOMAIN_INVALID')
    normalized = re.sub(r'(?m)^(\s*server_name )[^;\s]+;$', r'\1target.invalid;', text)
    return sha(normalized.encode())


def proxy_candidate(haproxy, nginx):
    require(nginx_layout(nginx) == NGINX_LAYOUT_SHA256, 'PROXY_LAYOUT_CHANGED')
    domain = re.search(rb'(?m)^\s*server_name ([^;\s]+);$', nginx)[1]
    header = b'# CFG LOADBALANCER NEWBIE STORE [ REVISED & SECURED & '
    normalized = haproxy.replace(header + domain + b' ]\n', header + b'xxx ]\n', 1)
    require(sha(normalized) == xray_proxy_source.HAPROXY_SHA, 'PROXY_LAYOUT_CHANGED')
    # Same reviewed transform as the lab. Only server_name varies per target.
    return xray_proxy_source.transform(haproxy, nginx)


def validate_config(raw, hybrid=False):
    if hybrid:
        from hybrid_accounts import split_config
        raw, _ = split_config(raw)
    require(xray_layout(raw) == XRAY_LAYOUT_SHA256, 'XRAY_LAYOUT_CHANGED')


def settings(value):
    require(isinstance(value, dict) and set(value) - {'hybrid', 'aopPublicChain'} == {'host', 'nodeId', 'backupRecipient', 'panelSshPublicKey'}
            and type(value.get('hybrid', False)) is bool,
            'SETTINGS_FIELDS_INVALID')
    if 'aopPublicChain' in value:
        chain = value['aopPublicChain']
        require(isinstance(chain, str) and len(chain) <= 16384 and re.fullmatch(
            r'(?:-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n){2}', chain), 'AOP_PUBLIC_REQUIRED')
    require(str(ipaddress.IPv4Address(value['host'])) == value['host']
            and ipaddress.IPv4Address(value['host']).is_global, 'HOST_INVALID')
    require(str(uuid.UUID(value['nodeId'])) == value['nodeId'], 'NODE_ID_INVALID')
    import base64
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey, X25519PrivateKey
    recipient = base64.b64decode(value['backupRecipient'], validate=True)
    require(len(recipient) == 32, 'RECIPIENT_INVALID')
    X25519PrivateKey.generate().exchange(X25519PublicKey.from_public_bytes(recipient))
    public = value['panelSshPublicKey']
    require(isinstance(public, str) and '\n' not in public and '\r' not in public
            and public.startswith('ssh-ed25519 ') and len(public) < 1024, 'PANEL_KEY_INVALID')
    key = serialization.load_ssh_public_key(public.encode())
    require(isinstance(key, Ed25519PublicKey), 'PANEL_KEY_INVALID')
    result = dict(value)
    result['panelSshPublicKey'] = key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    return result


def cron_candidate(raw):
    return maintenance.suspended_cron(raw, fresh_install=True)


def logger_offset():
    """The reviewed vendor uses fixed WIB wall-clock expiry/logging, without DST."""
    import datetime as dt
    import subprocess
    zone = subprocess.check_output(['timedatectl', 'show', '--property=Timezone', '--value'], text=True, timeout=15).strip()
    require(zone in ('Asia/Jakarta', 'Asia/Pontianak', 'Asia/Bangkok', 'Asia/Ho_Chi_Minh', 'Etc/GMT-7'), 'TIMEZONE_UNSUPPORTED')
    value = ZoneInfo(zone)
    for month in (1, 7):
        require(dt.datetime(2026, month, 1, tzinfo=value).utcoffset() == dt.timedelta(hours=7), 'TIMEZONE_UNSUPPORTED')
    return 420
