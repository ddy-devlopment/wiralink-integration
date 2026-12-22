"""Pinned proxy attribution candidate; no writes or reloads in this module.

HAProxy supplies the connection source over PROXY v2 to loopback-only nginx.
nginx overwrites client-supplied forwarding headers before forwarding to Xray.
"""
import hashlib
import ipaddress
from pathlib import Path
import re

HAPROXY_SHA = '41d30687cb579f5b4f5b1cdba1dd130ce9bf9bc177729be4132c48e1102b0351'
NGINX_SHA = '673fffe13102335a79fec3747246090eaff3fa8bcdd91bbaddbf2f90f3337610'
PROXIES = ('/etc/haproxy/haproxy.cfg', '/etc/nginx/conf.d/xray.conf')
CA = '/etc/haproxy/wiralink-aop.crt'
CERT_LIST = '/etc/haproxy/wiralink-aop.list'
SOCKET = '/var/lib/haproxy/wiralink-aop/ws.sock'

# https://www.cloudflare.com/ips-v4/ and /ips-v6/ (2026-12-22). Same snapshot
# for both proxies and the old-connection guard. Never download ACLs at runtime.
EDGES = tuple(map(ipaddress.ip_network, '''
173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18
108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17
162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32
2a06:98c0::/29 2c0f:f248::/32
'''.split()))
SPECIAL = '''0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16
198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3 2001::/23
2001:db8::/32 2002::/16 3fff::/20'''.split()


def verify_pins(policy, filesystem=Path('/')):
    pins = policy['xrayLimiterProxyPins']
    expected = PROXIES + ((CA, CERT_LIST) if 'xrayAopSince' in policy else ())
    if not isinstance(pins, dict) or set(pins) != set(expected):
        raise ValueError('PROXY_PIN_SET_CHANGED')
    for name in expected:
        path = filesystem / name.lstrip('/')
        if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != pins[name]:
            raise ValueError('PROXY_PIN_CHANGED')


def cloudflare(haproxy, nginx, public_chain):
    """Extend only the reviewed PROXY v2 pair. No client key on the VPS."""
    from aop_certificate import validate
    ha, ng = haproxy.decode(), nginx.decode()
    domain = re.search(r'(?m)^\s*server_name (\S+);$', ng)[1].lower()
    hosts, fingerprint, issuer = validate(public_chain, domain)
    names = ' '.join(hosts)
    # HAProxy 2.4 otherwise prefers the default certificate's SAN over a
    # matching crt-list entry when the server certificate covers this name.
    listing = f'/etc/haproxy/hap.pem !*\n/etc/haproxy/hap.pem [verify optional ca-file {CA}] {names}\n'
    bind = 'bind *:443 ssl crt /etc/haproxy/hap.pem'
    grpc = 'use_backend grpc_backend if is_http2'
    listen = 'listen 127.0.0.1:1010 proxy_protocol so_keepalive=on reuseport;'
    if ha.count(bind) != 1 or ha.count(grpc) != 1 or ng.count(listen) != 1:
        raise ValueError('PROXY_SOURCE_LAYOUT_CHANGED')
    ha = ha.replace(bind, 'bind *:443 ssl crt-list ' + CERT_LIST)
    ha = ha.replace(grpc, grpc + f'''
    acl wl_edge src {' '.join(map(str, EDGES))}
    acl wl_sni ssl_fc_sni -i {names}
    acl wl_leaf ssl_c_der,sha2(256) -m bin {fingerprint}
    use_backend wl_aop if is_http wl_edge wl_sni {{ ssl_c_used }} {{ ssl_c_verify 0 }} wl_leaf''')
    # HTTP mode on the authenticated branch only: nginx 1.18's $http_* can
    # silently use the first of two headers. Check the complete request here.
    ha += '''
backend wl_aop
    mode http
    http-reuse never
    http-request deny unless { req.fhdr_cnt(host) eq 1 } { req.fhdr_cnt(cf-connecting-ip) eq 1 }
    http-request deny if { req.fhdr_cnt(cf-worker) gt 0 }
    http-request set-var(txn.wl_host) req.fhdr(host),lower,regsub(:443$,,)
    http-request deny unless { ssl_fc_sni,lower,strcmp(txn.wl_host) eq 0 }
    server verified unix@/wiralink-aop/ws.sock send-proxy-v2
'''
    ng = ng.replace(listen, listen + f'\n    listen unix:{SOCKET} proxy_protocol;\n    set_real_ip_from unix:;')
    ranges = ''.join(f'    {net} 1;\n' for net in EDGES)
    excluded = ''.join(f'    {net} 0;\n' for net in (*SPECIAL, *EDGES))
    allowed = ''.join(f'    {host} 1;\n' for host in hosts)
    maps = f'''geo $proxy_protocol_addr $wl_edge {{
    default 0;
{ranges}}}
geo $http_cf_connecting_ip $wl_public {{
    default 0;
    0.0.0.0/1 1; 128.0.0.0/1 1; 2000::/3 1;
{excluded}}}
map $server_addr $wl_verified {{ default 0; "unix:{SOCKET}" 1; }}
map $host $wl_host {{
    default 0;
{allowed}}}
map $http_cf_connecting_ip $wl_format {{
    default 0;
    "~^(?:0|[1-9][0-9]{{0,2}})(?:[.](?:0|[1-9][0-9]{{0,2}})){{3}}$" 1;
    ~^[23][a-fA-F0-9][a-fA-F0-9][a-fA-F0-9]:[a-fA-F0-9:]+$ 1;
}}
map $http_upgrade $wl_ws {{ default 0; websocket 1; }}
map "$wl_edge:$wl_verified:$proxy_protocol_server_port:$wl_host:$wl_ws:$wl_format:$wl_public" $wl_source {{
    default "";
    ~^0:0: $proxy_protocol_addr;
    "1:1:443:1:1:1:1" $http_cf_connecting_ip;
}}
'''
    for pattern in ('vless', 'vmess', '(trojan|trojan-ws)'):
        anchor = f'location ~ ^/{pattern}$ {{'
        if ng.count(anchor) != 1:
            raise ValueError('PROXY_WS_LAYOUT_CHANGED')
        head, rest = ng.split(anchor)
        body, end, tail = rest.partition('\n    }')
        if not end or body.count('$proxy_protocol_addr;') != 2:
            raise ValueError('PROXY_WS_HEADERS_CHANGED')
        ng = head + anchor + '''
        if ($wl_source = "") { return 403; }
        proxy_set_header CF-Connecting-IP "";''' + body.replace('$proxy_protocol_addr;', '$wl_source;') + end + tail
    # A non-WS Cloudflare connection must not inject edge addresses into the
    # same account's log through another Xray transport. Direct stays unchanged.
    ng, count = re.subn(r'(location ~ \^/(?:vless|vmess|trojan)-(?:hu\$|grpc|xhttp) \{)',
                        r'\1\n        if ($wl_edge) { return 403; }', ng)
    if count != 12:
        raise ValueError('PROXY_OTHER_TRANSPORT_LAYOUT_CHANGED')
    return {PROXIES[0]: ha.encode(), PROXIES[1]: (maps + ng).encode(), CA: issuer, CERT_LIST: listing.encode()}


def candidate(haproxy, nginx):
    if hashlib.sha256(haproxy).hexdigest() != HAPROXY_SHA or hashlib.sha256(nginx).hexdigest() != NGINX_SHA:
        raise ValueError('PROXY_SOURCE_BASELINE_CHANGED')
    return transform(haproxy, nginx)


def transform(haproxy, nginx):
    """Caller must establish its reviewed baseline before applying this transform."""
    haproxy, nginx = haproxy.decode(), nginx.decode()
    for service, port in [('ws', 1010), ('grpc', 1013)]:
        before = f'server {service}_server 127.0.0.1:{port} check'
        if haproxy.count(before) != 1:
            raise ValueError('PROXY_SOURCE_LAYOUT_CHANGED')
        haproxy = haproxy.replace(before, before + ' send-proxy-v2')
        before = f'listen 127.0.0.1:{port} '
        if nginx.count(before) != 1:
            raise ValueError('PROXY_SOURCE_LAYOUT_CHANGED')
        nginx = nginx.replace(before, before + 'proxy_protocol ')
    # Never append an untrusted incoming XFF chain. Xray sees only the source
    # attested by our directly connected HAProxy, not a customer's header.
    nginx = nginx.replace('X-Real-IP $http_x_forwarded_for;', 'X-Real-IP $proxy_protocol_addr;')
    nginx = nginx.replace('X-Forwarded-For $http_x_forwarded_for;', 'X-Forwarded-For $proxy_protocol_addr;')
    if '$http_x_forwarded_for' in nginx:
        raise ValueError('PROXY_SOURCE_HEADER_UNREVIEWED')
    return haproxy.encode(), nginx.encode()
