"""Build a candidate in memory. Do not copy the archived Xray configuration.

The caller supplies the target's config and the authenticated selected snapshot.
Only parsed client fields are reused: raw archive lines are never inserted.
"""
import json
import re
import subprocess

from recovery_guard import fields, validate_snapshot


def tagged_baseline(current, account):
    """Give untagged vendor listeners stable API names before admitting any user."""
    def parse(text):
        return json.loads('\n'.join(line for line in text.splitlines() if not line.lstrip().startswith(('#', '//'))))
    original = parse(current)
    probe = parse(build_candidate(current, account, account['expiry']))
    pending = {}
    for i, inbound in enumerate(probe['inbounds']):
        if inbound.get('protocol') != 'vmess' or 'tag' in inbound:
            continue
        if any(c.get('email') == account['username'] for c in inbound['settings']['clients']):
            pending[i] = 'wiralink-vmess-'+str(i)
    if not pending:
        return current
    # Only the vendor's initial anonymous bootstrap clients may be present.
    for inbound in original['inbounds']:
        clients = inbound.get('settings', {}).get('clients', [])
        if len(clients) > 1 or any('email' in c for c in clients):
            raise ValueError('REPLACEMENT_NAMESPACE_OCCUPIED')
    for i, tag in pending.items():
        if tag in json.dumps(original) or len(original['inbounds'][i]['settings']['clients']) != 1:
            raise ValueError('REPLACEMENT_INBOUND_MISMATCH')
        original['inbounds'][i]['tag'] = tag
    indices = iter(i for i, inbound in enumerate(original['inbounds']) if inbound.get('protocol') == 'vmess')
    def insert(match):
        tag = pending.get(next(indices, None))
        return (('"tag": "'+tag+'", ') if tag else '') + match.group()
    tagged = re.sub(r'"protocol"\s*:\s*"vmess"', insert, current)
    if parse(tagged) != original:
        raise ValueError('REPLACEMENT_INBOUND_MISMATCH')
    return tagged


def verify_loaded_users(candidate, account, *, before_activation=False, executable='/usr/local/bin/xray', api='127.0.0.1:10000'):
    """Require runtime vacancy before staging and exact identity after activation."""
    protocol, name, key = validate_snapshot(account)
    config = json.loads('\n'.join(line for line in candidate.splitlines() if not line.lstrip().startswith(('#', '//'))))
    tags = [inbound.get('tag') for inbound in config['inbounds'] if inbound.get('protocol') == protocol
            and any(c.get('id') == key and c.get('email') == name for c in inbound['settings']['clients'])]
    if protocol != 'vmess' or len(tags) != len(account['blocks']) or len(set(tags)) != len(tags):
        raise ValueError('REPLACEMENT_RUNTIME_UNCONFIRMED')
    for tag in tags:
        if not isinstance(tag,str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,128}',tag):
            raise ValueError('REPLACEMENT_RUNTIME_UNCONFIRMED')
        result = subprocess.run([executable,'api','inbounduser','--server='+api,'-tag='+tag] + ([] if before_activation else ['-email='+name]),
                                capture_output=True,timeout=10)
        users = json.loads(result.stdout).get('users') if result.returncode == 0 else None
        if before_activation:
            if not isinstance(users,list) or not users or any(not isinstance(u,dict) or not isinstance(u.get('account'),dict)
                    or not u['account'].get('id') or u['account']['id'] == key or u.get('email') == name for u in users):
                raise ValueError('REPLACEMENT_RUNTIME_VACANCY_UNCONFIRMED')
        elif (not isinstance(users,list) or len(users) != 1 or users[0].get('email') != name
                or users[0].get('account',{}).get('id') != key):
            raise ValueError('REPLACEMENT_RUNTIME_UNCONFIRMED')


def build_candidate(current, account, provider_expiry):
    protocol, username, credential = validate_snapshot(account)
    if protocol != 'vmess' or account.get('access') not in ('active', 'resume') or account.get('expiry') != provider_expiry:
        raise ValueError('REPLACEMENT_SNAPSHOT_MISMATCH')
    def parse(text):
        return json.loads('\n'.join(line for line in text.splitlines() if not line.lstrip().startswith(('#', '//'))))
    before = parse(current)
    lines = current.splitlines(keepends=True)
    markers = {('###', username), ('#!', username), ('#&', username), ('#ssh#', username)}
    if any(tuple(line.split()[:2]) in markers for line in lines):
        raise ValueError('REPLACEMENT_NAMESPACE_OCCUPIED')
    for inbound in before['inbounds']:
        for existing in inbound.get('settings', {}).get('clients', []):
            if existing.get('email') == username or credential in (existing.get('id'), existing.get('password')):
                raise ValueError('REPLACEMENT_NAMESPACE_OCCUPIED')
    for block in account['blocks']:
        client = fields(block['entry'])
        if (set(client) - {'email','id','alterId','level'} or type(client.get('level',0)) is not int or
                type(client.get('alterId',0)) is not int or client.get('alterId',0) != 0 or
                block['marker'].split() != ['###',username,provider_expiry]):
            raise ValueError('REPLACEMENT_SNAPSHOT_MISMATCH')
        level = before.get('policy', {}).get('levels', {}).get(str(client.get('level',0)), {})
        if not isinstance(before.get('stats'),dict) or not all(level.get(k) is True for k in ('statsUserUplink','statsUserDownlink')):
            raise ValueError('REPLACEMENT_STATS_DISABLED')
        hits = [i for i,line in enumerate(lines) if line.strip() == block['anchor']]
        if len(hits) != 1 or block['anchor'] not in {'#vmess', '#vmessgrpc', '#vmesshttpupgrade', '#vmesxhttp'}:
            raise ValueError('REPLACEMENT_INBOUND_MISMATCH')
        # Vendor lock/unlock consumes the one-line entry with a literal-space
        # delimiter. Rebuild reviewed fields in vendor order (never paste raw text).
        ordered = {k: client[k] for k in ('id', 'alterId', 'level', 'email') if k in client}
        fragment = json.dumps(ordered, separators=(',',': '))
        i = hits[0]+1
        lines[i:i] = [f'### {username} {provider_expiry}\n', '},'+fragment[:-1]+'\n']
    candidate = ''.join(lines)
    after = parse(candidate)
    # Strip exactly the new clients; every other parsed field must be unchanged.
    count = 0
    for inbound in after['inbounds']:
        clients = inbound.get('settings',{}).get('clients',[])
        matches = [c for c in clients if c.get('email') == username]
        if matches:
            if len(matches) != 1 or inbound.get('protocol') != 'vmess':
                raise ValueError('REPLACEMENT_INBOUND_MISMATCH')
            clients.remove(matches[0]); count += 1
    if count != len(account['blocks']) or before != after:
        raise ValueError('REPLACEMENT_INBOUND_MISMATCH')
    return candidate
