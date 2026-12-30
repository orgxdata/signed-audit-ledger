"""Offline v2 protocol and public-only verifier. No storage or adapter imports."""
import base64
import hashlib
import json
import re
import time
import uuid
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ZERO = '0' * 64
ROLES = {'actor', 'approver', 'recorder', 'witness'}
HEX = re.compile(r'^[0-9a-f]{64}$')
ADAPTER = re.compile(r'^[a-z][a-z0-9_-]{0,63}$')


def require(ok, message):
    if not ok: raise ValueError(message)


def shape(obj, fields):
    require(type(obj) is dict and set(obj) == set(fields.split()), 'Invalid object fields')


def canonical(obj):
    def check(x):
        if x is None or type(x) in (bool, str): return
        if type(x) is int:
            require(-(2**53-1) <= x <= 2**53-1, 'Integer outside interoperable range')
            return
        if type(x) is list:
            for v in x: check(v)
            return
        if type(x) is dict:
            require(all(type(k) is str for k in x), 'JSON keys must be strings')
            for v in x.values(): check(v)
            return
        raise ValueError('Only strict JSON without floats is supported')
    check(obj)
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()


def loads(raw):
    def pairs(items):
        out = {}
        for k,v in items:
            require(k not in out, 'Duplicate JSON key')
            out[k] = v
        return out
    try:
        out = json.loads(raw, object_pairs_hook=pairs)
        canonical(out)
        return out
    except (TypeError, UnicodeError, RecursionError) as e:
        raise ValueError('Invalid JSON') from e


def sha(raw): return hashlib.sha256(raw).hexdigest()
def digest(obj): return sha(canonical(obj))
def new_key(): return Ed25519PrivateKey.generate()
def public_key(key):
    return base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def sign(key, role, key_id, body):
    require(role in ROLES, 'Unknown signing role')
    payload = {'v': 2, 'role': role, 'key_id': key_id, 'body': body}
    signature = key.sign(b'OIS-CAL:envelope:v2\0' + canonical(payload))
    return {**payload, 'signature': base64.b64encode(signature).decode()}


def verify_signature(envelope, trust, role):
    shape(envelope, 'v role key_id body signature')
    require(envelope['v'] == 2 and envelope['role'] == role, 'Wrong envelope version or role')
    entry = trust['keys'].get(envelope['key_id'])
    require(entry is not None and entry['role'] == role, 'Signing key is not trusted for role')
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(entry['public'], validate=True))
        payload = {k: envelope[k] for k in ('v', 'role', 'key_id', 'body')}
        key.verify(base64.b64decode(envelope['signature'], validate=True), b'OIS-CAL:envelope:v2\0' + canonical(payload))
    except (InvalidSignature, ValueError, TypeError) as e:
        raise ValueError('Invalid signature') from e
    return envelope['body']


def validate_trust(trust):
    shape(trust, 'v ledger_id tenant keys policy')
    require(trust['v'] == 2, 'Unsupported trust version')
    for name in ('ledger_id', 'tenant'):
        require(type(trust[name]) is str and 0 < len(trust[name]) <= 200, 'Invalid trust identity')
    require(type(trust['keys']) is dict and trust['keys'], 'Empty trusted keys')
    seen, roles = set(), []
    for kid, entry in trust['keys'].items():
        require(type(kid) is str and 0 < len(kid) <= 100, 'Invalid key ID')
        shape(entry, 'role public')
        require(entry['role'] in ROLES, 'Unknown role')
        try: raw = base64.b64decode(entry['public'], validate=True)
        except (ValueError, TypeError) as e: raise ValueError('Invalid public key') from e
        require(len(raw) == 32 and raw not in seen, 'Keys must be distinct across identities and roles')
        seen.add(raw)
        roles.append(entry['role'])
    require(set(roles) == ROLES, 'All four roles required')
    policy = trust['policy']
    shape(policy, 'id approver_quorum max_ttl scopes')
    require(type(policy['id']) is str and policy['id'], 'Missing policy ID')
    require(type(policy['approver_quorum']) is int and 1 <= policy['approver_quorum'] <= roles.count('approver'), 'Invalid approver quorum')
    require(type(policy['max_ttl']) is int and 1 <= policy['max_ttl'] <= 86400, 'Invalid maximum TTL')
    require(type(policy['scopes']) is list and policy['scopes'], 'Missing protected scopes')
    for scope in policy['scopes']:
        shape(scope, 'adapter prefix')
        require(all(type(scope[k]) is str and scope[k] for k in scope), 'Invalid scope')
        require(ADAPTER.fullmatch(scope['adapter']), 'Invalid adapter identifier')
        require(scope['prefix'].endswith('/'), 'Scope prefix must end in slash')
    canonical(trust)
    return trust


def request_body(trust, actor, adapter, artifact, before, after, now=None, ttl=300):
    now = int(time.time()) if now is None else now
    return {'v': 2, 'ledger_id': trust['ledger_id'], 'tenant': trust['tenant'],
            'policy': digest(trust['policy']), 'request_id': str(uuid.uuid4()),
            'actor': actor, 'adapter': adapter, 'artifact': artifact,
            'operation': 'delete' if after is None else ('create' if before is None else 'replace'),
            'before': before, 'after': after, 'issued': now, 'expires': now + ttl}


def validate_request(request, trust, now):
    b = verify_signature(request, trust, 'actor')
    shape(b, 'v ledger_id tenant policy request_id actor adapter artifact operation before after issued expires')
    require(b['v'] == 2 and b['ledger_id'] == trust['ledger_id'] and b['tenant'] == trust['tenant'], 'Request namespace mismatch')
    require(b['policy'] == digest(trust['policy']), 'Policy mismatch')
    require(b['actor'] == request['key_id'], 'Actor identity mismatch')
    require(type(b['request_id']) is str and re.fullmatch(r'[A-Za-z0-9_-]{8,100}', b['request_id']), 'Invalid request ID')
    require(type(b['issued']) is int and type(b['expires']) is int and b['issued'] <= now < b['expires'] and
            0 < b['expires'] - b['issued'] <= trust['policy']['max_ttl'], 'Request expired, future-dated or TTL invalid')
    require(type(b['adapter']) is str and type(b['artifact']) is str and 0 < len(b['artifact']) <= 2000, 'Invalid artifact')
    require(ADAPTER.fullmatch(b['adapter']), 'Invalid adapter identifier')
    require(any(s['adapter'] == b['adapter'] and b['artifact'].startswith(s['prefix']) for s in trust['policy']['scopes']), 'Artifact outside protected scope')
    for k in ('before', 'after'):
        require(b[k] is None or (type(b[k]) is str and HEX.fullmatch(b[k])), 'Invalid content digest')
    require(b['before'] != b['after'], 'No-op request forbidden')
    expected = 'delete' if b['after'] is None else ('create' if b['before'] is None else 'replace')
    require(b['operation'] == expected, 'Operation/digest mismatch')
    return b


def approval_body(request):
    b = request['body']
    return {'v': 2, 'request': digest(request), 'ledger_id': b['ledger_id'], 'tenant': b['tenant'],
            'policy': b['policy'], 'expires': b['expires']}


def approve(trust, request, key, key_id, now=None):
    validate_trust(trust)
    validate_request(request, trust, int(time.time()) if now is None else now)
    result = sign(key, 'approver', key_id, approval_body(request))
    verify_signature(result, trust, 'approver')
    return result


def authorization(request, approvals, trust, now):
    b = validate_request(request, trust, now)
    require(type(approvals) is list, 'Invalid approval collection')
    seen = set()
    for app in approvals:
        ab = verify_signature(app, trust, 'approver')
        require(ab == approval_body(request), 'Approval not bound to exact request')
        require(app['key_id'] not in seen, 'Duplicate approver')
        seen.add(app['key_id'])
    require(len(seen) >= trust['policy']['approver_quorum'], 'Approval quorum missing')
    return b


def verify_events(events, trust, witness=None):
    validate_trust(trust)
    require(type(events) is list, 'Events must be a list')
    head, pending, requests, latest, dedup = ZERO, {}, set(), {}, set()
    previous_time = 0
    for seq, env in enumerate(events, 1):
        b = verify_signature(env, trust, 'recorder')
        shape(b, 'v ledger_id tenant trust seq prev time event')
        require(b['v'] == 2 and b['ledger_id'] == trust['ledger_id'] and b['tenant'] == trust['tenant'] and b['trust'] == digest(trust), 'Ledger trust/namespace mismatch')
        require(type(b['seq']) is int and b['seq'] == seq and b['prev'] == head, 'Chain mismatch')
        require(type(b['time']) is int and b['time'] >= previous_time, 'Recorder time regressed')
        previous_time = b['time']
        event = b['event']
        require(type(event) is dict and type(event.get('kind')) is str, 'Invalid event')
        kind = event['kind']
        if kind == 'change_intent':
            shape(event, 'kind request approvals')
            req = authorization(event['request'], event['approvals'], trust, b['time'])
            rid = req['request_id']
            require(rid not in requests, 'Reused authorization')
            key = req['adapter'] + ':' + req['artifact']
            require(not any(p['adapter'] + ':' + p['artifact'] == key for p in pending.values()), 'Concurrent pending artifact')
            require(key not in latest or latest[key] == req['before'], 'Request diverges from last committed state')
            requests.add(rid)
            pending[rid] = req
        elif kind in ('change_committed', 'change_aborted', 'change_reconciled'):
            shape(event, 'kind request_id observed')
            rid = event['request_id']
            require(rid in pending, 'Unmatched or already settled intent')
            req = pending.pop(rid)
            require(event['observed'] is None or (type(event['observed']) is str and HEX.fullmatch(event['observed'])), 'Invalid observed digest')
            if kind in ('change_committed', 'change_reconciled'):
                require(event['observed'] == req['after'], 'Commit digest mismatch')
                latest[req['adapter'] + ':' + req['artifact']] = req['after']
            else:
                require(event['observed'] == req['before'], 'Abort requires unchanged baseline')
        elif kind == 'observation':
            shape(event, 'kind adapter data dedup')
            require(type(event['adapter']) is str and type(event['data']) is dict and type(event['dedup']) is list, 'Invalid observation')
            require(ADAPTER.fullmatch(event['adapter']), 'Invalid adapter identifier')
            for token in event['dedup']:
                require(type(token) is str and token not in dedup, 'Replayed observation')
                dedup.add(token)
        elif kind == 'change_denied':
            shape(event, 'kind request_digest reason')
            require(type(event['request_digest']) is str and HEX.fullmatch(event['request_digest']) and type(event['reason']) is str, 'Invalid denial')
        else: raise ValueError('Unknown event kind')
        head = digest(env)
    if witness is not None: verify_checkpoint(witness, events, trust)
    return {'count': len(events), 'head': head, 'pending': sorted(pending), 'latest': latest,
            'witness_checked': witness is not None}


def checkpoint(events, trust, key, key_id, previous=None, now=None):
    result = verify_events(events, trust, previous)
    body = {'v': 2, 'ledger_id': trust['ledger_id'], 'trust': digest(trust), 'sequence': result['count'],
            'head': result['head'], 'previous': None if previous is None else digest(previous),
            'time': int(time.time()) if now is None else now}
    if previous is not None:
        require(body['time'] >= previous['body']['time'], 'Witness clock regressed')
    cp = sign(key, 'witness', key_id, body)
    verify_checkpoint(cp, events, trust)
    return cp


def verify_checkpoint(cp, events, trust):
    b = verify_signature(cp, trust, 'witness')
    shape(b, 'v ledger_id trust sequence head previous time')
    require(b['v'] == 2 and b['ledger_id'] == trust['ledger_id'] and b['trust'] == digest(trust), 'Witness trust mismatch')
    seq = b['sequence']
    require(type(seq) is int and 0 <= seq <= len(events), 'Ledger truncated behind witness')
    require(type(b['time']) is int and b['time'] >= 0, 'Invalid witness time')
    require(b['previous'] is None or (type(b['previous']) is str and HEX.fullmatch(b['previous'])), 'Invalid prior checkpoint digest')
    require(b['head'] == (ZERO if seq == 0 else digest(events[seq-1])), 'Ledger replaced or diverged from witness')


def read_export(path):
    raw = Path(path).read_bytes()
    require(not raw or raw.endswith(b'\n'), 'Partial final JSONL line')
    events = []
    for line in raw.splitlines():
        obj = loads(line)
        require(canonical(obj) == line, 'Noncanonical JSONL')
        events.append(obj)
    return events
