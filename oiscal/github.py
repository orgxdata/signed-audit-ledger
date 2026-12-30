"""GitHub observational adapter. HMAC does not identify an individual actor."""
import hashlib
import hmac
import re
from .core import canonical, digest, loads, require, sha

MAX_BODY = 2 * 1024 * 1024
OID = re.compile(r'^[0-9a-f]{40}$')
EVENT_FIELDS = {'repository_ruleset': 'ruleset', 'branch_protection_rule': 'rule',
                'workflow_run': 'workflow_run', 'workflow_job': 'workflow_job',
                'member': 'member', 'team_add': 'team', 'repository': 'changes',
                'pull_request': 'pull_request', 'pull_request_review': 'review'}


def valid_hmac(secret, raw, signature):
    if not isinstance(secret, bytes) or not secret or not isinstance(signature, str): return False
    if not re.fullmatch(r'sha256=[0-9a-f]{64}', signature): return False
    return hmac.compare_digest('sha256=' + hmac.new(secret, raw, hashlib.sha256).hexdigest(), signature)


class GitHubObserver:
    def __init__(self, store, repository, secret):
        require(type(repository) is dict and type(repository.get('id')) is int and repository['id'] > 0
                and re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repository.get('full_name', '')), 'Invalid repository binding')
        require(isinstance(secret, bytes) and len(secret) >= 16, 'Webhook secret must be at least 16 bytes')
        self.store, self.repository, self.secret = store, repository, secret

    def _repository(self, value):
        require(type(value) is dict and value.get('id') == self.repository['id'] and value.get('full_name') == self.repository['full_name'], 'Webhook/API repository mismatch')

    def ingest(self, raw, signature, delivery, event_header):
        require(isinstance(raw, bytes) and len(raw) <= MAX_BODY, 'Webhook body too large')
        require(valid_hmac(self.secret, raw, signature), 'Invalid webhook HMAC')
        require(type(delivery) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,100}', delivery), 'Invalid delivery identifier')
        payload = loads(raw)
        require(type(payload) is dict, 'Webhook must be JSON object')
        self._repository(payload.get('repository'))
        # Type headers are unsigned. Derive one supported classification from signed
        # body structure before allowing a header to select retained metadata.
        if all(k in payload for k in ('ref','before','after','deleted','forced')):
            inferred='push'
        elif 'ref_type' in payload and 'ref' in payload:
            inferred='delete'
        else:
            inferred=None
            for field,kind in (('review','pull_request_review'),('pull_request','pull_request'),
                    ('workflow_job','workflow_job'),('workflow_run','workflow_run'),
                    ('ruleset','repository_ruleset'),('rule','branch_protection_rule'),
                    ('member','member'),('team','team_add'),('changes','repository')):
                if field in payload:
                    inferred=kind
                    break
        require(event_header == inferred, 'Event header incompatible with signed payload classification')
        data = {'type': 'webhook', 'repository': self.repository, 'payload_sha256': sha(raw),
                'header_event_claim': event_header, 'delivery_claim': delivery, 'authentication': 'shared_secret_hmac'}
        if event_header == 'push':
            require(all(k in payload for k in ('ref', 'before', 'after', 'deleted', 'forced')), 'Incomplete push payload')
            require(type(payload['ref']) is str and payload['ref'].startswith(('refs/heads/', 'refs/tags/')), 'Invalid ref')
            require(all(type(payload[k]) is str and OID.fullmatch(payload[k]) for k in ('before', 'after')), 'Invalid Git object ID')
            require(type(payload['deleted']) is bool and type(payload['forced']) is bool, 'Invalid push flags')
            require(payload['deleted'] == (payload['after'] == '0'*40), 'Inconsistent deletion')
            data.update({k: payload[k] for k in ('ref', 'before', 'after', 'deleted', 'forced')})
            data['transition'] = 'branch_deleted' if payload['deleted'] else ('forced_update' if payload['forced'] else 'ref_update')
            commits=payload.get('commits', [])
            require(type(commits) is list and len(commits)<=2048, 'Invalid commit collection')
            for commit in commits:
                require(type(commit) is dict, 'Invalid commit item')
                for field in ('added','modified','removed'):
                    paths=commit.get(field,[])
                    require(type(paths) is list and all(type(p) is str and len(p)<=4096 for p in paths), 'Invalid changed paths')
            data['changed_paths_claim'] = sorted({p for commit in payload.get('commits', [])
                    for field in ('added', 'modified', 'removed') for p in commit.get(field, []) if type(p) is str})[:1000]
        elif event_header in EVENT_FIELDS:
            field = EVENT_FIELDS[event_header]
            require(type(payload.get(field)) is dict, 'Event header incompatible with signed payload')
            require(type(payload.get('action', 'observed')) is str, 'Invalid action')
            data.update({'transition': 'configuration_or_workflow_observed', 'action': payload.get('action', 'observed'),
                         'subject_sha256': digest(payload[field]),
                         'subject': {k: v for k,v in payload[field].items() if k in ('id','state','status','conclusion','enforcement','target','commit_id','number') and (v is None or type(v) in (str,int,bool))}})
        elif event_header == 'delete':
            require(payload.get('ref_type') in ('branch', 'tag') and type(payload.get('ref')) is str, 'Invalid deletion payload')
            data.update({'transition': 'branch_deleted', 'ref': payload['ref'], 'ref_type': payload['ref_type']})
        else: raise ValueError('Unsupported webhook event; no completeness claim')
        sender = payload.get('sender', {})
        if isinstance(sender, dict): data['sender_claim'] = {k: sender.get(k) for k in ('id', 'login', 'type')}
        # Delivery and event headers are unsigned; hash raw authenticated payload too.
        ns = 'github:' + str(self.repository['id']) + ':'
        tokens=[ns+'delivery:'+delivery, ns+'payload:'+sha(raw)]
        def duplicate():
            for envelope in self.store.events():
                e=envelope['body']['event']
                if e['kind']!='observation': continue
                if tokens[0] in e['dedup'] and tokens[1] not in e['dedup']:
                    raise ValueError('Delivery identifier collision')
                if tokens[1] in e['dedup']:
                    return {'duplicate':True,'event_digest':digest(envelope)}
        found=duplicate()
        if found:return found
        try:return self.store.observe('github', data, dedup=tokens)
        except ValueError:
            found=duplicate()
            if found:return found
            raise

    def record_decision(self, decision):
        require(type(decision) is dict and decision.get('repository_id') == self.repository['id'], 'Decision repository mismatch')
        require(type(decision.get('allowed')) is bool, 'Invalid decision')
        return self.store.observe('github', {'type':'pr_review_decision','repository':self.repository,
            'effect':'advisory_no_platform_write','decision':decision})

    def reconcile(self, fetch_snapshot):
        try:
            snapshot = fetch_snapshot()
            require(type(snapshot) is dict and set(snapshot) == {'repository', 'refs', 'rulesets', 'workflow_permissions', 'workflows', 'artifacts'}, 'Incomplete API snapshot')
            self._repository(snapshot['repository'])
            require(type(snapshot['refs']) is dict and type(snapshot['rulesets']) is list and type(snapshot['workflow_permissions']) is dict and type(snapshot['workflows']) is list, 'Invalid snapshot fields')
            require(type(snapshot['artifacts']) is dict,'Invalid protected artifact snapshot')
            for ref, oid in snapshot['refs'].items():
                require(type(ref) is str and type(oid) is str and OID.fullmatch(oid), 'Invalid snapshot ref')
            previous = None
            for env in self.store.events():
                e = env['body']['event']
                if e['kind'] == 'observation' and e['adapter'] == 'github' and e['data'].get('type') == 'api_snapshot' and e['data'].get('repository') == self.repository:
                    previous = e['data']['snapshot']
            changed = [] if previous is None else sorted(k for k in snapshot if snapshot[k] != previous[k])
            status = 'baseline_observed' if previous is None else ('drift_observed' if changed else 'unchanged')
            data = {'type': 'api_snapshot', 'repository': self.repository, 'snapshot': snapshot,
                    'snapshot_sha256': digest(snapshot), 'status': status, 'changed_sections': changed, 'complete': True}
        except (ValueError, OSError, RuntimeError) as e:
            data = {'type': 'reconciliation_incomplete', 'repository': self.repository,
                    'status': 'incomplete', 'complete': False, 'error': str(e)[:300]}
        self.store.observe('github', data)
        return data
