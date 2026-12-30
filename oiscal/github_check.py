"""Read-only GitHub review gate. Standard library only; never imports PR code."""
import argparse
import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

OID = re.compile(r'^[0-9a-f]{40}$')


def need(ok, message):
    if not ok: raise ValueError(message)


def stable(value): return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()


def safe_path(path):
    need(type(path) is str and path and '\\' not in path and '\0' not in path and all(p not in ('', '.', '..') for p in path.split('/')), 'Invalid repository path')
    return path


def check_pr(pr, files, reviews, policy):
    need(type(policy) is dict and set(policy) == {'v', 'repository_id', 'repository', 'base_branch', 'protected_prefixes', 'approver_ids', 'quorum'}, 'Invalid review policy')
    need(policy['v'] == 1 and type(policy['repository_id']) is int and policy['repository_id'] > 0, 'Invalid repository ID')
    need(type(policy['approver_ids']) is list and all(type(i) is int and i > 0 for i in policy['approver_ids']) and len(set(policy['approver_ids'])) == len(policy['approver_ids']), 'Invalid approver IDs')
    need(type(policy['quorum']) is int and 1 <= policy['quorum'] <= len(policy['approver_ids']), 'Invalid review quorum')
    need(type(policy['protected_prefixes']) is list and policy['protected_prefixes'] and all(type(p) is str for p in policy['protected_prefixes']), 'Invalid protected scope')
    need(pr['base']['repo']['id'] == policy['repository_id'] and pr['base']['repo']['full_name'] == policy['repository'], 'Repository mismatch')
    need(pr['base']['ref'] == policy['base_branch'] and pr['state'] == 'open' and pr['draft'] is False, 'PR is not eligible')
    head, base = pr['head']['sha'], pr['base']['sha']
    need(type(head) is str and OID.fullmatch(head) and type(base) is str and OID.fullmatch(base), 'Invalid commit ID')
    need(type(files) is list and type(pr['changed_files']) is int and len(files) == pr['changed_files'] <= 3000, 'Incomplete changed files; fail closed')
    manifest, protected, names = [], [], set()
    for f in files:
        path = safe_path(f['filename'])
        need(path not in names, 'Duplicate file entry')
        names.add(path)
        need(f['status'] in {'added', 'modified', 'removed', 'renamed', 'copied', 'changed', 'unchanged'}, 'Unsupported file status')
        need(type(f['sha']) is str and OID.fullmatch(f['sha']), 'Missing file object ID')
        previous = safe_path(f['previous_filename']) if f['status'] == 'renamed' else None
        manifest.append({'path': path, 'previous': previous, 'status': f['status'], 'git_blob_sha1': f['sha']})
        if any(path.startswith(p) or (previous is not None and previous.startswith(p)) for p in policy['protected_prefixes']): protected.append(path)
    latest, review_ids = {}, set()
    need(type(reviews) is list, 'Incomplete reviews')
    for review in reviews:
        need(type(review.get('id')) is int and review['id'] not in review_ids, 'Duplicate or invalid review')
        review_ids.add(review['id'])
        need(review['state'] in {'APPROVED', 'CHANGES_REQUESTED', 'COMMENTED', 'DISMISSED', 'PENDING'}, 'Unsupported review state')
        if review['state'] in ('COMMENTED', 'PENDING'): continue
        user = review['user']
        need(type(user['id']) is int and type(review.get('commit_id')) is str and OID.fullmatch(review['commit_id']), 'Incomplete review identity or commit')
        submitted = datetime.strptime(review['submitted_at'], '%Y-%m-%dT%H:%M:%SZ')
        order = (submitted, review['id'])
        if user['id'] not in latest or order > latest[user['id']][0]: latest[user['id']] = (order, review)
    approved, veto = [], []
    for uid, (_, review) in latest.items():
        if uid not in policy['approver_ids'] or uid == pr['user']['id'] or review['user'].get('type') != 'User': continue
        if review['state'] == 'CHANGES_REQUESTED': veto.append(uid)
        if review['state'] == 'APPROVED' and review['commit_id'] == head: approved.append(uid)
    allowed = not protected or (len(approved) >= policy['quorum'] and not veto)
    return {'v': 1, 'allowed': allowed, 'repository_id': policy['repository_id'], 'pr': pr['number'],
            'head_sha': head, 'base_sha': base, 'protected_files': sorted(protected),
            'manifest_sha256': hashlib.sha256(stable(sorted(manifest, key=lambda x: x['path']))).hexdigest(),
            'policy_sha256': hashlib.sha256(stable(policy)).hexdigest(), 'approver_ids': sorted(approved), 'veto_ids': sorted(veto),
            'assurance': 'github_api_review_evidence_not_core_signed_approval',
            'reason': 'approval_satisfied_or_outside_scope' if allowed else 'exact_head_human_approval_required'}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('API redirect refused; check configured repository identity')


class API:
    def __init__(self, token, base='https://api.github.com'):
        need(base == 'https://api.github.com', 'Only api.github.com supported by this experimental client')
        self.base, self.token = base, token
        self.opener = urllib.request.build_opener(NoRedirect())

    def _fetch(self, path):
        need(path.startswith('/') and not path.startswith('//') and '\\' not in path and '\r' not in path and '\n' not in path, 'Invalid API path')
        request = urllib.request.Request(self.base + path, headers={
            'Authorization': 'Bearer '+self.token, 'Accept': 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'OIS-CAL-experiment/0.2'})
        try:
            with self.opener.open(request, timeout=20) as response:
                raw = response.read(8*1024*1024+1)
                need(len(raw) <= 8*1024*1024, 'API response too large')
                return json.loads(raw), response.headers.get('Link', '')
        except urllib.error.HTTPError as e:
            raise PermissionError(f'GitHub API HTTP {e.code}: data unavailable; cannot infer absence') from e
        except urllib.error.URLError as e: raise OSError('GitHub API connection failed') from e

    def get(self, path): return self._fetch(path)[0]

    def paginated(self, path, limit=10000):
        need('?' not in path, 'Pagination requires query-free endpoint')
        result, page = [], 1
        while True:
            items, link = self._fetch(path + f'?per_page=100&page={page}')
            need(type(items) is list and len(items) <= 100, 'Unexpected paginated API response')
            result.extend(items)
            need(len(result) <= limit and page <= 100, 'API pagination limit exceeded')
            has_next = 'rel="next"' in link
            if not has_next:
                # A full page without Link can be legitimate; double-check the next page.
                if len(items) < 100: break
            page += 1
            need(items or not has_next, 'Inconsistent API pagination')
        return result


def run_check(api, number, policy, expected_head):
    need(type(number) is int and number > 0, 'Invalid PR number')
    need(re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', policy['repository']), 'Invalid repository')
    path = f"/repos/{policy['repository']}/pulls/{number}"
    pr = api.get(path)
    need(pr['head']['sha'] == expected_head, 'Expected PR head changed')
    files = api.paginated(path+'/files', limit=3000)
    reviews = api.paginated(path+'/reviews')
    result = check_pr(pr, files, reviews, policy)
    again = api.get(path)
    need(again['head']['sha'] == pr['head']['sha'] and again['base']['sha'] == pr['base']['sha']
         and again['changed_files'] == pr['changed_files'] and again['state'] == 'open', 'PR changed while checking')
    return result


def fetch_snapshot(api, repository, protected_paths=()):
    name = repository['full_name']
    need(re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',name),'Invalid repository')
    path = f'/repos/{name}'
    repo = api.get(path)
    need(repo['id'] == repository['id'] and repo['full_name'] == name, 'Repository identity changed')
    branches = api.paginated(path+'/branches')
    refs = {'refs/heads/'+b['name']: b['commit']['sha'] for b in branches}
    # Individual ruleset reads expose actual policy details, not just summaries.
    summaries = api.paginated(path+'/rulesets')
    rules = [api.get(path+'/rulesets/'+str(r['id'])) for r in summaries]
    protections = []
    for branch in branches:
        if branch.get('protected'):
            protection = api.get(path+'/branches/'+urllib.parse.quote(branch['name'], safe='')+'/protection')
            protections.append({'branch': branch['name'], 'protection': protection})
    workflow_permissions = api.get(path+'/actions/permissions/workflow')
    head=refs.get('refs/heads/'+repo['default_branch'])
    need(head is not None,'Default branch missing')
    tree=api.get(path+'/git/trees/'+head+'?recursive=1')
    need(tree.get('truncated') is False and type(tree.get('tree')) is list,'Incomplete Git tree')
    entries={}
    for entry in tree['tree']:
        name_in_tree=safe_path(entry['path'])
        need(name_in_tree not in entries,'Duplicate Git tree path')
        entries[name_in_tree]=entry
    import base64
    artifacts={}
    for protected in protected_paths:
        safe_path(protected)
        entry=entries.get(protected)
        if entry is None:artifacts[protected]=None;continue
        need(entry['type']=='blob' and entry['mode'] in ('100644','100755'),'Protected artifact is not a regular file')
        oid=entry['sha'];need(type(oid) is str and OID.fullmatch(oid),'Invalid blob identifier')
        blob=api.get(path+'/git/blobs/'+oid)
        need(blob['encoding']=='base64' and blob['sha']==oid,'Invalid blob response')
        data=base64.b64decode(''.join(blob['content'].split()),validate=True)
        need(len(data)==blob['size'],'Blob size mismatch')
        actual=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
        need(actual==oid,'Git blob content mismatch')
        artifacts[protected]={'sha256':hashlib.sha256(data).hexdigest(),'git_blob_sha1':oid,'revision':head}
    workflows=[{'path':p,'git_blob_sha1':e['sha']} for p,e in entries.items() if p.startswith('.github/workflows/') and e['type']=='blob']
    again=api.get(path+'/branches/'+urllib.parse.quote(repo['default_branch'],safe=''))
    need(again['commit']['sha']==head,'Branch moved during reconciliation')
    return {'repository':repository,'refs':refs,'rulesets':rules+protections,
            'workflow_permissions':workflow_permissions,'workflows':workflows,'artifacts':artifacts}



def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--policy', required=True)
    parser.add_argument('--pr', required=True, type=int)
    parser.add_argument('--head', required=True)
    parser.add_argument('--out')
    args = parser.parse_args(argv)
    try:
        policy = json.loads(Path(args.policy).read_text())
        result = run_check(API(os.environ['GH_TOKEN']), args.pr, policy, args.head)
        if args.out: Path(args.out).write_bytes(stable(result)+b'\n')
        print(json.dumps(result, indent=2))
        return 0 if result['allowed'] else 1
    except (ValueError, KeyError, TypeError, OSError) as e:
        print(json.dumps({'allowed': False, 'error': str(e)}))
        return 2


if __name__ == '__main__': raise SystemExit(main())
