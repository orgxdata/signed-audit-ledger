#!/usr/bin/env python3
"""Explicitly create a NEW PRIVATE sandbox using an already authenticated gh CLI.
Never targets an existing repository. No authentication secrets are printed.
"""
import argparse
import json
import re
import subprocess
from pathlib import Path


def run(args,**kw):
    return subprocess.run(args,check=True,text=True,capture_output=True,**kw).stdout


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--name',default='ois-cal-sandbox');p.add_argument('--ruleset',action='store_true');a=p.parse_args()
    if not re.fullmatch(r'ois-cal-sandbox(?:-[a-z0-9-]+)?',a.name):raise SystemExit('Only an ois-cal-sandbox name is permitted')
    root=Path(__file__).resolve().parents[1]
    if run(['git','status','--porcelain'],cwd=root).strip():raise SystemExit('Commit or remove local changes first')
    if 'sandbox' in run(['git','remote'],cwd=root).splitlines():raise SystemExit('sandbox remote already exists; refusing to repurpose it')
    user=json.loads(run(['gh','api','user']));owner=user['login'];repo=owner+'/'+a.name
    # API POST itself rejects existing names. No pre-existing repo can be selected for mutation.
    body=json.dumps({'name':a.name,'private':True,'description':'OIS-CAL experimental non-canonical sandbox','auto_init':False})
    created=json.loads(run(['gh','api','--method','POST','user/repos','--input','-'],input=body))
    if created.get('private') is not True or created.get('full_name')!=repo:raise SystemExit('Unexpected repository identity/privacy; no push performed')
    policy=json.loads((root/'.ois-cal/review-policy.json').read_text())
    policy.update(repository_id=created['id'],repository=repo,approver_ids=[user['id']])
    (root/'.ois-cal/review-policy.json').write_text(json.dumps(policy,indent=2)+'\n')
    observer=json.loads((root/'.ois-cal/github-observer.json').read_text());observer['repository']={'id':created['id'],'full_name':repo}
    (root/'.ois-cal/github-observer.json').write_text(json.dumps(observer,indent=2)+'\n')
    run(['git','add','.ois-cal/review-policy.json','.ois-cal/github-observer.json'],cwd=root)
    run(['git','commit','-m','Configure newly created private sandbox identity'],cwd=root)
    run(['git','remote','add','sandbox',created['clone_url']],cwd=root)
    run(['git','push','sandbox','HEAD:main'],cwd=root)
    verified=json.loads(run(['gh','api','repos/'+repo]))
    if verified.get('private') is not True:raise SystemExit('Privacy verification failed; stop using this sandbox')
    report={'repository':verified['html_url'],'private':True,'head':run(['git','rev-parse','HEAD'],cwd=root).strip(),'ruleset':'not_requested'}
    if a.ruleset:
        try:
            result=json.loads(run(['gh','api','--method','POST','repos/'+repo+'/rulesets','--input',str(root/'.ois-cal/ruleset.json')]))
            report['ruleset']={'id':result['id'],'enforcement':result['enforcement']}
        except subprocess.CalledProcessError:report['ruleset']='unavailable_or_denied; NOT enforced'
    print(json.dumps(report,indent=2))
    print('A separate allowed human reviewer is needed for PRs authored by this account. Never simulate their approval.')

if __name__=='__main__':
    try:main()
    except subprocess.CalledProcessError as exc:raise SystemExit('GitHub/git operation failed (exit '+str(exc.returncode)+'); inspect repository state before retrying. No credentials printed.')
