"""OIS-CAL experimental CLI. Non-canonical; never a mandatory OS write boundary."""
import argparse
import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace
from .core import canonical, loads, sign, approve, checkpoint, verify_events, digest, require, validate_trust
from .keys import generate, load_private, save_new


def read(path):return loads(Path(path).read_bytes())
def write(path,obj):save_new(path,canonical(obj)+b'\n')


def context(state,writer=True):
    cfg=read(Path(state)/'config.json');trust=validate_trust(read(cfg['trust']))
    if writer:
        from .store import Store
        store=Store(cfg['ledger'],trust,load_private(cfg['recorder_key']),cfg['recorder_id'])
    else:store=SimpleNamespace(path=Path(cfg['ledger']),trust=trust)
    return cfg,store


def filesystem(state,writer=True):
    from .filesystem import Filesystem
    cfg,store=context(state,writer)
    return Filesystem(cfg['root'],store)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
    q=sub.add_parser('keygen');q.add_argument('--private',required=True);q.add_argument('--public',required=True)
    q=sub.add_parser('configure')
    for field in ('state','root','trust','recorder-key','recorder-id'):q.add_argument('--'+field,required=True)
    q=sub.add_parser('propose')
    for field in ('state','actor-key','actor-id','artifact','out'):q.add_argument('--'+field,required=True)
    g=q.add_mutually_exclusive_group(required=True);g.add_argument('--input');g.add_argument('--delete',action='store_true');q.add_argument('--ttl',type=int,default=300)
    q=sub.add_parser('approve')
    for field in ('trust','request','key','key-id','out'):q.add_argument('--'+field,required=True)
    q=sub.add_parser('apply')
    for field in ('state','request'):q.add_argument('--'+field,required=True)
    q.add_argument('--approval',action='append',default=[])
    g=q.add_mutually_exclusive_group(required=True);g.add_argument('--input');g.add_argument('--delete',action='store_true')
    for command in ('scan','reconcile','history','status'):
        q=sub.add_parser(command);q.add_argument('--state',required=True)
    q=sub.add_parser('export');q.add_argument('--state',required=True);q.add_argument('--out',required=True)
    q=sub.add_parser('checkpoint')
    for field in ('events','trust','key','key-id','out'):q.add_argument('--'+field,required=True)
    q.add_argument('--witness-state',required=True)
    q=sub.add_parser('verify')
    for field in ('events','trust'):q.add_argument('--'+field,required=True)
    q.add_argument('--checkpoint')
    q=sub.add_parser('demo');q.add_argument('--directory',required=True)
    q=sub.add_parser('github-check-record')
    for field in ('state','policy','head'):q.add_argument('--'+field,required=True)
    q.add_argument('--pr',type=int,required=True)
    for command in ('github-serve','github-reconcile','github-ingest'):
        q=sub.add_parser(command);q.add_argument('--state',required=True);q.add_argument('--github-config',required=True)
        if command=='github-serve':q.add_argument('--port',type=int,default=8765)
        if command=='github-ingest':
            for field in ('body','signature','delivery','event'):q.add_argument('--'+field,required=True)
    a=p.parse_args(argv)
    try:
        if a.command=='keygen':result={'public':generate(a.private,a.public)}
        elif a.command=='configure':
            trust=validate_trust(read(a.trust));root=Path(a.root).resolve();state=Path(a.state).resolve()
            require(root.is_dir() and not state.is_relative_to(root),'Evidence must be outside managed root')
            require(Path(a.recorder_key).resolve().is_relative_to(root) is False,'Signing key must be outside managed root')
            cfg={'root':str(root),'trust':str(Path(a.trust).resolve()),'ledger':str(state/'events.sqlite'),'recorder_key':str(Path(a.recorder_key).resolve()),'recorder_id':a.recorder_id}
            write(state/'config.json',cfg);result={'configured':str(state),'ledger_id':trust['ledger_id']}
        elif a.command=='propose':
            fs=filesystem(a.state,False);data=None if a.delete else Path(a.input).read_bytes()
            body=fs.propose(a.artifact,data,a.actor_id,a.ttl)
            request=sign(load_private(a.actor_key),'actor',a.actor_id,body)
            from .core import validate_request
            import time
            validate_request(request,fs.store.trust,int(time.time()))
            write(a.out,request);result={'request_id':body['request_id'],'out':a.out}
        elif a.command=='approve':
            request=read(a.request);app=approve(read(a.trust),request,load_private(a.key),a.key_id)
            write(a.out,app);result={'request':request['body'],'approval':a.out,'warning':'Key possession alone does not establish human identity or informed consent'}
        elif a.command=='apply':result=filesystem(a.state).apply(read(a.request),[read(x) for x in a.approval],None if a.delete else Path(a.input).read_bytes())
        elif a.command in ('scan','reconcile'):result=getattr(filesystem(a.state),a.command)()
        elif a.command in ('history','status','export'):
            cfg,store=context(a.state,a.command=='export')
            if a.command in ('history','status'):
                from .store import read_events
                events=read_events(store.path,store.trust)
            if a.command=='history':result={'events':events}
            elif a.command=='status':result={'root':cfg['root'],'ledger':cfg['ledger'],**verify_events(events,store.trust)}
            else:
                target=Path(a.out);require(not target.exists(),'Export directory already exists');target.mkdir(parents=True,mode=0o700)
                store.export(target/'events.jsonl');write(target/'trust.json',store.trust)
                result={'export':str(target),'trust_sha256':digest(store.trust),'warning':'Pin trust and retain checkpoints independently'}
        elif a.command=='checkpoint':
            from .core import read_export
            from .witness import Witness
            require(not Path(a.out).exists(),'Checkpoint output already exists')
            result=Witness(a.witness_state,read(a.trust),load_private(a.key),a.key_id).issue(read_export(a.events));write(a.out,result)
        elif a.command=='verify':
            from .verify import main as verify_main
            args=['--events',a.events,'--trust',a.trust]+(['--checkpoint',a.checkpoint] if a.checkpoint else [])
            return verify_main(args)
        elif a.command=='demo':
            from .demo import run
            result=run(a.directory)
        elif a.command=='github-check-record':
            from .github import GitHubObserver
            from .github_check import API,run_check
            cfg,store=context(a.state);policy=read(a.policy)
            result=run_check(API(os.environ['GH_TOKEN']),a.pr,policy,a.head)
            observer=GitHubObserver(store,{'id':policy['repository_id'],'full_name':policy['repository']},b'not-used-for-api-reconciliation')
            observer.record_decision(result)
        else:
            from .github import GitHubObserver
            from .github_check import API,fetch_snapshot
            cfg,store=context(a.state);gh=read(a.github_config)
            secret=os.environ.get('OISCAL_WEBHOOK_SECRET','').encode()
            # Reconciliation does not authenticate webhooks; no shared secret needed.
            observer=GitHubObserver(store,gh['repository'],secret if a.command!='github-reconcile' else b'not-used-for-api-reconciliation')
            if a.command=='github-serve':
                from .server import serve
                serve(observer,a.port);return 0
            if a.command=='github-ingest':result=observer.ingest(Path(a.body).read_bytes(),a.signature,a.delivery,a.event)
            else:result=observer.reconcile(lambda:fetch_snapshot(API(os.environ['GH_TOKEN']),gh['repository'],gh.get('protected_paths',[])))
        print(json.dumps(result,indent=2))
        if a.command=='scan' and (result['discrepancies'] or result['pending']):return 1
        if a.command=='reconcile' and result['unresolved']:return 1
        if a.command=='github-reconcile' and not result['complete']:return 1
        if a.command=='github-check-record' and not result['allowed']:return 1
        return 0
    except (ValueError,KeyError,TypeError,OSError) as exc:
        print(json.dumps({'ok':False,'error':str(exc)}));return 2

if __name__=='__main__':raise SystemExit(main())
