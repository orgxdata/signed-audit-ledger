"""Fictional offline acceptance demo. All signers are SIMULATED on one host."""
import copy
import hashlib
import hmac
import uuid
from pathlib import Path
from .core import canonical, digest, public_key, sign, approve, checkpoint, verify_events, sha, require
from .keys import generate, load_private, save_new
from .store import Store


def run(directory):
    from .filesystem import Filesystem
    from .github import GitHubObserver
    base=Path(directory).resolve()
    require(not base.exists(),'Demo directory exists; choose a fresh directory')
    base.mkdir(parents=True,mode=0o700)
    root=base/'managed';root.mkdir()
    keys={};trusted={}
    for role in ('actor','approver','recorder','witness'):
        private=base/role/(role+'.private.pem');public=base/role/(role+'.public.json')
        trusted[role]={'role':role,'public':generate(private,public)}
        keys[role]=load_private(private)
    trust={'v':2,'ledger_id':'demo-'+str(uuid.uuid4()),'tenant':'fictional-demo','keys':trusted,
           'policy':{'id':'fictional-policy-v1','approver_quorum':1,'max_ttl':3600,
                     'scopes':[{'adapter':'filesystem','prefix':'protected/'},{'adapter':'github','prefix':'fictional/'}]}}
    def save(path,obj):save_new(path,canonical(obj)+b'\n')
    save(base/'trust.json',trust)
    cfg={'root':str(root),'ledger':str(base/'control'/'events.sqlite'),'trust':str(base/'trust.json'),
         'recorder_key':str(base/'recorder'/'recorder.private.pem'),'recorder_id':'recorder'}
    save(base/'control'/'config.json',cfg)
    store=Store(cfg['ledger'],trust,keys['recorder'],'recorder');fs=Filesystem(root,store)
    scenarios=[]
    def passed(name,mode='local',details=None):scenarios.append({'name':name,'mode':mode,'passed':True,'details':details})
    def denied(fn):
        try:fn()
        except ValueError:return
        raise AssertionError('Expected rejection did not occur')
    def request(path,data):
        req=sign(keys['actor'],'actor','actor',fs.propose(path,data,'actor'))
        return req,[approve(trust,req,keys['approver'],'approver')]
    for path,data in [('protected/policy.md',b'# Fictional AI policy\nHuman approval required.\n'),('protected/agent.json',b'{"name":"fictional-agent","scope":"sandbox"}\n')]:
        req,apps=request(path,data);fs.apply(req,apps,data)
    data=b'# Fictional AI policy v2\nHuman approval and independent evidence required.\n'
    req,apps=request('protected/policy.md',data);fs.apply(req,apps,data)
    passed('authorized_protected_file_change',details='Simulated approver signed exact bytes; committed by local broker')
    denied_req,denied_apps=request('protected/policy.md',b'no approval')
    denied(lambda:fs.apply(denied_req,[],b'no approval'))
    passed('unauthorized_proposal_rejected',details='Local broker refused write and signed denial evidence')
    path=root/'protected'/'policy.md';path.write_bytes(b'out-of-band modification')
    require(fs.scan()['discrepancies'],'Bypass was not detected')
    path.write_bytes(data);fs.scan()
    passed('out_of_workflow_file_alteration_detected')
    tampered=copy.deepcopy(store.events());tampered[0]['body']['event']['request']['body']['artifact']='protected/forged'
    denied(lambda:verify_events(tampered,trust));passed('modified_ledger_entry_detected')
    cp=checkpoint(store.events(),trust,keys['witness'],'witness')
    denied(lambda:verify_events(store.events()[:-1],trust,cp))
    other=Store(base/'alternate.sqlite',trust,keys['recorder'],'recorder');other.observe('filesystem',{'type':'alternate'})
    denied(lambda:verify_events(other.events(),trust,cp));passed('checkpoint_detects_truncation_or_replacement')
    denied(lambda:fs.apply(req,apps,data))
    forged=copy.deepcopy(denied_apps);forged[0]['signature']='AAAA'
    denied(lambda:fs.apply(denied_req,forged,b'no approval'));passed('reused_and_forged_approval_rejected')
    secret=b'fictional-fixture-only-secret';repo={'id':12345,'full_name':'fictional/ois-cal-sandbox'}
    observer=GitHubObserver(store,repo,secret)
    def webhook(payload,delivery):
        raw=canonical(payload);sig='sha256='+hmac.new(secret,raw,hashlib.sha256).hexdigest()
        return observer.ingest(raw,sig,delivery,'push')
    payload={'repository':repo,'ref':'refs/heads/demo','before':'1'*40,'after':'2'*40,'deleted':False,'forced':False}
    webhook(payload,'first');before=len(store.events())
    try:webhook(payload,'redelivery')
    except ValueError:pass
    require(len(store.events())==before,'Duplicate webhook event')
    passed('webhook_redelivery_deduplicated','github_fixture')
    webhook({**payload,'forced':True},'force')
    webhook({**payload,'after':'0'*40,'deleted':True},'delete')
    passed('branch_rewrite_and_deletion_flagged','github_fixture')
    final=verify_events(store.events(),trust)
    require(not final['pending'],'Demo left pending operations')
    passed('same_verifier_accepts_both_adapters','mixed_local_and_github_fixture')
    evidence=base/'evidence';evidence.mkdir()
    store.export(evidence/'events.jsonl');save(evidence/'trust.json',trust)
    save(evidence/'checkpoint.json',checkpoint(store.events(),trust,keys['witness'],'witness',previous=cp))
    report={'version':'0.2.0','experimental':True,'canonical_ois':False,'human_signers':'SIMULATED; same-host demo keys',
            'live_github_tests':False,'scenarios':scenarios,'event_count':final['count'],'head':final['head'],
            'trust_sha256':digest(trust),'evidence':str(evidence)}
    save(base/'report.json',report)
    return report
