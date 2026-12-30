import copy
import hashlib
import hmac
import importlib
import json
import threading
import urllib.request
import unittest
import test_core
from oiscal.github import GitHubObserver, valid_hmac
from oiscal.github_check import fetch_snapshot

class IngressTests(test_core.CoreFixture):
    def setUp(self):
        super().setUp()
        self.repo={'id':123,'full_name':'fictional/test'}
        self.secret=b'fixture-secret-no-production-use'
        self.observer=GitHubObserver(self.store,self.repo,self.secret)
        self.payload={'repository':self.repo,'ref':'refs/heads/main','before':'1'*40,'after':'2'*40,'deleted':False,'forced':False}
    def test_malformed_signature_is_false(self):
        self.assertFalse(valid_hmac(self.secret,b'hello','sha256=\u263a'))
    def test_duplicate_returns_success_but_delivery_collision_rejected(self):
        raw=self.c.canonical(self.payload);sig='sha256='+hmac.new(self.secret,raw,hashlib.sha256).hexdigest()
        self.observer.ingest(raw,sig,'one','push')
        self.assertTrue(self.observer.ingest(raw,sig,'two','push')['duplicate'])
        raw=self.c.canonical({**self.payload,'after':'3'*40});sig='sha256='+hmac.new(self.secret,raw,hashlib.sha256).hexdigest()
        with self.assertRaises(ValueError):self.observer.ingest(raw,sig,'one','push')
    def test_webhook_subject_does_not_export_commit_message_or_secret(self):
        raw=self.c.canonical({'repository':self.repo,'action':'completed','workflow_run':{'id':1,'status':'completed','head_commit':{'message':'PRIVATE-FIXTURE-CONTENT'}}})
        sig='sha256='+hmac.new(self.secret,raw,hashlib.sha256).hexdigest()
        self.observer.ingest(raw,sig,'workflow','workflow_run')
        self.assertNotIn(b'PRIVATE-FIXTURE-CONTENT',self.c.canonical(self.store.events()))
    def test_real_http_receiver_verifies_and_acknowledges_redelivery(self):
        try:m=importlib.import_module('oiscal.server')
        except ImportError:self.fail('HTTP receiver not implemented')
        server=m.make_server(self.observer,0);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            raw=self.c.canonical(self.payload);sig='sha256='+hmac.new(self.secret,raw,hashlib.sha256).hexdigest()
            for delivery in ('one','retry'):
                req=urllib.request.Request('http://127.0.0.1:'+str(server.server_port)+'/webhook',data=raw,headers={'X-Hub-Signature-256':sig,'X-GitHub-Delivery':delivery,'X-GitHub-Event':'push','Content-Type':'application/json'})
                with urllib.request.urlopen(req) as response:self.assertEqual(response.status,200)
            self.assertEqual(len(self.store.events()),1)
        finally:server.shutdown();server.server_close();thread.join()

class SnapshotTests(unittest.TestCase):
    def api(self,content=b'protected content',truncated=False):
        import base64
        oid=hashlib.sha1(b'blob '+str(len(content)).encode()+b'\0'+content).hexdigest()
        class Fake:
            def get(self,path):
                if path=='/repos/fictional/test':return {'id':123,'full_name':'fictional/test','default_branch':'main'}
                if '/git/trees/' in path:return {'truncated':truncated,'tree':[{'path':'protected/policy.md','type':'blob','mode':'100644','sha':oid}]}
                if '/git/blobs/' in path:return {'sha':oid,'encoding':'base64','content':base64.b64encode(content).decode(),'size':len(content)}
                if '/actions/permissions/workflow' in path:return {'default_workflow_permissions':'read'}
                if '/contents/.github/workflows' in path:return []
                if path.endswith('/branches/main'):return {'commit':{'sha':'a'*40}}
                raise AssertionError(path)
            def paginated(self,path,**kw):
                if path.endswith('/branches'):return [{'name':'main','commit':{'sha':'a'*40},'protected':False}]
                if path.endswith('/rulesets'):return []
                raise AssertionError(path)
        return Fake()
    def test_protected_content_hash_and_missing_path_from_complete_tree(self):
        snap=fetch_snapshot(self.api(),{'id':123,'full_name':'fictional/test'},['protected/policy.md','protected/missing.md'])
        self.assertEqual(snap['artifacts']['protected/policy.md']['sha256'],hashlib.sha256(b'protected content').hexdigest())
        self.assertIsNone(snap['artifacts']['protected/missing.md'])
        altered=fetch_snapshot(self.api(b'bypass'),{'id':123,'full_name':'fictional/test'},['protected/policy.md'])
        self.assertNotEqual(snap['artifacts'],altered['artifacts'])
    def test_truncated_tree_fails_closed(self):
        with self.assertRaises(ValueError):fetch_snapshot(self.api(truncated=True),{'id':123,'full_name':'fictional/test'},['protected/policy.md'])
