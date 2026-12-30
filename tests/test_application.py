import contextlib
import copy
import importlib
import io
import json
import tempfile
import unittest
from pathlib import Path

class ApplicationTests(unittest.TestCase):
    def setUp(self):
        try:
            self.cli = importlib.import_module('oiscal.cli')
            self.v = importlib.import_module('oiscal.verify')
        except ImportError:
            self.fail('CLI and standalone verifier must exist')
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)/'demo'

    def call(self, args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out): result = self.cli.main(args)
        return result, out.getvalue()

    def test_demo_runs_acceptance_scenarios_and_exports_no_private_keys(self):
        code, text = self.call(['demo', '--directory', str(self.base)])
        self.assertEqual(code, 0, text)
        report = json.loads((self.base/'report.json').read_text())
        self.assertTrue(all(x['passed'] for x in report['scenarios']))
        self.assertGreaterEqual(len(report['scenarios']), 8)
        bundle = self.base/'evidence'
        self.assertTrue((bundle/'events.jsonl').exists())
        for p in bundle.rglob('*'):
            if p.is_file(): self.assertNotIn(b'PRIVATE KEY', p.read_bytes())
        result = self.v.verify_bundle(bundle/'events.jsonl', bundle/'trust.json', bundle/'checkpoint.json')
        self.assertTrue(result['integrity_valid'])
        self.assertEqual(result['pending'], [])
        self.assertTrue(result['witness_checked'])

    def test_verifier_fails_tampered_history_and_pending(self):
        self.call(['demo', '--directory', str(self.base)])
        bundle=self.base/'evidence'
        raw=(bundle/'events.jsonl').read_bytes()
        (bundle/'events.jsonl').write_bytes(raw.replace(b'change_intent',b'change_foobar',1))
        with self.assertRaises(ValueError): self.v.verify_bundle(bundle/'events.jsonl',bundle/'trust.json',bundle/'checkpoint.json')

    def test_init_refuses_overwrite_and_key_permissions(self):
        self.assertEqual(self.call(['demo','--directory',str(self.base)])[0],0)
        self.assertEqual(self.call(['demo','--directory',str(self.base)])[0],2)
        for p in self.base.rglob('*.private.pem'):
            self.assertEqual(p.stat().st_mode & 0o777,0o600)

    def test_actor_proposal_and_public_verifier_do_not_need_recorder_key(self):
        self.call(['demo','--directory',str(self.base)])
        (self.base/'recorder'/'recorder.private.pem').unlink()
        candidate=self.base/'candidate.txt'; candidate.write_text('new candidate')
        code,text=self.call(['propose','--state',str(self.base/'control'),'--actor-key',str(self.base/'actor'/'actor.private.pem'),'--actor-id','actor','--artifact','protected/policy.md','--input',str(candidate),'--out',str(self.base/'request.json')])
        self.assertEqual(code,0,text)
        self.assertEqual(self.call(['status','--state',str(self.base/'control')])[0],0)
        self.assertEqual(self.call(['history','--state',str(self.base/'control')])[0],0)
        self.assertTrue(self.v.verify_bundle(self.base/'evidence'/'events.jsonl',self.base/'evidence'/'trust.json')['integrity_valid'])
