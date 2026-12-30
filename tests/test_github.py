import copy
import hashlib
import hmac
import importlib
import test_core


class GitHubTests(test_core.CoreFixture):
    def setUp(self):
        super().setUp()
        try: self.gh = importlib.import_module('oiscal.github')
        except ImportError: self.fail('GitHub adapter not implemented')
        self.secret = b'a-test-only-webhook-secret'
        self.repo = {'id': 12345, 'full_name': 'fictional/ois-sandbox'}
        self.observer = self.gh.GitHubObserver(self.store, self.repo, self.secret)

    def payload(self, **changes):
        result = {'repository': self.repo, 'ref': 'refs/heads/main', 'before': '1'*40, 'after': '2'*40,
                  'deleted': False, 'forced': False, 'sender': {'id': 101, 'login': 'fictional-agent', 'type': 'Bot'}}
        result.update(changes)
        return result

    def send(self, payload=None, delivery='one', event='push', signature=None):
        raw = self.c.canonical(payload or self.payload())
        sig = signature or 'sha256='+hmac.new(self.secret, raw, hashlib.sha256).hexdigest()
        return self.observer.ingest(raw, sig, delivery, event)

    def test_official_hmac_vector_and_raw_body_integrity(self):
        self.assertTrue(self.gh.valid_hmac(b"It's a Secret to Everybody", b'Hello, World!',
            'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17'))
        with self.assertRaises(ValueError): self.send(signature='sha256='+'0'*64)
        self.assertEqual(self.store.events(), [])

    def test_delivery_and_payload_dedup_defeat_header_replay(self):
        self.send()
        self.assertTrue(self.send(delivery='changed-unsigned-header')['duplicate'])
        with self.assertRaises(ValueError): self.send(self.payload(after='3'*40), delivery='one')
        self.assertEqual(len(self.store.events()), 1)

    def test_repository_substitution_and_event_header_relabeling_fail(self):
        for repo in ({'id': 999, 'full_name': self.repo['full_name']}, {'id': 12345, 'full_name': 'evil/repo'}):
            with self.assertRaises(ValueError): self.send(self.payload(repository=repo))
        with self.assertRaises(ValueError): self.send(event='repository_ruleset')

    def test_force_push_and_branch_deletion_are_observed(self):
        self.send(self.payload(forced=True), delivery='force')
        self.send(self.payload(deleted=True, after='0'*40), delivery='delete')
        data = [e['body']['event']['data'] for e in self.store.events()]
        self.assertEqual(data[0]['transition'], 'forced_update')
        self.assertEqual(data[1]['transition'], 'branch_deleted')
        self.assertEqual(data[0]['authentication'], 'shared_secret_hmac')

    def test_workflow_policy_and_permission_observations(self):
        for event, field in [('repository_ruleset', 'ruleset'), ('branch_protection_rule', 'rule'),
                             ('workflow_run', 'workflow_run'), ('member', 'member')]:
            self.send({'repository': self.repo, 'action': 'edited', field: {'id': 9}}, event=event, delivery=event)
        self.assertEqual(len(self.store.events()), 4)

    def test_api_reconciliation_detects_missed_push_and_policy_change(self):
        snap = {'repository': self.repo, 'refs': {'refs/heads/main': '1'*40}, 'rulesets': [], 'workflow_permissions': {'default_workflow_permissions': 'read'}, 'workflows': [], 'artifacts': {}}
        first = self.observer.reconcile(lambda: copy.deepcopy(snap))
        self.assertEqual(first['status'], 'baseline_observed')
        snap['refs']['refs/heads/main'] = '9'*40
        snap['rulesets'] = [{'id': 1, 'enforcement': 'disabled'}]
        result = self.observer.reconcile(lambda: copy.deepcopy(snap))
        self.assertEqual(result['status'], 'drift_observed')
        self.assertIn('refs', result['changed_sections'])
        self.assertIn('rulesets', result['changed_sections'])

    def test_missing_permissions_report_unknown_and_do_not_replace_baseline(self):
        def denied(): raise PermissionError('403 API permissions unavailable')
        result = self.observer.reconcile(denied)
        self.assertEqual(result['status'], 'incomplete')
        self.assertFalse(result['complete'])
        self.assertEqual(self.store.events()[-1]['body']['event']['data']['type'], 'reconciliation_incomplete')

    def test_mixed_adapter_evidence_uses_same_public_verifier(self):
        req, apps = self.request()
        self.store.reserve(req, apps, now=102)
        self.store.settle(req['body']['request_id'], 'change_committed', self.c.sha(b'new'), now=103)
        self.send()
        result = self.c.verify_events(self.store.events(), self.trust)
        self.assertEqual(result['count'], 3)
        self.assertEqual(result['pending'], [])
        self.assertEqual(result['latest']['filesystem:policy/a.txt'], self.c.sha(b'new'))
