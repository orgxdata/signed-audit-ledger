import importlib
import os
import threading
import test_core


class FilesystemTests(test_core.CoreFixture):
    # Inherits portable adversarial cases; filesystem setup remains separate.
    def setUp(self):
        super().setUp()
        try: self.fsmod = importlib.import_module('oiscal.filesystem')
        except ImportError: self.fail('filesystem adapter not implemented')
        self.root = self.base/'managed'
        self.root.mkdir()
        self.fs = self.fsmod.Filesystem(self.root, self.store)

    def proposal(self, data=b'new', artifact='policy/a.txt'):
        b = self.fs.propose(artifact, data, 'actor', ttl=300)
        req = self.c.sign(self.keys['actor'], 'actor', 'actor', b)
        app = self.c.approve(self.trust, req, self.keys['approver'], 'approver')
        return req, [app]

    def test_apply_exact_bytes_and_scan_direct_bypass(self):
        req, apps = self.proposal()
        self.fs.apply(req, apps, b'new')
        self.assertEqual((self.root/'policy/a.txt').read_bytes(), b'new')
        self.assertEqual(self.fs.scan()['discrepancies'], [])
        (self.root/'policy/a.txt').write_bytes(b'rogue')
        result = self.fs.scan()
        self.assertEqual(result['discrepancies'][0]['artifact'], 'policy/a.txt')
        self.assertEqual(result['discrepancies'][0]['reason'], 'digest_mismatch')

    def test_candidate_mismatch_and_stale_baseline_are_denied_and_logged(self):
        req, apps = self.proposal()
        with self.assertRaises(ValueError): self.fs.apply(req, apps, b'evil')
        self.assertFalse((self.root/'policy/a.txt').exists())
        self.assertEqual(self.store.events()[-1]['body']['event']['kind'], 'change_denied')
        (self.root/'policy').mkdir()
        (self.root/'policy/a.txt').write_bytes(b'external')
        with self.assertRaises(ValueError): self.fs.apply(req, apps, b'new')

    def test_concurrent_apply_consumes_once(self):
        req, apps = self.proposal()
        outcomes = []
        def go():
            try: self.fs.apply(req, apps, b'new'); outcomes.append('applied')
            except ValueError: outcomes.append('rejected')
        ts = [threading.Thread(target=go) for _ in range(4)]
        for t in ts: t.start()
        for t in ts: t.join()
        self.assertEqual(outcomes.count('applied'), 1)
        self.assertEqual(outcomes.count('rejected'), 3)

    def test_traversal_symlink_and_outside_scope_rejected(self):
        for path in ('../escape', '/tmp/escape', 'policy/../escape', 'policy//a', 'policy/./a', 'other/a', 'policy\\a'):
            with self.subTest(path=path), self.assertRaises(ValueError): self.fs.propose(path, b'x', 'actor')
        (self.root/'policy').symlink_to(self.base, target_is_directory=True)
        with self.assertRaises(ValueError): self.fs.propose('policy/a', b'x', 'actor')
        result = self.fs.scan()
        self.assertTrue(result['discrepancies'])

    def test_crash_after_intent_reconciles_as_aborted_and_consumes_request(self):
        req, apps = self.proposal()
        self.store.reserve(req, apps)
        result = self.fs.reconcile()
        self.assertEqual(result['resolved'][0]['kind'], 'change_aborted')
        with self.assertRaises(ValueError): self.fs.apply(req, apps, b'new')

    def test_crash_after_write_reconciles_observed_state_without_causation_claim(self):
        req, apps = self.proposal()
        self.store.reserve(req, apps)
        (self.root/'policy').mkdir()
        (self.root/'policy/a.txt').write_bytes(b'new')
        result = self.fs.reconcile()
        self.assertEqual(result['resolved'][0]['kind'], 'change_reconciled')
        self.assertEqual(self.fs.scan()['pending'], [])

    def test_crash_unexpected_state_remains_pending(self):
        req, apps = self.proposal()
        self.store.reserve(req, apps)
        (self.root/'policy').mkdir()
        (self.root/'policy/a.txt').write_bytes(b'unknown')
        result = self.fs.reconcile()
        self.assertEqual(result['resolved'], [])
        self.assertEqual(result['unresolved'], [req['body']['request_id']])

    def test_delete_and_untracked_creation_detected(self):
        req, apps = self.proposal()
        self.fs.apply(req, apps, b'new')
        req, apps = self.proposal(data=None)
        self.fs.apply(req, apps, None)
        self.assertFalse((self.root/'policy/a.txt').exists())
        (self.root/'policy/rogue.txt').write_bytes(b'x')
        self.assertEqual(self.fs.scan()['discrepancies'][0]['reason'], 'untracked_artifact')

    def test_evidence_storage_must_be_outside_managed_root(self):
        nested = self.s.Store(self.root/'control.sqlite', self.trust, self.keys['recorder'], 'recorder')
        with self.assertRaises(ValueError): self.fsmod.Filesystem(self.root, nested)
