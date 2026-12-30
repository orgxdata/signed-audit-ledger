import copy
import importlib
import json
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from unittest.mock import patch
from pathlib import Path


class CoreFixture(unittest.TestCase):
    def setUp(self):
        try:
            self.c = importlib.import_module('oiscal.core')
            self.s = importlib.import_module('oiscal.store')
        except ImportError:
            self.fail('portable core and transactional store not implemented')
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.keys = {r: self.c.new_key() for r in ('actor', 'approver', 'recorder', 'witness')}
        self.trust = {'v': 2, 'ledger_id': 'test-ledger', 'tenant': 'fictional', 'keys': {
            r: {'role': r, 'public': self.c.public_key(k)} for r,k in self.keys.items()},
            'policy': {'id': 'test-policy', 'approver_quorum': 1, 'max_ttl': 3600,
                       'scopes': [{'adapter': 'filesystem', 'prefix': 'policy/'}, {'adapter': 'github', 'prefix': 'repo/'}]}}
        self.store = self.s.Store(self.base/'evidence.sqlite', self.trust, self.keys['recorder'], 'recorder')

    def request(self, **overrides):
        body = self.c.request_body(self.trust, 'actor', 'filesystem', 'policy/a.txt', None, self.c.sha(b'new'), now=100, ttl=60)
        body.update(overrides)
        req = self.c.sign(self.keys['actor'], 'actor', 'actor', body)
        app = self.c.approve(self.trust, req, self.keys['approver'], 'approver', now=101)
        return req, [app]

    def reserve(self, **kw):
        req, apps = self.request(**kw)
        self.store.reserve(req, apps, now=102)
        return req, apps


class CoreTests(CoreFixture):
    def test_store_closes_connections_on_initialize_read_and_read_error(self):
        connections = []
        original = self.s.Store.connect
        def track(store):
            db = original(store)
            connections.append(db)
            return db
        with patch.object(self.s.Store, 'connect', track):
            store = self.s.Store(self.base/'tracked.sqlite', self.trust, self.keys['recorder'], 'recorder')
            store.events()
            with patch.object(self.s.Store, '_read', side_effect=ValueError('corruption')):
                with self.assertRaises(ValueError): store.events()
        try:
            for db in connections:
                with self.assertRaises(sqlite3.ProgrammingError): db.execute('SELECT 1')
        finally:
            for db in connections: db.close()

    def test_signed_actor_and_approval_survive_public_verification(self):
        req, _ = self.reserve()
        self.store.settle(req['body']['request_id'], 'change_committed', self.c.sha(b'new'), now=103)
        result = self.c.verify_events(self.store.events(), self.trust)
        self.assertEqual(result['count'], 2)
        self.assertEqual(result['pending'], [])
        self.assertEqual(result['latest']['filesystem:policy/a.txt'], self.c.sha(b'new'))

    def test_forged_actor_cannot_borrow_valid_approval(self):
        req, apps = self.request()
        req['body']['actor'] = 'somebody-else'
        with self.assertRaises(ValueError): self.store.reserve(req, apps, now=102)
        self.assertEqual(self.store.events(), [])

    def test_forged_approval_and_wrong_role_denied(self):
        req, apps = self.request()
        apps[0]['signature'] = 'AAAA'
        with self.assertRaises(ValueError): self.store.reserve(req, apps, now=102)
        apps = [self.c.sign(self.keys['actor'], 'approver', 'actor', self.c.approval_body(req))]
        with self.assertRaises(ValueError): self.store.reserve(req, apps, now=102)

    def test_expiry_future_scope_policy_and_ledger_binding(self):
        for change in ({'expires': 101}, {'issued': 103}, {'artifact': 'unprotected/x'},
                       {'policy': '0'*64}, {'ledger_id': 'other'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.reserve(**change)

    def test_one_use_survives_restart_and_concurrent_reservation(self):
        req, apps = self.request()
        results = []
        def attempt():
            try:
                self.s.Store(self.base/'evidence.sqlite', self.trust, self.keys['recorder'], 'recorder').reserve(req, apps, now=102)
                results.append('accepted')
            except ValueError: results.append('denied')
        ts = [threading.Thread(target=attempt) for _ in range(4)]
        for t in ts: t.start()
        for t in ts: t.join()
        self.assertEqual(results.count('accepted'), 1)
        self.assertEqual(results.count('denied'), 3)
        self.assertEqual(len(self.store.events()), 1)

    def test_tampering_and_signed_semantic_forgery_fail(self):
        self.reserve()
        ev = self.store.events()
        ev[0]['body']['event']['request']['body']['after'] = '0'*64
        with self.assertRaises(ValueError): self.c.verify_events(ev, self.trust)
        # Even a recorder cannot turn a forged approver into valid evidence.
        ev[0] = self.c.sign(self.keys['recorder'], 'recorder', 'recorder', ev[0]['body'])
        with self.assertRaises(ValueError): self.c.verify_events(ev, self.trust)

    def test_corrupt_database_fails_closed_before_append(self):
        self.reserve()
        with closing(sqlite3.connect(self.base/'evidence.sqlite')) as db:
            with db:
                db.execute("UPDATE events SET envelope='{}'")
        with self.assertRaises(ValueError): self.store.observe('test', {'x': 1})

    def test_external_witness_detects_truncation_replacement_and_rollback(self):
        self.reserve()
        events = self.store.events()
        cp = self.c.checkpoint(events, self.trust, self.keys['witness'], 'witness', now=104)
        with self.assertRaises(ValueError): self.c.verify_events([], self.trust, cp)
        other = self.s.Store(self.base/'other.sqlite', self.trust, self.keys['recorder'], 'recorder')
        other.observe('other', {'state': 'alternate'}, now=102)
        with self.assertRaises(ValueError): self.c.verify_events(other.events(), self.trust, cp)
        with self.assertRaises(ValueError): self.c.checkpoint([], self.trust, self.keys['witness'], 'witness', previous=cp, now=105)
        self.assertEqual(self.c.verify_events(events, self.trust, cp)['witness_checked'], True)

    def test_role_key_reuse_rejected(self):
        trust = copy.deepcopy(self.trust)
        trust['keys']['approver']['public'] = trust['keys']['actor']['public']
        with self.assertRaises(ValueError): self.c.validate_trust(trust)

    def test_strict_json_duplicate_keys_floats_and_schema(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":1.5}'):
            with self.assertRaises(ValueError): self.c.loads(raw)
        req, apps = self.request()
        req['body']['surprise'] = True
        req = self.c.sign(self.keys['actor'], 'actor', 'actor', req['body'])
        with self.assertRaises(ValueError): self.store.reserve(req, apps, now=102)

    def test_export_is_canonical_and_rejects_partial_line(self):
        self.reserve()
        target = self.base/'events.jsonl'
        self.store.export(target)
        events = self.c.read_export(target)
        self.assertEqual(len(events), 1)
        target.write_bytes(target.read_bytes().rstrip(b'\n'))
        with self.assertRaises(ValueError): self.c.read_export(target)

    def test_pending_intent_is_visible_and_cannot_be_settled_twice(self):
        req, _ = self.reserve()
        rid = req['body']['request_id']
        self.assertEqual(self.c.verify_events(self.store.events(), self.trust)['pending'], [rid])
        self.store.settle(rid, 'change_aborted', None, now=103)
        with self.assertRaises(ValueError): self.store.settle(rid, 'change_committed', self.c.sha(b'new'), now=104)
