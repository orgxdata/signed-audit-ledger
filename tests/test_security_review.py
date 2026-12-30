"""Independent review regressions and explicit trust-boundary demonstrations."""
import contextlib
import copy
import hashlib
import hmac
import sqlite3
import unittest
from test_core import CoreFixture
from oiscal.github import GitHubObserver


class SecurityReviewTests(CoreFixture):
    def test_malformed_authenticated_push_is_controlled_rejection(self):
        repo = {'id': 123, 'full_name': 'fictional/test'}
        secret = b'independent-review-fixture-only'
        observer = GitHubObserver(self.store, repo, secret)
        for commits in ([None], [7], ['text']):
            with self.subTest(commits=commits):
                payload = {'repository': repo, 'ref': 'refs/heads/main', 'before': '1'*40,
                           'after': '2'*40, 'deleted': False, 'forced': False, 'commits': commits}
                raw = self.c.canonical(payload)
                signature = 'sha256=' + hmac.new(secret, raw, hashlib.sha256).hexdigest()
                with self.assertRaises(ValueError):
                    observer.ingest(raw, signature, 'bad-shape', 'push')
        self.assertEqual(self.store.events(), [])

    def test_distinct_adapter_artifact_pairs_do_not_alias(self):
        trust = copy.deepcopy(self.trust)
        trust['policy']['scopes'] = [{'adapter': 'custom', 'prefix': 'scope/'},
                                    {'adapter': 'custom:scope/', 'prefix': 'item/'}]
        # The v2 grammar reserves the delimiter; ambiguous adapters are invalid.
        with self.assertRaisesRegex(ValueError, 'Invalid adapter identifier'):
            self.c.validate_trust(trust)

    def test_rollback_limit_pinned_checkpoint_detects_but_writer_does_not(self):
        req, apps = self.reserve()
        witness = self.c.checkpoint(self.store.events(), self.trust, self.keys['witness'], 'witness', now=103)
        # Model a local controller restoring an earlier valid database image.
        with contextlib.closing(sqlite3.connect(self.store.path)) as db:
            db.execute('DELETE FROM events')
            db.commit()
        self.store.reserve(req, apps, now=104)
        self.assertEqual(len(self.store.events()), 1)
        with self.assertRaises(ValueError):
            self.c.verify_events(self.store.events(), self.trust, witness)

    def test_stateless_witness_can_restart_without_previous_checkpoint(self):
        self.reserve()
        first = self.c.checkpoint(self.store.events(), self.trust, self.keys['witness'], 'witness', now=103)
        restarted = self.c.checkpoint([], self.trust, self.keys['witness'], 'witness', now=104)
        self.assertEqual(restarted['body']['sequence'], 0)
        self.assertIsNone(restarted['body']['previous'])
        self.c.verify_events([], self.trust, restarted)
        with self.assertRaises(ValueError):
            self.c.verify_events([], self.trust, first)

    def test_review_payload_cannot_be_first_seen_as_pr_event(self):
        repo = {'id': 123, 'full_name': 'fictional/test'}
        secret = b'independent-review-fixture-only'
        observer = GitHubObserver(self.store, repo, secret)
        payload = {'repository': repo, 'action': 'submitted',
                   'pull_request': {'id': 1, 'number': 7},
                   'review': {'id': 2, 'state': 'approved', 'commit_id': 'a'*40}}
        raw = self.c.canonical(payload)
        signature = 'sha256=' + hmac.new(secret, raw, hashlib.sha256).hexdigest()
        with self.assertRaises(ValueError):
            observer.ingest(raw, signature, 'attacker-first', 'pull_request')
        observer.ingest(raw, signature, 'actual-delivery', 'pull_request_review')
        self.assertEqual(len(self.store.events()), 1)
        data = self.store.events()[0]['body']['event']['data']
        self.assertEqual(data['subject']['commit_id'], 'a'*40)
