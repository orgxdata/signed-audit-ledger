import copy
import importlib
import unittest


class GitHubCheckTests(unittest.TestCase):
    def setUp(self):
        try: self.m = importlib.import_module('oiscal.github_check')
        except ImportError: self.fail('trusted-base PR gate not implemented')
        self.pr = {'number': 7, 'state': 'open', 'draft': False, 'changed_files': 1,
                   'user': {'id': 30}, 'head': {'sha': 'a'*40},
                   'base': {'sha': 'b'*40, 'ref': 'main', 'repo': {'id': 123, 'full_name': 'fictional/test'}}}
        self.files = [{'filename': 'policy/a.txt', 'status': 'modified', 'sha': 'c'*40}]
        self.reviews = [{'id': 1, 'state': 'APPROVED', 'commit_id': 'a'*40, 'submitted_at': '2026-10-25T12:00:00Z', 'user': {'id': 20, 'login': 'steward', 'type': 'User'}}]
        self.policy = {'v': 1, 'repository_id': 123, 'repository': 'fictional/test', 'base_branch': 'main',
                       'protected_prefixes': ['policy/', '.github/'], 'approver_ids': [20], 'quorum': 1}

    def check(self): return self.m.check_pr(self.pr, self.files, self.reviews, self.policy)

    def test_approved_exact_head_passes_with_content_manifest(self):
        r = self.check()
        self.assertTrue(r['allowed'])
        self.assertEqual(r['head_sha'], 'a'*40)
        self.assertEqual(r['approver_ids'], [20])
        self.assertEqual(len(r['manifest_sha256']), 64)
        self.assertEqual(r['assurance'], 'github_api_review_evidence_not_core_signed_approval')

    def test_unauthorized_and_self_approval_and_bot_denied(self):
        for field, value in [('id', 99), ('id', 30), ('type', 'Bot')]:
            with self.subTest(field=field, value=value):
                original = copy.deepcopy(self.reviews)
                self.reviews[0]['user'][field] = value
                self.assertFalse(self.check()['allowed'])
                self.reviews = original

    def test_stale_head_and_dismissed_review_denied(self):
        self.reviews[0]['commit_id'] = 'd'*40
        self.assertFalse(self.check()['allowed'])
        self.reviews[0]['commit_id'] = 'a'*40
        dismissed = copy.deepcopy(self.reviews[0])
        dismissed.update(id=2, state='DISMISSED', submitted_at='2026-10-25T13:00:00Z')
        self.reviews.append(dismissed)
        self.assertFalse(self.check()['allowed'])

    def test_comment_does_not_erase_approval_but_request_changes_does(self):
        review = copy.deepcopy(self.reviews[0]); review.update(id=2, state='COMMENTED', submitted_at='2026-10-25T13:00:00Z')
        self.reviews.append(review)
        self.assertTrue(self.check()['allowed'])
        review['state'] = 'CHANGES_REQUESTED'
        self.assertFalse(self.check()['allowed'])

    def test_rename_away_from_protection_still_requires_approval(self):
        self.files[0].update(filename='public/a', previous_filename='policy/a.txt', status='renamed')
        self.reviews = []
        self.assertFalse(self.check()['allowed'])

    def test_missing_files_incomplete_api_and_repository_substitution_rejected(self):
        self.pr['changed_files'] = 2
        with self.assertRaises(ValueError): self.check()
        self.pr['changed_files'] = 1
        self.pr['base']['repo']['id'] = 999
        with self.assertRaises(ValueError): self.check()

    def test_unknown_status_and_ambiguous_paths_rejected(self):
        for field, value in [('status', 'surprise'), ('filename', '../policy/a'), ('filename', 'policy//a')]:
            original = copy.deepcopy(self.files)
            self.files[0][field] = value
            with self.assertRaises(ValueError): self.check()
            self.files = original

    def test_head_race_rejected_by_online_gate(self):
        outer = self
        class FakeAPI:
            def __init__(self): self.reads = 0
            def get(self, path):
                self.reads += 1
                result = copy.deepcopy(outer.pr)
                if self.reads > 1: result['head']['sha'] = 'f'*40
                return result
            def paginated(self, path, **kw):
                return outer.files if '/files' in path else outer.reviews
        with self.assertRaises(ValueError): self.m.run_check(FakeAPI(), 7, self.policy, 'a'*40)
