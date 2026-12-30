import test_core
from oiscal.github_check import check_pr

class ReviewRecordingTests(test_core.CoreFixture):
    def test_denial_is_signed_observation_and_not_claimed_platform_block(self):
        from oiscal.github import GitHubObserver
        observer=GitHubObserver(self.store,{'id':123,'full_name':'fictional/test'},b'fixture-secret-not-a-real-secret')
        self.assertTrue(hasattr(observer,'record_decision'),'Decision recording port missing')
        decision={'allowed':False,'repository_id':123,'pr':1,'head_sha':'a'*40,'assurance':'github_api_review_evidence_not_core_signed_approval'}
        event=observer.record_decision(decision)
        self.assertEqual(event['body']['event']['data']['effect'],'advisory_no_platform_write')
        self.assertEqual(self.c.verify_events(self.store.events(),self.trust)['count'],1)
