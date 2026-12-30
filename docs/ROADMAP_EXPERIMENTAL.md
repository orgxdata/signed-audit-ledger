# OIS-CAL experimental implementation and security roadmap

**Scope:** OIS-CAL v0.2 experimental demonstration; does not amend or supersede approved OIS v5.0. Work is not production deployment. See [test report](TEST_REPORT.md) and [security review](SECURITY_REVIEW.md).

## Verified delivered

- [x] Implemented the v0.2 portable core, independent verifier, POSIX local broker, GitHub observer/checker, and CI workflows.
- [x] Passed Linux unit tests/demo/verifier (58 tests) and Windows core/vector/adapter regression tests.
- [x] Exercised an intentionally unapproved GitHub protected-file PR in a private development sandbox and observed the expected advisory denial (`exact_head_human_approval_required`).
- [x] Documented unproven merge enforcement, plan boundary, and residual threat model.

## P0 — GitHub enforcement, **external prerequisite**

- [ ] Ensure the target repository has an account plan or visibility/permission configuration supporting enforceable branch rules.
- [ ] Read back actual active `main` protection/ruleset after configuration. Set exact required status/check identity and fail-closed review/approval settings with measured bypass policy; do not equate committed `.ois-cal/ruleset.json` with configured protection.
- [ ] Confirm that an unauthorized protected-file PR is **actually non-mergeable at GitHub's merge boundary**, rather than merely displaying red CI. Avoid merging the negative test. Verify that a stale pass cannot survive review withdrawal, head updates, or changes in approver role.
- [ ] Use a genuinely distinct, authorized human reviewer for a positive exact-head approval test; do not add collaborators without explicit approval and do not simulate an independent human with one account.

## P1 — independent cryptographic custody and recorder

- [ ] Separate actor, human approver, recorder, and checkpoint witness principals/hosts; generate new independent keys outside AI-accessible paths. No secrets in repo, Actions or exported evidence.
- [ ] Pin public trust off-repo; store signed ledger, high-water checkpoints and append-only/immutable backups under separated administration with recovery testing.
- [ ] Address demonstrated recorder rollback weakness by requiring online witness-backed high-water admission (or equivalent remote transaction boundary); test replay after DB restore, key compromise drill and partition behavior.
- [ ] Document key loss, rotation/revocation across epochs and independently validated recovery, including where original historical evidence is retained.

## P1 — live GitHub observer and ingress

- [ ] Provision controlled, private TLS ingress for GitHub webhooks, HMAC body verification, secret rotation, bounded requests, durable queue, replay/delivery deduplication, retry/backoff, resource limits and monitoring.
- [ ] Store recorder evidence off GitHub; reconcile with GitHub API snapshots on an explicit schedule, including after webhook outage. Test missing/reordered/duplicate delivery, forced-push and protection/ruleset drift.
- [ ] Re-run mixed filesystem/GitHub evidence verification with a separate public-only verifier against independently pinned trust and retained witness checkpoint; disclose any attribution gaps.
- [ ] Record real test delivery IDs and redacted logs in a durable off-repo source, not merely expiring workflow artifacts.

## P2 — hardening prior to security review

- [ ] Recheck action dependency pins and vulnerability/secret scanning; evaluate GitHub check spoofing/stale-review threats and centralized checks.
- [ ] Test installer/CI from a clean environment and supported Python versions; keep Windows core support explicitly scoped.
- [ ] Obtain an independent security and operational review of deployed trust boundaries. Local AI source review is not certification.

## Release gate

Do not mark "enforcement complete", "production-ready", or "OIS v5.0 canonical" without owner approval plus hard evidence for all relevant controls. A private sandbox that has passing tests and a red PR gate is **functional but advisory-only** until separately enforced and witnessed.
