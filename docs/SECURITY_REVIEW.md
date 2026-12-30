# Independent AI security review — OIS-CAL v0.2 experiment

Date: 2026-10-25. Reviewer: a separate AI agent, not the implementation author. This is a bounded source review with local adversarial tests, **not certification, a penetration test of a deployment, or evidence of production protection**.

This review covered the v0.2 experimental implementation and v0.1 baseline audit during pre-publication development, with remediation and CI/configuration changes inspected before staging. No production source was changed by the reviewer. The reviewer added `tests/test_security_review.py`; the implementer subsequently adapted its namespace regression to the chosen identifier restriction.

## Scope and evidence

Read the implementation plan, v0.1 audit, every initial `oiscal/*.py` module, existing tests, new witness module, `.github/workflows/`, `.ois-cal/`, bootstrap script, dependency declarations, and ignore rules. Ran the initial complete suite: **47 tests passed**. Ran independent focused tests before remediation: **4 tests, 4 error cases** (one namespace case and three malformed-payload subcases); the two explicit trust-boundary demonstrations passed. Re-ran the same focused suite after remediation: **4 tests passed**. Also independently ran the two stateful-witness/grammar hardening tests: **2 passed**. A later added review-webhook path exposed one further first-arrival relabel failure (R4). After remediation, independently re-ran the complete focused review suite: **5 tests passed**, including the first-arrival relabel regression. Briefly checked final README, protocol, threat-model, and deployment claims against the implementation; their explicit experimental, rollback, key-custody, and advisory-CI limits are consistent with this review. The implementation author's broader test totals are separate evidence; they are not represented here as independent reviewer results.

No live GitHub repository, Actions run, webhook deployment, ruleset entitlement, account permissions, operating-system user isolation, or Windows host was exercised by this reviewer. No remote connected applications were used. Dependency source/build provenance and comprehensive vulnerability scanning were outside this review.

## Findings and dispositions

| ID | Severity in this experimental scope | Finding | Disposition |
|---|---|---|---|
| R1 | Medium, configuration-dependent | Adapter/artifact identity concatenation allowed namespace collisions | Fixed and independently regression-tested |
| R2 | Low | Authenticated malformed push payload could escape controlled error handling | Fixed and independently regression-tested |
| R3 | Medium operational gap | CLI witness could restart its checkpoint chain by omitting prior checkpoint | Stateful witness added; reviewed and hardening tests passed; low-level stateless primitive remains intentional |
| R4 | Low | First-arrival review webhook could be relabeled using its unsigned event header | Fixed and independently regression-tested |
| L1 | Material deployment limitation | Restored recorder history can accept an already-used authorization | Open by design; retained independent checkpoint detects divergence |
| L2 | Material deployment limitation | PR assistance is a point-in-time check and does not refresh on review changes | Open; do not treat workflow/ruleset templates as validated enforcement |

No approval-forgery or untrusted-PR-code execution bypass was established within the reviewed retained-history, pinned-trust paths. This statement is limited to the exercised cases, not a claim that no such bypass exists.

### R1 — ambiguous adapter/artifact namespace

At the initial commit, the portable core accepted arbitrary nonempty adapter names and indexed state as `adapter + ':' + artifact`. The distinct pairs `('custom', 'scope/:item/a')` and `('custom:scope/', 'item/a')` therefore shared one state key. With corresponding scopes, both requests could carry valid independent actor/approver signatures. Reserving one caused the other to fail as a concurrent pending artifact; settling one also contaminated the other pair's last-committed baseline. This was a namespace/state-isolation defect, not a forged human approval. The built-in `filesystem` and `github` names do not collide with each other.

Reproduction: configure those two adapter scopes, generate and approve a create request for each, reserve both at time 102. The second reservation raised `ValueError: Concurrent pending artifact`. The initial independent regression performed exactly that sequence.

Remediation: trust scopes, requests, and observations now require adapter names matching `[a-z][a-z0-9_-]{0,63}`. Reserving `:` for the separator makes the external state-key encoding unambiguous. The revised regression rejects the ambiguous trust configuration before any reservation. Existing normal adapter tests remained the implementer's verification responsibility.

### R2 — malformed authenticated push

At the initial commit, a push containing `commits: [null]`, `[7]`, or `["text"]` passed the top-level push checks and raised `AttributeError` at `commit.get(...)`. The HTTP handler did not catch this exception, so that request would terminate abnormally instead of receiving its intended structured rejection. Valid HMAC was required; no unauthenticated ledger insertion or process-wide crash was demonstrated.

Reproduction is preserved in `test_malformed_authenticated_push_is_controlled_rejection`: serialize a repository-bound push with each malformed `commits` value, calculate its fixture HMAC, call `GitHubObserver.ingest`, and require `ValueError` with no appended events. Before remediation all three subcases errored with `AttributeError`; afterward all pass.

Remediation validates the commit collection, each commit object, and each changed-path list before iteration. The check also bounds commit count and individual path length.

### R3 — witness progression state

Initially the CLI allowed `checkpoint` without `--previous`, even after the same witness key had already signed a longer history. The pure `checkpoint([], trust, key, id)` call could consequently sign a fresh sequence-zero checkpoint. A recipient retaining only the newly supplied checkpoint would accept the empty history; a recipient retaining the earlier independent checkpoint rejects it.

The implementer added `Witness.issue`, which serializes updates in a separate SQLite transaction, loads the previously committed checkpoint automatically, and verifies extension before updating state. The CLI now requires `--witness-state`. Source inspection confirms that callers cannot omit the previous checkpoint through this CLI path. The lower-level pure function remains stateless, and the independent regression intentionally demonstrates that limitation. The witness database and key must remain outside recorder custody; deleting/restoring the witness database can still reset its memory. This design does not provide a hardware monotonic counter or independent network witness.

### R4 — first-arrival review-event relabeling

Review webhook support was added during the review. An actual review payload contains both `pull_request` and `review` objects. A captured authentic body and HMAC could therefore be submitted first with an unsigned `X-GitHub-Event: pull_request` header and a new delivery ID. Initial handling accepted it, retained only the pull-request subject, and payload deduplication suppressed the later correctly labeled review delivery. This loses review observation metadata; it does not manufacture a core approval or alter the API-based PR decision.

Reproduction: `test_review_payload_cannot_be_first_seen_as_pr_event` submits a fixture containing both signed subject objects under the wrong header, requires rejection, then submits it under `pull_request_review` and checks that the review commit remains recorded. The first run failed because the mislabeled request was accepted. The generic `repository` mapping of a `changes` object also requires caution because `changes` can accompany other event types. Header compatibility must consider all signed subject fields, not merely whether the requested one is present.

Remediation derives one supported classification from authenticated body structure before accepting the header or checking deduplication. `review` takes precedence over `pull_request`, and specific subjects precede generic `changes`. Independently inspected this change and re-ran the focused suite: the wrong-header first delivery is rejected, the legitimate review delivery is retained with its commit ID, and all **5 focused tests pass**. This remains structural classification of supported events, not an assurance that every GitHub event type is supported.

### L1 — recorder rollback and replay boundary

Reproduction preserved in `test_rollback_limit_pinned_checkpoint_detects_but_writer_does_not`: reserve a signed request, retain its checkpoint, delete recorder events to simulate restoring an earlier valid database image, and reserve the same request at a later time within its TTL. The writer accepts it because consumed request IDs are reconstructed only from the current database. Verification against the retained original checkpoint rejects the divergent replacement.

Transactional replay rejection works within retained history and across normal concurrent reservations/restarts. It does **not** prevent an administrator from restoring history and replaying authorization. Recorder append does not consult the independent witness. Advertise this as offline rollback detection against retained checkpoints, not mandatory online rollback prevention. Uncheckpointed erased suffixes and replaced trust/checkpoint inputs remain additional limits.

### L2 — stale PR decisions and unvalidated GitHub enforcement

`protected-change.yml` triggers on PR opened/synchronize/reopened/ready-for-review events. Approval submission, dismissal, and change requests do not trigger it. A failing check can remain stale after approval; a successful check can remain stale after the permitted review is dismissed. `run_check` rechecks head/base/file-count/state around API reads, but does not provide an atomic GitHub approval-and-merge transaction. Manual reruns also do not remove the time-of-check gap.

The ruleset template names the `protected-change` context without pinning an integration ID. The trusted-base `pull_request_target` workflow's check association and required-check behavior have not been validated against a live PR. Native protection rules, feature entitlement, administrator/bypass capability, and the real account's ability to post matching status contexts must therefore be tested before any enforcement claim. These are deployment blockers for claiming protection, not blockers to shipping a clearly labeled experimental advisory template.

## Positive controls observed

- Actor and approver signatures bind the exact request, including ledger, tenant, policy, artifact, digests, request ID, and expiry. Role substitution and duplicated approvers are rejected. Distinct configured public keys are required.
- SQLite `BEGIN IMMEDIATE` couples reservation and full signed-history validation. Pending operations remain visible and cannot settle twice. Filesystem failures after reservation do not silently consume a fresh retry.
- Offline verification imports no writer or platform adapter and requires no private key. It validates core authorization, chain integrity, and a supplied checkpoint; it does not inspect live artifacts or establish a real human's informed consent.
- Filesystem traversal and symlink paths are rejected; descriptor-relative traversal and replacement reduce path substitution exposure. Directory renames by an adversary with filesystem write rights and bypass/revert activity remain outside an OS permission boundary. No claim of mandatory mediation is supported.
- Raw-body HMAC and payload-hash deduplication address changed unsigned delivery headers. GitHub observations remain recorder-signed statements about shared-secret/API evidence, not publicly verifiable GitHub actor signatures.
- The privileged PR workflow checks out the base SHA, runs the standard-library checker under `python -I`, disables persisted checkout credentials, uses read permissions, and contains no PR-code checkout or execution. Actions are pinned by commit. The separate ordinary test workflow executes PR code without provisioned authority keys; demo keys are fictional and only public evidence paths are uploaded.
- Source/configuration reviewed contains fixture secrets and placeholder IDs, not provisioned authority private keys or a live webhook/token secret. This is a source inspection, not a guarantee about future commits or hidden external configuration.

## Reproduce the independent checks

From the repository root:

```sh
python -m unittest discover -s tests -p test_security_review.py -v
```

The original two corrected-behavior tests and the added review-relabel regression check rejection behavior; two tests deliberately demonstrate the remaining rollback/stateless-primitive limits. Passing these tests does not mean those limits disappeared. Preserve separately pinned trust, externally retained checkpoints, and distinct operational custody when interpreting any exported evidence.

## Subsequent GitHub sandbox validation (not an independent review extension)

After the bounded independent AI review, a GitHub Actions workflow in a private development sandbox verified passing Linux (58 tests, 9-scenario demo, public-only verification) and Windows (13 core + 2 vector tests) runs, and an intentionally unapproved protected-change pull request failed its trusted-base `pull_request_target` gate with `exact_head_human_approval_required`. That observation validated *advisory* denial only, not prevention of merge, not cryptographic human authorization, and not reviewer independence. Private-repository rulesets were not enabled due to GitHub plan restrictions, and no live webhook ingress, independent human approver, or separate witness host was deployed. Findings L1 (recorder rollback) and L2 (stale advisory checks) remain open. No production security certification is implied.
