# v0.1 audit and provenance

Audit date: 2026-10-25. This is an experimental implementation review, not certification or an OIS canon change.

## Retrieved baseline

Source: `OIS_CAL_Experimental_Prototype_v0.1_2026-10-25.zip` (prior private prototype archive).

SHA-256: `e60e11baf6dee851fc4e4d19827c8294f02c8bdc8da6589d301f810473bee2ed` (27,741 bytes). The original archive was read, not modified.

Read before architectural decisions: README, all Python implementation files, tests, pyproject, protocol draft, threat model, baseline comparison and adapter/deployment architecture. `python -m unittest discover -s tests -v` passed **12/12** in the original source directory.

## Findings

1. **Independent authorization cannot be verified from exported events.** Events contain only an approval digest, not the signed approval. The verifier validates recorder signatures but cannot reconstruct approval authority. Reproduced by writing an intent and commit signed only by the recorder, with an invented actor and all-zero approval digest: `verify_state` accepted both entries and the file. The recorder need not possess any human signature. This is within the original documented toy model, but does not meet v0.2 requirements.
2. **Actor identity is a string claim.** `actor_claim` has no authentication proof. A valid approval can bind a claim, but that does not prove the actor initiated the request.
3. **Replay validation and mutation are not transactional.** `gate_change` reads/checks history before the per-append lock. Two calls can both pass the replay check before either intent is written. The append lock protects individual lines, not operation reservation.
4. **Candidate bytes can change between validation and copying.** The source is hashed, then reopened for copying. The post-write hash detects a mismatch, but unauthorized bytes may already have been applied. Capture/verify immutable candidate bytes before mutation.
5. **Path checks have TOCTOU windows.** Resolving paths and checking symlinks does not prevent a writable directory from being substituted before a subsequent path-based open/replace.
6. **Approval scope lacks a ledger/tenant and pinned policy version.** Stronger request domain binding is needed to prevent cross-context reuse.
7. **All private keys and trust roots live together.** The CLI initializes human, recorder and witness keys in one directory. The role names do not provide process, user or host isolation.
8. **Checkpoint creation has no durable witness progression state.** A signer can issue conflicting or decreasing checkpoints. Existing witness verification catches differences against a retained checkpoint, but witness operation needs continuity checks.
9. **No GitHub ingestion, reconciliation or CI enforcement assistance.** Only a local adapter is present. Protocol/architecture documents accurately label these as planned.

## Retain / replace

Retain standard Ed25519/SHA-256 primitives, domain separation, signed checkpoints, content minimization and an offline portable protocol. Replace the journal write/authorization path with transactional reservation and append. Export independently verifiable evidence including signed authorization. Pin public trust independently and use distinct key files/roles. Add platform adapters without making platform-specific state mandatory in the protocol.

The core changes do not make operating-system isolation or independent key custody automatic. A malicious administrator, a stolen authority key, erased uncheckpointed suffixes, transient bypass-and-revert changes and inaccurate local wall clocks remain deployment concerns.

## Reference provenance

The original source study is preserved in `docs/original/BASELINE_COMPARISON.md`. Stanford Trusted Timestamping (AGPL-3.0) and Shiplog (MIT) are conceptual references only. No source from either reference project was incorporated during this implementation. The original source-study assertions are retained as historical analysis, not a new validation of either project.

## GitHub primary references checked during implementation

- https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries — HMAC-SHA256 over raw request body, constant-time comparison, keep webhook secret outside source.
- https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target — never execute untrusted PR code with privileged workflow credentials.
- https://docs.github.com/en/rest/branches/branch-protection — private-repository protection entitlement and administration-read requirements.
- https://docs.github.com/en/rest/repos/rules — active branch-rule observations and metadata-read requirements.

## Operational hygiene note

Private keys must never be included in source or evidence deliverables; any external storage used for private development artifacts or evidence custody must enforce strict least-privilege access controls.
