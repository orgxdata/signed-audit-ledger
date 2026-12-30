# Threat model and limitations

This is a breakable experimental application, not a security certification or canonical OIS requirement.

## Real controls implemented

- Ed25519 key-possession authentication, distinct roles and independently verifiable quorum approvals bound to exact signed requests.
- Tenant/ledger/policy binding, expiry, durable one-use reservations, serialized writes, strict JSON/schema checks, signed hash chain and checkpoint verification.
- Stateful witness issuance remembers prior head in its own SQLite database; supplied history cannot retreat behind that head.
- POSIX dirfd/O_NOFOLLOW path traversal, atomic replacement and fsync; durable pre-write intent and explicit crash reconciliation.
- GitHub raw-body HMAC-SHA256, constant-time comparison, repository-ID/name binding, delivery/payload dedup, bounded loopback HTTP receiver, read-only API client refusing redirects.
- Trusted-base CI gate, exact PR-head human review, author/bot exclusion, stale/dismissed review rejection, file-list count reconciliation and fail-closed API limits.
- Public-only offline verifier and evidence exports without private signing keys or protected file bytes.

## Boundaries you must not mistake for stronger protection

| Threat / condition | What happens / what remains |
|---|---|
| Agent has direct filesystem write permission | Can bypass broker; scan detects persisting differences. Transient edit-and-revert can be missed. No universal attribution. |
| Root/admin controls host, policy, evidence and keys | Can defeat local controls. OS/service separation and external custody are required. Dirfd protection is not a defense against full root control, writable ancestor/root remapping or arbitrary concurrent external writes. |
| Recorder DB is restored to an earlier valid state | Writer accepts the valid prefix and can reuse an erased request. A retained checkpoint detects divergence/truncation; online prevention needs witness-backed high-water admission or a remote transactional recorder. |
| Recorder key stolen | Cannot invent approver/actor signatures, but can suppress observations, backdate local time, append false observations and fork an unwitnessed suffix. |
| Approver key stolen | Signatures no longer prove human intent. Human identity, informed consent and key custody are operational controls. |
| Witness key or DB compromised/rolled back | Stateful issuer memory can be reset. Independently retain earlier checkpoints and pinned trust; multiple witnesses/gossip are future work. |
| Evidence and supplied trust/checkpoint all replaced | A self-contained forged bundle may validate under attacker-selected keys. Trust roots/checkpoints must be pinned independently. |
| Recorder clock wrong/rolled back | Append rejects time regression within retained history, but signatures do not prove calendar time. No trusted timestamp authority is implemented. |
| Crash after file write before settlement | Intent remains pending; reconciliation records observed state, not proven causation. It never blindly retries the write. |
| GitHub webhook missing / absent receiver | Periodic snapshots detect retained state changes, not every intermediate event or failed attempt. No automatic scheduler/hosted service is deployed. |
| HMAC secret stolen | Anyone possessing it can fabricate accepted GitHub webhook claims. HMAC authenticates shared-secret possession, not a particular person or an independently verifiable GitHub signature. |
| GitHub admin disables protections / direct-writes / deletes repo | Observer may detect subsequent state if it still has access; it cannot guarantee capture or prevention. Evidence/witness must be outside GitHub. |
| Private plan lacks rulesets/protection or API permission | Setup/reconciliation reports unavailable; never interprets unavailable policy as no policy. No public-repo workaround is used. |
| Named CI check spoofed, stale review result, alternate branch | Passing status is not unforgeable authorization. Required-check association and ruleset behavior have not been live validated. Centrally managed required workflows/dedicated App checks are a production priority. |
| Untrusted PR changes scripts/workflows | Gate checks out base SHA and executes only its stdlib script with a read-only token. Ordinary test workflow runs PR code without authoritative keys; its outputs are not authoritative evidence. |
| Review submitted/dismissed after check | Gate does not auto-refresh on review events. Rerun after review changes; independent recorder should fetch fresh review state. Stale status is a known enforcement-assistance limitation. |
| Large inputs/event flood/storage exhaustion | HTTP/API payloads bounded; no production rate-limiter, quota, WORM backend, log compaction or service isolation. Linear full-ledger verification per append is unsuitable for high throughput. File reads can consume memory proportional to file size. |
| Secret metadata | No protected bytes or commit-message bodies are exported. IDs, paths, hashes, review/policy metadata can still be sensitive or reveal low-entropy content. Restrict evidence access; do not use secret-bearing names. |

## Failure behavior

Local broker fails closed before mutation if authentication, authorization, baseline validation, reservation or evidence write fails. A crash/I/O error after durable intent may leave changed content and a pending event: this is explicitly visible, not transactional rollback. GitHub gate returns failure on incomplete data. Observer failures cannot prevent GitHub activity; unavailable snapshots are logged as incomplete.

The local HTTP server binds only 127.0.0.1, uses bounded bodies and socket timeouts, and is intended for controlled testing. It is not a hardened Internet service. To receive real GitHub deliveries, separately operated TLS ingress, authentication controls, rate limits, durable queues, monitoring and a lifecycle-managed recorder are required. No tunnel/public endpoint/production deployment is created by this package.

## Separation and rotation

Demo roles are separate files under one user: simulated isolation only. Real actor, approver, recorder and witness processes need separate OS users/hosts and permissions, and approvers should use hardware-backed or offline keys. No human-approval or authoritative recorder key belongs in a repository or PR runner. See DEPLOYMENT.md for epoch rotation and retention.

## GitHub enforcement boundary

The GitHub adapter's advisory pull-request gate refuses unauthorized protected-file proposals (`exact_head_human_approval_required`), but a failing Actions check does **not** by itself prevent merging unless enforceable repository branch rules or rulesets require it. Positive independent human review, deployed TLS webhook ingress, and out-of-repo independent witness/recorder custody remain operational deployment responsibilities outside this demonstration repository.
