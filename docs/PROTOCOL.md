# OIS-CAL v2 wire protocol (application 0.2.0)

Experimental and non-canonical. Not wire-compatible with v0.1; original evidence remains in its original epoch and is not silently migrated/re-signed.

## Canonical bytes and signatures

UTF-8 JSON, lexicographically sorted Unicode code-point keys, compact separators, ASCII escaping (`ensure_ascii=True`), no floats/NaN/Infinity, integers within ±(2^53−1), no duplicate object keys. This is the specified OIS-CAL representation, **not a claim of RFC 8785/JCS compatibility**. Exported JSONL requires one canonical object per LF-terminated line. Bytes of protected artifacts are hashed without text normalization. `null` means absent; SHA-256 of empty bytes means an existing empty file.

Every signature envelope has exactly `v`, `role`, `key_id`, `body`, `signature`. The signing input is `b'OIS-CAL:envelope:v2\0'` followed by canonical JSON of the first four fields. Signature is strict base64 Ed25519. Hashes are lowercase SHA-256 hex. The event digest is SHA-256 of the **entire signed envelope**, including signature. It is derived, not a self-referential field inside the signed message. `vectors/public-v2.json` provides exact bytes/digests/signatures.

## Pinned trust and policy

Trust fields: `v=2`, `ledger_id`, `tenant`, `keys`, `policy`. Each key ID maps to one unique public key and exactly one role: actor, approver, recorder, witness. Reusing a public key across IDs/roles is rejected. This proves possession of configured keys; a steward must establish the human/organizational identity associated with them.

Policy fields: `id` (human-readable version), `approver_quorum`, `max_ttl`, and protected `scopes` of `{adapter,prefix}`. **Explicit v2 grant:** every registered actor may request create/replace/delete within all configured scopes, always requiring the configured quorum of distinct approver keys. There are no per-actor scope differences, dynamic policy evaluation, unsigned exceptions or self-approval. Use separate trust/ledger deployments if distinct actor entitlements are needed.

Adapter IDs match `[a-z][a-z0-9_-]{0,63}`. Scope prefixes end in `/`. Adapter-specific path validation is additional. Public artifact-map keys are `adapter:artifact`; delimiter-free adapter IDs make this encoding unambiguous. Filesystem paths are case-sensitive POSIX relative names; reject empty/dot/dot-dot segments, backslashes, NUL, symlinks and non-regular file targets.

## Signed initiating request and independent approval

Actor-signed body: `v`, `ledger_id`, `tenant`, `policy` (canonical policy digest), `request_id`, `actor` (must equal signing key ID), `adapter`, `artifact`, `operation`, `before`, `after`, `issued`, `expires`. Request ID has 8–100 ASCII alphanumeric/underscore/hyphen characters. Operation must agree with before/after state; no-ops fail. Expiry is checked against recorder-local time, not an independent trusted timestamp.

Approver-signed body: `v`, `request` (digest of the **signed** actor request), `ledger_id`, `tenant`, `policy`, `expires`. Binding to the entire request prevents substituting actor, target, bytes, operation, ledger or policy. Approvers must be distinct and meet quorum. Signed approvals travel in every intent event, enabling public verification independently of the recorder.

## Recorder event schema

Recorder-signed body fields: `v`, `ledger_id`, `tenant`, `trust` (digest of pinned complete trust), `seq` (strict positive integer), `prev` (prior signed envelope digest; 64 zeroes for genesis), `time` (nondecreasing integer Unix seconds), `event`.

Event identity is the unique pair `(ledger_id,seq)`; event digest is separately derived as above. **Time source for every v2 event is untrusted recorder-local wall clock.** The schema has no assertion of trusted UTC or RFC 3161 time. Requests bind both policy name/version indirectly via the policy digest and the trust digest.

Event variants, with exact fields:

| kind | Fields after kind | Semantics |
|---|---|---|
| change_intent | request, approvals | Fully authenticated and authorized request; consumes its ID before mutation |
| change_committed | request_id, observed | Observed equals authorized after hash; must match one pending intent |
| change_aborted | request_id, observed | Observed equals before state; nonce remains consumed |
| change_reconciled | request_id, observed | Crash reconciliation found after state; does not prove who caused it |
| change_denied | request_digest, reason | Refusal record, no authorization claim |
| observation | adapter, data, dedup | Recorder's signed observation; not an authorization grant |

SQLite `BEGIN IMMEDIATE` serializes full history validation, request reservation and append. Unique request IDs and observation dedup tokens are re-derived from signed history, not trusted mutable side tables. One pending intent per artifact. Local filesystem broker adds an operation lock across baseline validation, durable intent, atomic replacement and settlement. Filesystem and database mutation cannot be one transaction: unresolved intents persist for explicit reconciliation.

## Witness and verifier

Witness body: `v`, `ledger_id`, `trust`, `sequence`, `head`, `previous` (prior checkpoint digest or null), `time`. A witness signs only a publicly verified history consistent with the previous checkpoint. The CLI requires a separately retained stateful witness SQLite database; the low-level pure `checkpoint()` function requires callers to supply their previous checkpoint themselves.

Verifier checks strict structure, signatures/roles, chain continuity, namespaces/trust, exact authorization binding/quorum/expiry, duplicate requests, intent/settlement semantics, observation dedup, and retained checkpoint prefix. It returns pending intents and authorized latest file hashes. CLI verification exits 1 for unresolved intents, 2 for invalid evidence, 0 for valid settled evidence. It does not infer that observations are truthful or that no omitted events exist.

## Platform independence and extension ports

`core.py` and `verify.py` import no GitHub, Git, database writer or filesystem adapter. `Store` supplies a transactional journal; `Filesystem` supplies an artifact broker; `GitHubObserver` normalizes external claims. `interfaces.py` specifies signing, journal, artifact reader and future timestamp ports. A remote/HSM signer can implement `sign(bytes)` without releasing key material. Local PEM provisioning is only one implementation.

V2 deliberately fixes the wire crypto suite. Replacing the algorithm requires a new negotiated protocol/suite version and verifier support, not silently interpreting Ed25519 bytes as another algorithm. Other storage services can emit the same envelopes, but must preserve the reservation/ordering guarantees. RFC 3161 is a reserved port, not implemented. GitHub API review snapshots are recorder observations and cannot satisfy core signed approval requirements.
