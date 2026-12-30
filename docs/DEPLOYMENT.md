# Local/private-server deployment and key custody

## Provision explicitly

Generate one key per role on its controlling machine:

```bash
python -m oiscal keygen --private /secure/actor.private.pem --public /secure/actor.public.json
```

Repeat for approver, recorder and witness using separate users/machines. The command creates files exclusively, private PEM mode 0600, and refuses overwrite. PEM files are unencrypted at rest; use OS disk encryption, a secret store or a `Signer.sign(bytes)` HSM/remote implementation. Private-key path permissions alone do not isolate a same-user AI process. Never transmit private keys in an evidence bundle.

Create a trust JSON using the schema in `vectors/public-v2.json`, your own public keys/IDs, fresh ledger ID/tenant and explicit scopes/quorum. Do not use the vector's public identities for real operations. Pin the canonical trust SHA-256 out of band with all verifiers. Every registered actor has all policy scopes, subject to quorum approval; isolate ledgers for distinct entitlements.

Configure the broker:

```bash
python -m oiscal configure --state /var/lib/ois-cal/control \
  --root /srv/fictional-protected --trust /etc/ois-cal/trust.json \
  --recorder-key /secure/recorder.private.pem --recorder-id recorder
```

The managed root must already exist and be disjoint from evidence/key locations. Restrict parent directories and configuration to the recorder administrator. A writable managed root or ancestor still permits direct bypass; use mandatory permissions/OS policy for real mediation. Existing protected files are reported as untracked until there is an explicitly approved commitment; initial enrollment is not silently trusted.

Run `scan` for current integrity, `reconcile` for pending filesystem intents after crash, `status` for monitored root/ledger/expected artifacts, and `history` for complete event records. Use system scheduling only after an operator configures it; no background daemon is installed automatically. Evidence stays outside monitored Git repositories. Separate witness storage from recorder-controlled paths and administrative credentials.

## Rotation / revocation

The v2 trust document is immutable per ledger epoch. Altering it invalidates historical verification, by design. In-place key rotation and time-windowed revocation are **not implemented**.

Supported manual procedure: stop broker writes; export and independently witness the old epoch; preserve its pinned trust and checkpoints; provision new isolated keys and a fresh ledger ID/trust; independently distribute the new trust; record the preceding epoch's checkpoint digest in the new epoch's signed observation; retain and verify both epochs separately. A human must validate the continuity link out of band. Automated chain-of-epochs verification is future work. Do not delete old public keys or original history. Treat compromised-key history after the last reliable independent checkpoint as disputed, not automatically authentic.

## Evidence retention / time

Export canonical JSONL and public trust; have an independent witness issue a checkpoint using its persistent `--witness-state` database. Keep multiple immutable copies of checkpoints and trust fingerprints outside recorder custody. Exports are point-in-time snapshots; activity after that head is not covered. A fresh trust file from the same untrusted source does not establish independent verification.

No trusted absolute time guarantee exists. RFC 3161 may be added through the timestamp port later; it must verify TSA certificates/tokens and retain full validation material. Basic operation remains offline. No production server hardening, Windows filesystem broker, database adapter, remote signer service or WORM backend is shipped.

## Experimental deployment backlog (not installed)

See [experimental roadmap](ROADMAP_EXPERIMENTAL.md). Before treating this software as an enforcement deployment: provision actor, human-approver, recorder and witness **in different security principals/hosts**, distribute pinned public-trust material independently, verify backups/rollback under hostile restarts, and require the recorder to reconcile with an independently held witness high-water mark before writes. Retain secrets outside GitHub and AI-controlled execution contexts. In a disposable test environment, implement private TLS-terminated webhook ingress, HMAC secret rotation, delivery deduplication, durable spool/retry, replay prevention, rate limiting, outage handling, and periodic reconciliation. Do not infer any of these exist simply because local fixture and loopback tests pass. For private GitHub merge enforcement, require the platform feature, explicitly configure branch rules and independently demonstrate rejection at the merge boundary. Do not change repository visibility or use real OIS canon artifacts for testing.
