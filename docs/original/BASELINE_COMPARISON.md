# Source Study — user-provided ZIPs (2026-10-25)

The reference archives were inspected as supplied and **were not copied into the OIS-CAL source package**. Descriptions below are source-derived unless labeled as a design decision.

## 1. Stanford Trusted Timestamping (`timestamping-main.zip`)

- **License:** GNU Affero General Public License v3, confirmed in its `LICENSE` file.
- **README purpose:** RFC 3161 proof-of-existence timestamps for scientific data, directories and Git-based lab notebooks.
- **Implementation:** Bash scripts (`ttsStamp`, `ttsVerify`, etc.), browser/API integration, `post-commit` Git hooks and configurable TSA services.
- **File-hash convention:** SHA-256 content digest placed in an `sha256sum`-style `digest<two spaces>filename\n` manifest; that manifest is then SHA-256 hashed and sent to TSA(s). Directory manifest lines are sorted by digest in the source README.
- **Default authorities:** DigiCert, IdenTrust, GlobalSign, Sectigo, Microsoft and Apple, subject to configured endpoints and verification state. README notes intermittent Microsoft TSA verification errors.
- **Valuable lesson:** decouple private content from public time anchoring; persist exact timestamp tokens and validation material; reproducible manifest hashing matters.
- **Does not supply:** human approval, authenticated agent identity, protected write enforcement, independent persistent audit monitoring or mandatory actor accountability.
- **OIS-CAL decision:** adapt conceptual hash→receipt interfaces, not shell scripts or public-TSA assumptions. RFC 3161 will be an **optional witness adapter**.

## 2. Shiplog (`shiplog-main.zip`)

- **License:** MIT, confirmed in `LICENSE` (`Copyright (c) 2025 Shiplog Contributors`).
- **README scope:** Git/Bash deployment ledger; entries as Git commits under dedicated refs; logs may attach as Git notes. Commands for `run`, `write`, `verify`, `trust` and more.
- **Trust:** `.shiplog/trust.json` contains a threshold and maintainer roster; `.shiplog/policy.json` specifies author allowlists and release signature requirements. Documentation covers SSH/GPG signatures, trust changes, policies and server-side hooks.
- **GitHub integration:** example workflows and branch rulesets under `.github/workflows/` and `docs/examples/github`; `_shiplog/**` branch namespace and required checks used where custom refs are insufficient.
- **Important self-disclosed warning:** README's **“Dry dock”** section states an October 21, 2026 audit found P0 defects in trust-quorum/signature enforcement and server hooks, says many controls have been rebuilt and adversarial tests added, **but explicitly warns not to rely on Shiplog as one's only access-control system until release 0.5.0**. Shiplog is a useful design reference, not a validated security boundary for OIS.
- **OIS-CAL decision:** preserve ideas of append-only evidence, trusted roster, signer policy, offline verification and independent ref-protection; reject Git-as-foundational-storage architecture. Adopt a pluggable record format and off-platform witness.

## Clean-room-inspired rewrite decisions

1. Create new, minimal `oiscal` package independently; do not copy AGPL/MIT library code into it.
2. Define role-agnostic event messages that can bind a file, Git ref, DB row or remote API object.
3. Require separate human-approval signatures and a recorder signature; public keys external to journal.
4. Use independent signed checkpoints to detect rolling back a ledger.
5. Treat GitHub as a future adapter and private servers as first-class deployments.
6. State gaps honestly. Prototype does not prevent a malicious administrator/AI with direct write or private-key privileges.

## Legal / licensing posture

Referencing MIT and AGPL source concepts does not automatically impose those licenses on independently authored code. Importing/modifying protected source code later would require applicable copyright notices, source-offer obligations and/or other license compliance. **No OIS-CAL distribution license selected yet**; do not assume software license choice is dictated by the OIS document or by one of these reference projects.

## Exact source ZIP fingerprints (archive-level identification)

- `timestamping-main.zip`: SHA-256 `33499230b578ace2a0994027701e885fbae13e635756f1ba572cdf3f1c552b3b`, 145,055 bytes.
- `shiplog-main.zip`: SHA-256 `e628af03ae9b7b43e92d59b234904fc8058e45f92d90b25b08c17f5654c26533`, 450,549 bytes.
