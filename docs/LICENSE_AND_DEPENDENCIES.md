# Licensing and dependency review

This repository is released under the **MIT License** (see [`LICENSE`](../LICENSE)), which is compatible with all runtime and build dependencies listed below. External OIS governance document licensing is separate and not affected by this repository's MIT License.

The original v0.1 prototype was independently authored. Its supplied baseline comparison is preserved under `docs/original/BASELINE_COMPARISON.md`, including the exact Stanford Trusted Timestamping and Shiplog archive hashes. Stanford's AGPL-3.0 and Shiplog's MIT source code were not incorporated into this implementation. Conceptual influence is recorded; do not import AGPL code later without an explicit licensing review.

## Runtime/build inventory observed in this environment

| Component | Version | Installed metadata license | Use |
|---|---|---|---|
| Python | 3.12.14 | Python/PSF licensing | Standard library, CLI, HTTP, JSON, hashing |
| SQLite | 3.53.1 | Public domain project | Transactional local evidence and witness state |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause | Ed25519 and PEM serialization |
| cffi | 2.1.1 | MIT-0 | cryptography dependency |
| pycparser | 3.11 | BSD-3-Clause | cffi dependency |
| setuptools | 84.1.0 | MIT | Build backend |

`requirements.lock` pins tested Python package versions; it is not a wheel hash lock or full reproducible OS image. A GitHub runner's OS/Python/OpenSSL may differ. `pyproject.toml` pins the build backend and cryptography. No hand-written cryptographic primitives are used. No separate security advisory scanner/SBOM tool was available/run; version pinning and unit tests are not a dependency vulnerability certification. The official cryptography 50.0.2 documentation/release history was checked during implementation.

GitHub Actions references are pinned to immutable commits: actions/checkout `11bd71901bbe5b1630ceea73d27597364c9af683`, actions/upload-artifact `ea165f8d65b6e75b540449e92b4886f43607fa02`. These execute third-party action code in CI; pinning reduces tag drift but does not constitute a source audit. No GitHub Actions run occurred in this environment. Review/update pins and scan dependencies before a production deployment.

## No secret material in deliverables

Private keys are generated at runtime into explicit external paths or ephemeral test directories. Golden vectors contain only public keys, signatures and fictional metadata. Evidence bundles contain no private key PEMs or protected file content. The release archive is created from tracked git files, not a recursive copy of the working directory. The entire demo directory must never be packaged: it intentionally contains simulated signing keys for local testing.
