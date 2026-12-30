# Test execution report

OIS-CAL 0.2.0 — experimental cryptographic accountability demonstration (non-canonical).

## Verified results (staging validation — Python 3.12.10 on Windows)

Executed inside a clean virtual environment using the pinned dependencies in `requirements.lock` (`cryptography==50.0.2`, `cffi==2.1.1`, `pycparser==3.11`):

- `python -m compileall -q oiscal tests scripts`: **exit 0**.
- `python -m unittest discover -s tests -p test_core.py -v`: **13 / 13 passed** (matches the Windows CI job in `.github/workflows/tests.yml`).
- `python -m unittest discover -s tests -p test_vectors.py -v`: **2 / 2 passed** (golden public vectors, canonical JSON encoding, Ed25519 signatures, mixed-adapter verification).
- Cross-platform suite (`PYTHONPATH=.;tests python -m unittest -v test_core test_vectors test_github test_github_check test_hardening test_ingress test_review_recording test_security_review`): **45 / 45 passed** in ~4.5s.
- Public-only offline verification of the bundled demonstration evidence (`python -m oiscal.verify --events docs/evidence/release-demo/events.jsonl --trust docs/evidence/release-demo/trust.json --checkpoint docs/evidence/release-demo/checkpoint.json`): **exit 0**, `integrity_valid: true`, `operations_settled: true`, `witness_checked: true` (14 signed events across `filesystem` and `github` adapters).
- Negative tamper test (mutating a copy of `docs/evidence/release-demo/events.jsonl` and running `oiscal.verify`): **exit 2**, `integrity_valid: false`, `error: "Invalid signature"`.
- Key generation (`python -m oiscal keygen`): **exit 0**, exclusively creates private PEM and public JSON.

## Platform scope (POSIX vs Windows)

- **POSIX (Linux / macOS — full 58-test suite):** All 10 test modules (58 tests), including `test_filesystem.py` (9 tests) and `test_application.py` (4 tests, running the 9-scenario local demo), require POSIX filesystem primitives (`fcntl.flock`, `dir_fd`, `O_NOFOLLOW`) implemented in `oiscal/filesystem.py`. GitHub Actions `.github/workflows/tests.yml` runs the full 58-test Linux suite, the 9-scenario offline demo, and public-only verification on `ubuntu-latest`.
- **Windows:** The portable cryptographic core, SQLite transactional store, stateful witness, standalone public-only verifier, golden vectors, GitHub webhook/HMAC/HTTP ingress, and GitHub review-gate logic are cross-platform (45 / 45 tests passing). The 13 POSIX-only broker/demo tests (`test_filesystem.py` and `test_application.py`) intentionally require POSIX and fail with `ModuleNotFoundError: No module named 'fcntl'` on Windows.

## Coverage summary

Authorized local writes, refusal with signed denial, out-of-workflow modification detection, tampered ledger failure, retained-checkpoint rollback/truncation detection, forged/replayed approval refusal, concurrent reservation, crash reconciliation, path traversal/symlink rejection, malformed authenticated webhook rejection, HMAC-SHA256 verification (including GitHub's official test vector), loopback HTTP deduplication, missing-delivery API reconciliation fixtures, exact-head human review authorization fixtures, and mixed-adapter public verification.

## Independent AI security review

An independent bounded source review and adversarial test pass (`tests/test_security_review.py`) reproduced and verified fixes for findings R1–R4 and documented open operational boundaries L1–L2. See [docs/SECURITY_REVIEW.md](SECURITY_REVIEW.md). This is not external security certification.

## Remaining security limits

An administrator with host privileges can bypass the local file broker or restore an earlier recorder database; retained independent checkpoints detect divergence offline, but recorder append does not consult witness high-water state (L1). GitHub PR checks are advisory unless enforceable platform rules require them, and review changes can leave stale check results (L2). Private keys are local unencrypted PEM files; isolated OS custody/HSMs and trusted timestamp authorities are deployment responsibilities outside this demonstration.
