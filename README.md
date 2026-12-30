# ![Signed Audit Ledger — OIS-CAL by ORGXDATA](docs/assets/signed-ledger.svg)

**Can a reviewer check a change history without access to the system that recorded it?** OIS-CAL packages signed events, public keys, and a witness checkpoint so another person can verify the record offline.

**Python 3.11+** · v0.2.0 experimental demo · [MIT](LICENSE)

[Quick start](#quick-start) · [Reading the result](#reading-the-result) · [How it works](#how-it-works) · [Limits](#limits) · [Documentation](#documentation) · [Contributing](#contributing)

## Quick start

Verify the [included evidence bundle](docs/evidence/release-demo) on Linux, macOS, or Windows. From the repository root, install the pinned dependencies in an active virtual environment. Verification then runs offline with public keys.

```bash
python -m pip install -r requirements.lock
```

```bash
python -m oiscal.verify --events docs/evidence/release-demo/events.jsonl --trust docs/evidence/release-demo/trust.json --checkpoint docs/evidence/release-demo/checkpoint.json
```

The verifier reports 14 events and no pending operations. Here’s an excerpt.

```json
{
  "count": 14,
  "pending": [],
  "witness_checked": true,
  "integrity_valid": true,
  "operations_settled": true
}
```

## Reading the result

**A valid log can contain a denied action.** In the [sample scenarios](docs/evidence/release-demo/report.json), the broker rejects an unauthorized proposal and records the refusal. That denial belongs in the history alongside approved changes.

| Output | What the reviewer learns |
| --- | --- |
| `integrity_valid` | The recorded history passed verification against the supplied trust configuration. |
| `operations_settled` | No recorded operation remains pending. |
| `witness_checked` | The verifier checked the supplied witness checkpoint. |
| `latest` | The hashes the ledger expects for managed files. The verifier never opens those live files. |

For scripts, exit code `0` means valid and settled, `1` means an intent remains pending, and `2` means verification failed.

## How it works

The **Cryptographic Accountability Ledger** assigns four roles to a proposed change.

| Role | Responsibility |
| --- | --- |
| Actor | Signs a request that identifies the intended change. |
| Approver | Signs approval for that exact request. |
| Recorder | Records the decision and outcome in a signed event history. |
| Witness | Signs a checkpoint that a reviewer can retain separately. |

The [filesystem broker](oiscal/filesystem.py) manages local changes. The [GitHub observer](oiscal/github.py) records repository events. Both feed the same [offline verifier](oiscal/verify.py).

<details>
<summary><strong>Generate a fresh demonstration on Linux or macOS</strong></summary>

Choose a new directory outside the checkout for each run. The demo creates disposable, unencrypted private keys on the same machine. Keep them local. Share only the exported public evidence if another reviewer needs it.

```bash
python -m oiscal demo --directory ../oiscal-example
```

Review `../oiscal-example/report.json` for nine scenarios covering local changes and simulated GitHub events. To verify your export, rerun the quick-start command with all three paths under `../oiscal-example/evidence/`.

</details>

<details>
<summary><strong>Run the tests</strong></summary>

On Linux, run the full suite from the repository root.

```bash
python -m unittest discover -s tests -v
```

For the portable checks used by Windows CI, run the core tests and public test vectors.

```bash
python -m unittest discover -s tests -p test_core.py -v
python -m unittest discover -s tests -p test_vectors.py -v
```

[CI workflow](.github/workflows/tests.yml) · [Test report](docs/TEST_REPORT.md) · [Public test vectors](vectors/public-v2.json)

</details>

## Limits

The sample simulates all signers on one host and uses fictional GitHub events. Its trust file travels with the sample. For independent review, the reviewer needs a trusted copy of the public keys and a separately retained checkpoint.

The recorder uses its local clock and does not consult the witness before every append. Someone with direct write access can edit managed files outside the broker. GitHub checks depend on branch rules and may become stale after review changes.

This experiment is separate from canonical OIS v5.0. Read the [threat model](docs/THREAT_MODEL.md) and [security review](docs/SECURITY_REVIEW.md) before evaluating it for other uses.

## Documentation

[Protocol](docs/PROTOCOL.md) · [GitHub integration](docs/GITHUB.md) · [Deployment notes](docs/DEPLOYMENT.md) · [Roadmap](docs/ROADMAP_EXPERIMENTAL.md) · [Third-party licenses](docs/LICENSE_AND_DEPENDENCIES.md)

## Contributing

**Fork it and make it your own.** Build a different way to read the ledger, explore another event source, or improve the verification tools. You’re welcome to take the project in a different direction, whether or not you send changes back.

**Looking for a first contribution?** Turn the sample verifier output into a short explanation of what a reviewer can conclude from a recorded denial.

If you’d like to share your work, [open an issue](https://github.com/orgxdata/signed-audit-ledger/issues) or send a pull request. Documentation fixes, questions, and examples are welcome too.

[Fork this repository](https://github.com/orgxdata/signed-audit-ledger/fork) · [Contribution guide](CONTRIBUTING.md) · [Pull requests](https://github.com/orgxdata/signed-audit-ledger/pulls)

[MIT License](LICENSE) © 2026 Nickolas Susco II
