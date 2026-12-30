# Contributing to Signed Audit Ledger

You can start with a question, a correction, or an experiment. If you’re building something for your own use, feel free to keep developing it in your fork.

## Where to start

Start with the [public example](docs/evidence/release-demo/report.json). A plain-language guide to its events, a clearer status message, or a compatibility test for a supported platform would all help reviewers.

For small fixes, feel free to send a pull request directly. For a larger change, [open an issue](https://github.com/orgxdata/signed-audit-ledger/issues) if you’d like feedback before you invest time in it.

## Send a change

1. [Fork the repository](https://github.com/orgxdata/signed-audit-ledger/fork) and create a branch for your change.
2. Keep the change focused. If it changes behavior, add a small example or test that shows what should happen.
3. Check the result locally. For documentation edits, preview the Markdown and check the links or commands you changed.
4. [Open a pull request](https://github.com/orgxdata/signed-audit-ledger/compare) from your branch to `orgxdata/signed-audit-ledger` on `main`. Describe what changed, why it helps, and what you checked. Mention anything you couldn’t run.

## Local checks

Start at the repository root in Bash. Use the Python version listed in the [README](README.md).

```bash
python -m unittest discover -s tests -p test_core.py -v
python -m unittest discover -s tests -p test_vectors.py -v
```

Install the [pinned dependencies](requirements.lock) first. The commands above run the portable checks. On Linux, run `python -m unittest discover -s tests -v` for the full suite. Report which platform and checks you used.

## Report a problem

For ordinary bugs, include the smallest example that reproduces the problem, what you expected, and what happened. Include the operating system and Python version when relevant.

Use fictional events and disposable test material. Keep private keys, credentials, and live webhook payloads out of examples. For changes to the event format, describe how existing exports will be read and what compatibility checks you ran.

Keep sensitive security reports out of public issues and pull requests. Use GitHub’s private vulnerability reporting option if the repository has it enabled.

[Back to the README](README.md) · [MIT License](LICENSE)
