# GitHub sandbox setup and test guide

**Template configuration note:** `.ois-cal/github-observer.json`, `.ois-cal/review-policy.json`, and `.ois-cal/ruleset.json` are unconfigured templates (`repository_id: 0`, `OWNER/REPO`, empty `approver_ids`). By design, `oiscal/github_check.py` fails closed until you configure a real repository ID and allowlisted human reviewer IDs (either manually or via `scripts/bootstrap_github.py` for a new private sandbox). In prior private sandbox validation, the trusted-base PR gate returned the intended advisory denial (`exact_head_human_approval_required`) for an unapproved protected-file PR, while branch protection remained unenforced because GitHub's private-repository rulesets API requires GitHub Pro or a public repository. No public webhook ingress or separately administered signer/recorder/witness deployment is included here. Read [roadmap](ROADMAP_EXPERIMENTAL.md).

## Create only a new private sandbox

On a workstation with authenticated GitHub CLI and Git push access, from a clean committed checkout:

```bash
python scripts/bootstrap_github.py --name ois-cal-sandbox --ruleset
```

The script accepts only `ois-cal-sandbox` or suffixed variations; POST creates a new private repo, refuses an existing `sandbox` remote, validates returned identity/privacy, fills repository ID and human approver ID, commits only those configuration files, and pushes HEAD to new `main`. It never targets existing canonical repositories. If creation/push partially fails, inspect the newly created repo before retrying; do not blindly rerun. A ruleset permission/plan failure is explicitly reported as **not enforced**. No credentials are generated or printed.

GitHub private branch protection/rulesets depend on account plan and permissions. Never switch the repo public to work around that. Verify repo visibility, workflow results and active rules in GitHub. The included ruleset is a testing configuration, not a live-validated prevention guarantee. The `protected-change` checker failed appropriately for an unauthorized live PR, but **the required-check context and merge blocking have not been validated**; GitHub-native named checks can be spoofed or stale. A production design needs dedicated App checks/centrally controlled required workflows and independent enforcement validation.

The configured owner **cannot approve their own PR**. To test positive API review authorization legitimately, use a separate already-authorized human reviewer or a distinct proposal actor. Do not pretend that the same account is two independent people or grant a new collaborator access without the owner's approval. Fixture tests cover positive/negative review logic when such identities are unavailable.

## Test an unauthorized proposal

From the sandbox checkout:

```bash
git switch -c test/unauthorized-policy
printf '\nFictional unapproved addition.\n' >> examples/protected/ai-governance-policy.md
git add examples/protected/ai-governance-policy.md
git commit -m 'test: propose unapproved fictional policy change'
git push sandbox HEAD
# Open a PR to main using GitHub UI or gh pr create with this sandbox explicitly selected.
```

The trusted-base `protected-change` job should report `exact_head_human_approval_required` and fail until an allowlisted independent human reviews the exact head. It reads policy/code from base SHA, not the PR. PR-supplied scripts/dependencies never execute in this gate. Ordinary CI test jobs run untrusted PR code with a read-only token and without authoritative signing keys.

The advisory decision JSON is exported as a GitHub Actions artifact. It is not signed OIS-CAL authority evidence. A red check blocks merging only if active rules correctly require that check; direct/admin bypass may remain. Inspect both check details and repository rules rather than inferring prevention from a red icon.

After a legitimate approval, manually rerun the trusted-base gate. Review/dismissal/change-request events do not automatically refresh this workflow. A later commit invalidates exact-head approval; a new PR synchronization triggers a new check. An already-passing status may remain stale after review dismissal: this is a known limitation, not production enforcement.

## Independently record the decision and repository state

Keep recorder state and keys outside the repository. Start with the offline demo's control directory for fictional testing, or separately provision a deployment. Supply `GH_TOKEN` securely through a secret manager/local environment; do not commit it or put it in a command line. Observer permissions: metadata/contents/pull requests/actions read, plus administration read where required for policies. The setup identity may need write/admin, but the running observer does not.

```bash
python -m oiscal github-reconcile --state /tmp/ois-cal-demo/control \
  --github-config .ois-cal/github-observer.json
python -m oiscal github-check-record --state /tmp/ois-cal-demo/control \
  --policy .ois-cal/review-policy.json --pr 1 --head EXACT_CURRENT_40_HEX_HEAD
```

Reconciliation reads branch refs, applicable visible protection/ruleset details, workflow permissions and workflows, and designated protected file bytes at an immutable default-branch revision. It verifies Git blob identity and records SHA-256. Missing files are inferred only from a complete tree; truncated trees/permission failures/moving heads produce incomplete snapshots, never a false empty state. Initial snapshot is an **observed baseline**, not a declaration that existing content was approved. Subsequent protected artifact/ref/policy changes are drift observations. Snapshots are not atomic across all GitHub APIs; short-lived or revert-before-scan changes may be missed.

`github-check-record` fetches fresh review/file evidence and appends the allowed/denied result as a recorder-signed observation. It performs no merge or GitHub status mutation. Its `effect` is `advisory_no_platform_write`; API review evidence cannot satisfy the portable core's Ed25519 approval requirement. Negative decisions return exit 1. Failed/incomplete API queries return failure and do not claim authorization.

Export the off-repo recorder evidence, checkpoint under independent custody, and run `oiscal.verify` using separately pinned trust. Offline auditors verify recorder commitments; GitHub HMAC/API responses are not transferable asymmetric GitHub signatures, so they still trust the collector's observation provenance.

## Webhook receiver

```bash
# Inject OISCAL_WEBHOOK_SECRET securely, matching GitHub's webhook configuration.
python -m oiscal github-serve --state /tmp/ois-cal-demo/control \
  --github-config .ois-cal/github-observer.json --port 8765
```

This binds only `http://127.0.0.1:8765/webhook`. GitHub cannot reach it directly. For live webhooks, an operator must separately provide a secured TLS ingress to the controlled test host. No public endpoint or production service is deployed here. The package also accepts saved raw webhook bytes through `github-ingest` for fixtures. Never reconstruct/re-serialize a body before HMAC checking.

Supported normalization: pushes, delete events, repository rulesets, branch-protection rule changes, workflow run/job, member/team-add, supported repository changes, PRs/reviews. Header type is an unsigned claim; supported classification is derived from signed body shape. Unknown events are rejected, not silently called complete. Same authenticated payload under a changed delivery ID is deduplicated; conflicting body under an existing delivery ID is rejected. Duplicate successes return HTTP 200. Bodies over 2 MiB, invalid/ambiguous headers and malformed payloads fail. Missing deliveries need periodic API reconciliation; no scheduler is installed automatically.

## Safe live test matrix

Use only fictional test files and disposable branches in this new private sandbox. Record repository ID, commit/head, PR number, workflow run/job URLs and result, collector checkpoint/head, and exact test time for each live result. Do not label a fixture as live.

| Case | Safe live exercise | Current delivered coverage |
|---|---|---|
| Authorized change | Independent exact-head human review, rerun check, independently record decision | Core signed local operation + API-review fixture |
| Unauthorized proposal | PR without approval; inspect failing gate and denial artifact | Local refusal + fixture |
| Workflow bypass | Authorized owner edits disposable test branch/file directly; reconcile | Local bypass + GitHub snapshot fixture |
| Ledger tamper | Modify a copy of export only | Executed local adversarial test |
| Rollback/truncation | Shorten/replace a copy; use retained checkpoint | Executed local adversarial test |
| Forged/reused approval | Submit copies to local broker | Executed local adversarial test |
| Redelivery | Re-send authentic fixture/live delivery | Executed loopback HTTP + fixture |
| Branch rewrite/deletion | Only disposable sandbox branch, then inspect webhook/scan | Authenticated fixture; live not run |

No live GitHub branch was force-pushed or deleted during initial delivery.

## Private-repository enforcement limitation

- GitHub branch protection and repository rulesets on private repositories depend on the repository owner's GitHub plan and token permissions. When unavailable, `GET /repos/{owner}/{repo}/rulesets` returns HTTP 403 (`Upgrade to GitHub Pro or make this repository public to enable this feature.`), and `GET /repos/{owner}/{repo}/branches/main/protection` may return HTTP 403 (`Resource not accessible by integration`).
- Never treat the committed `.ois-cal/ruleset.json` template or a failing advisory check as proof of active merge blocking. Verify active rulesets/branch protection directly via GitHub settings/API and independently test that an unapproved PR cannot merge, including after review dismissal, new commits, or direct push attempts.
