# repoposture

Score the security settings of your own GitHub repositories and get a ranked
fix list per repo.

Small teams usually have one or two well-guarded repositories and a long tail
that nobody has looked at since they were created: an old service whose
default branch is unprotected, an agency that still has admin, a deploy key
with write access from three years ago, a webhook posting to a plain-HTTP
address, workflows whose token can write to everything. GitHub shows these
settings one page at a time, per repo. repoposture collects them for every
repo you name, checks them against a list of common hardening rules, and
gives each repo a 0-100 score, a grade and the fixes in order of severity.

## What it checks

| Area | Checks |
|---|---|
| Branch protection (default branch) | unprotected branch (critical), no required pull request or zero approvals, stale approvals kept, code owner review without a CODEOWNERS file, no required status checks, admins can bypass, force pushes or deletion allowed |
| Security features | secret scanning off, push protection off, Dependabot alerts or security updates off, no dependabot.yml or Renovate config, open high or critical dependency alerts, open secret alerts (critical), public repo without SECURITY.md |
| Access | more than 3 admins, outside collaborators with admin, admins inactive for 90+ days, deploy keys with write access (high when older than a year) |
| Integrations | webhooks over HTTP, webhooks with TLS verification off, webhooks without a secret, GITHUB_TOKEN with write by default, Actions allowed to approve pull requests, any marketplace action allowed |

Archived repos are read-only, so only access (who still holds admin or write
keys) is checked for them. When a setting could not be read (for example the
token lacks admin scope), the tool says so instead of guessing.

Scoring: each finding costs critical 20, high 10, medium 4, low 1 points from
100. Grades: A 90+, B 75+, C 60+, D 40+, F below 40.

These rules follow widely used GitHub hardening guidance; they are a starting
point for your own policy, not a certification.

## Install

```bash
pip install -e .
```

Python 3.10+, no dependencies.

## Usage

Collect a snapshot (read-only API calls, token from `GITHUB_TOKEN`; the token
needs admin on the repos to read security settings, collaborators, keys and
hooks):

```bash
export GITHUB_TOKEN=...
repoposture collect acme-shop/payments-api acme-shop/web-frontend -o snapshot.json
```

Audit it, offline:

```bash
repoposture audit snapshot.json --md report.md --json report.json --csv findings.csv --fail-under 75
```

Exit codes: `0` every repo scored at least `--fail-under`, `1` at least one
did not, `2` bad input. Run it weekly in CI and the CSV goes straight into a
tracker.

Collaborator activity is not in the REST API; to check stale admins, add
`"last_active"` per collaborator to the snapshot from your audit log export.

## Example

`examples/org_snapshot.json` is a synthetic four-repo organisation:

```
Overall score 60/100

F   0  acme-shop/legacy-billing  (critical 1, high 8, medium 3, low 2)
      CRITICAL BP-1    Default branch is unprotected: anyone with write access can push straight to 'master', rewrite or delete it
      HIGH     ACC-2   Outside collaborator with admin: ex-contractor is not an org member but has admin
      HIGH     ACC-3   Stale admin access: ex-contractor has admin but was last active 261 days ago
      HIGH     ACC-4   Deploy key with write access: key 'prod-deploy' can push and is 923 days old
      HIGH     ACT-2   Actions can approve pull requests: a workflow can approve its own changes and satisfy the review rule
      HIGH     HOOK-1  Webhook over plain HTTP: payloads to http://10.0.4.12:8080/github travel unencrypted
      ...
D  52  acme-shop/web-frontend  (critical 0, high 2, medium 6, low 4)
A  90  acme-shop/old-prototype  (critical 0, high 1, medium 0, low 0)
A 100  acme-shop/payments-api  (critical 0, high 0, medium 0, low 0)
```

The markdown report adds a summary table, the most common gaps across repos
and a fix list per repo.

## Tests

```bash
pip install -e ".[dev]"
pytest -q
```

17 tests cover every check group, rulesets and unknown settings, archived
repos, grade bands, the collector against a fake GitHub API (including
pagination, missing protection and masked webhook secrets) and the CLI exit
codes. CI also audits the example organisation and checks each grade.

## License

MIT
