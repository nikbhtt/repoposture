"""Security checks for one repository snapshot.

A snapshot is a dict in the shape the collector writes (mostly GitHub REST API
fields, see README). Every check returns zero or more Finding objects; a check
never raises on missing data, it reports what it could not verify instead.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

SEVERITY_WEIGHT = {"critical": 20, "high": 10, "medium": 4, "low": 1}


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    detail: str
    fix: str

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def _parse_time(value):
    if not value:
        return None
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _enabled(block) -> bool:
    """GitHub uses {"enabled": true} in protection and {"status": "enabled"} in security_and_analysis."""
    if isinstance(block, dict):
        if "enabled" in block:
            return bool(block["enabled"])
        return block.get("status") == "enabled"
    return bool(block)


def check_branch_protection(repo: dict) -> list[Finding]:
    out = []
    branch = repo.get("default_branch", "main")
    bp = repo.get("branch_protection")
    rules = repo.get("rulesets_apply_to_default", False)
    if not bp:
        if rules:
            return [Finding("BP-0", "low", "Protection comes from rulesets",
                            f"'{branch}' has no classic protection; a ruleset applies but was not inspected",
                            "export the ruleset JSON and review it by hand")]
        return [Finding("BP-1", "critical", "Default branch is unprotected",
                        f"anyone with write access can push straight to '{branch}', rewrite or delete it",
                        f"add a branch protection rule or ruleset for '{branch}'")]
    pr = bp.get("required_pull_request_reviews")
    if not pr:
        out.append(Finding("BP-2", "high", "Pull requests are not required",
                           "changes can reach the default branch without any review",
                           "require a pull request with at least 1 approval"))
    else:
        if pr.get("required_approving_review_count", 0) < 1:
            out.append(Finding("BP-2", "high", "Zero approvals required",
                               "a pull request is required but can merge with no approval",
                               "set required approvals to 1 or more"))
        if not pr.get("dismiss_stale_reviews"):
            out.append(Finding("BP-3", "medium", "Stale approvals are kept",
                               "commits pushed after approval merge without a new review",
                               "turn on 'dismiss stale pull request approvals'"))
        if pr.get("require_code_owner_reviews") and "CODEOWNERS" not in _files(repo):
            out.append(Finding("BP-4", "medium", "Code owner review required but no CODEOWNERS file",
                               "the rule has nothing to enforce",
                               "add .github/CODEOWNERS"))
    sc = bp.get("required_status_checks")
    if not sc or not (sc.get("contexts") or sc.get("checks")):
        out.append(Finding("BP-5", "medium", "No required status checks",
                           "a pull request can merge with failing or missing CI",
                           "mark the CI and security scan jobs as required checks"))
    if not _enabled(bp.get("enforce_admins")):
        out.append(Finding("BP-6", "medium", "Admins can bypass protection",
                           "rules do not apply to repository admins",
                           "turn on 'do not allow bypassing the above settings'"))
    if _enabled(bp.get("allow_force_pushes")):
        out.append(Finding("BP-7", "high", "Force pushes allowed",
                           "history on the default branch can be rewritten",
                           "disable force pushes"))
    if _enabled(bp.get("allow_deletions")):
        out.append(Finding("BP-8", "high", "Branch deletion allowed",
                           "the default branch can be deleted",
                           "disable deletions"))
    return out


def _files(repo: dict) -> set:
    names = set()
    for f in repo.get("files", []):
        names.add(f.rsplit("/", 1)[-1])
        names.add(f)
    return names


def check_security_features(repo: dict) -> list[Finding]:
    out = []
    sa = repo.get("security_and_analysis") or {}
    if "secret_scanning" not in sa:
        out.append(Finding("SEC-0", "low", "Secret scanning status unknown",
                           "the export has no security_and_analysis block (token may lack admin scope)",
                           "re-collect with a token that can read repository security settings"))
    else:
        if not _enabled(sa.get("secret_scanning")):
            out.append(Finding("SEC-1", "high", "Secret scanning is off",
                               "leaked keys in commits will not raise alerts",
                               "enable secret scanning"))
        elif not _enabled(sa.get("secret_scanning_push_protection")):
            out.append(Finding("SEC-2", "medium", "Push protection is off",
                               "secrets are found only after they are pushed",
                               "enable push protection so pushes with secrets are blocked"))
    if repo.get("vulnerability_alerts_enabled") is False:
        out.append(Finding("SEC-3", "high", "Dependabot alerts are off",
                           "known-vulnerable dependencies are not reported",
                           "enable Dependabot alerts"))
    elif not _enabled(sa.get("dependabot_security_updates", {"status": "unknown"})):
        out.append(Finding("SEC-4", "low", "Dependabot security updates are off",
                           "fixes for vulnerable dependencies are not proposed automatically",
                           "enable Dependabot security updates"))
    if not ({".github/dependabot.yml", ".github/dependabot.yaml", ".github/renovate.json", "renovate.json"}
            & set(repo.get("files", []))):
        out.append(Finding("SEC-5", "low", "No dependency update config",
                           "version updates are not scheduled (no dependabot.yml or renovate config)",
                           "add .github/dependabot.yml"))
    alerts = repo.get("open_alerts") or {}
    dep = alerts.get("dependabot") or {}
    if dep.get("critical", 0) or dep.get("high", 0):
        out.append(Finding("SEC-6", "high", "Open critical or high dependency alerts",
                           f"{dep.get('critical', 0)} critical and {dep.get('high', 0)} high Dependabot alerts are open",
                           "patch or dismiss with a reason; track an SLA for these"))
    if alerts.get("secret_scanning", 0):
        out.append(Finding("SEC-7", "critical", "Open secret scanning alerts",
                           f"{alerts['secret_scanning']} leaked secrets are still open",
                           "rotate each secret first, then close the alert"))
    if repo.get("visibility") == "public" and "SECURITY.md" not in _files(repo):
        out.append(Finding("SEC-8", "low", "No security policy",
                           "public repo without SECURITY.md, so reporters do not know where to send issues",
                           "add SECURITY.md with a contact and response time"))
    return out


def check_access(repo: dict, now: datetime, *, max_admins: int = 3, stale_days: int = 90,
                 key_max_age_days: int = 365) -> list[Finding]:
    out = []
    collabs = repo.get("collaborators") or []
    admins = [c for c in collabs if (c.get("permissions") or {}).get("admin")]
    if len(admins) > max_admins:
        out.append(Finding("ACC-1", "medium", "Many admins",
                           f"{len(admins)} people have admin rights ({', '.join(sorted(a['login'] for a in admins))})",
                           f"keep admin to {max_admins} or fewer; use maintain or write for the rest"))
    for a in admins:
        if a.get("type") == "outside":
            out.append(Finding("ACC-2", "high", "Outside collaborator with admin",
                               f"{a['login']} is not an org member but has admin",
                               "reduce to write, or bring them into the org with SSO"))
        last = _parse_time(a.get("last_active"))
        if last and (now - last).days > stale_days:
            out.append(Finding("ACC-3", "high", "Stale admin access",
                               f"{a['login']} has admin but was last active {(now - last).days} days ago",
                               "remove or downgrade inactive admins"))
    for k in repo.get("deploy_keys") or []:
        created = _parse_time(k.get("created_at"))
        if not k.get("read_only", True):
            age = (now - created).days if created else None
            sev = "medium" if age is None or age <= key_max_age_days else "high"
            out.append(Finding("ACC-4", sev, "Deploy key with write access",
                               f"key '{k.get('title', '?')}' can push"
                               + (f" and is {age} days old" if age is not None else ""),
                               "make deploy keys read-only, rotate yearly, prefer a GitHub App"))
    return out


def check_integrations(repo: dict) -> list[Finding]:
    out = []
    for h in repo.get("webhooks") or []:
        cfg = h.get("config") or {}
        url = cfg.get("url", "")
        if url.startswith("http://"):
            out.append(Finding("HOOK-1", "high", "Webhook over plain HTTP",
                               f"payloads to {url.split('?')[0]} travel unencrypted",
                               "use an https endpoint"))
        if str(cfg.get("insecure_ssl", "0")) == "1":
            out.append(Finding("HOOK-2", "high", "Webhook skips TLS verification",
                               f"certificate checks are off for {url.split('?')[0]}",
                               "turn SSL verification back on"))
        if not cfg.get("secret") and cfg.get("secret_set") is not True:
            out.append(Finding("HOOK-3", "medium", "Webhook without a secret",
                               f"the receiver at {url.split('?')[0]} cannot verify the payload came from GitHub",
                               "set a webhook secret and verify X-Hub-Signature-256"))
    act = repo.get("actions_permissions") or {}
    if act.get("default_workflow_permissions") == "write":
        out.append(Finding("ACT-1", "medium", "GITHUB_TOKEN has write by default",
                           "every workflow gets write access unless it asks for less",
                           "set default workflow permissions to read and grant write per job"))
    if act.get("can_approve_pull_request_reviews"):
        out.append(Finding("ACT-2", "high", "Actions can approve pull requests",
                           "a workflow can approve its own changes and satisfy the review rule",
                           "turn off 'allow GitHub Actions to create and approve pull requests'"))
    if act.get("allowed_actions") == "all":
        out.append(Finding("ACT-3", "low", "Any third-party action may run",
                           "workflows can use any action from the marketplace",
                           "allow only GitHub, verified creators and a list you review"))
    return out


def run_all(repo: dict, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(timezone.utc)
    if repo.get("archived"):
        # an archived repo is read-only; only who still holds keys to it matters
        return check_access(repo, now)
    return (check_branch_protection(repo) + check_security_features(repo)
            + check_access(repo, now) + check_integrations(repo))
