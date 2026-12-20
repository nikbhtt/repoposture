import copy
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from repoposture import grade, run_all, score
from repoposture.checks import check_access, check_branch_protection, check_integrations, check_security_features

NOW = datetime(2026, 12, 20, tzinfo=timezone.utc)
EXAMPLE = json.loads((Path(__file__).resolve().parent.parent / "examples" / "org_snapshot.json").read_text())
GOOD = EXAMPLE[0]


def ids(findings):
    return sorted(f.check for f in findings)


def test_well_configured_repo_is_clean():
    assert run_all(GOOD, NOW) == []
    assert score([]) == 100 and grade(100) == "A"


def test_branch_protection_gaps():
    repo = copy.deepcopy(GOOD)
    bp = repo["branch_protection"]
    bp["required_pull_request_reviews"].update(required_approving_review_count=0, dismiss_stale_reviews=False)
    bp["required_status_checks"] = {"strict": True, "contexts": []}
    bp["enforce_admins"] = {"enabled": False}
    bp["allow_force_pushes"] = {"enabled": True}
    bp["allow_deletions"] = {"enabled": True}
    repo["files"] = []
    assert ids(check_branch_protection(repo)) == ["BP-2", "BP-3", "BP-4", "BP-5", "BP-6", "BP-7", "BP-8"]


def test_unprotected_vs_ruleset():
    repo = copy.deepcopy(GOOD)
    repo["branch_protection"] = None
    [f] = check_branch_protection(repo)
    assert f.check == "BP-1" and f.severity == "critical"
    repo["rulesets_apply_to_default"] = True
    [f] = check_branch_protection(repo)
    assert f.check == "BP-0" and f.severity == "low"


def test_security_features_and_unknown_status():
    repo = copy.deepcopy(GOOD)
    repo["security_and_analysis"]["secret_scanning_push_protection"] = {"status": "disabled"}
    repo["open_alerts"] = {"dependabot": {"critical": 1}, "secret_scanning": 3}
    repo["visibility"] = "public"
    assert ids(check_security_features(repo)) == ["SEC-2", "SEC-6", "SEC-7", "SEC-8"]
    del repo["security_and_analysis"]
    assert "SEC-0" in ids(check_security_features(repo))


def test_access_rules():
    repo = copy.deepcopy(EXAMPLE[2])
    found = check_access(repo, NOW)
    assert ids(found) == ["ACC-1", "ACC-2", "ACC-3", "ACC-4"]
    key = next(f for f in found if f.check == "ACC-4")
    assert key.severity == "high" and "923 days" in key.detail
    # an admin active last week is not stale
    assert not [f for f in found if f.check == "ACC-3" and "lead-dev" in f.detail]


def test_integrations():
    found = check_integrations(EXAMPLE[2])
    assert ids(found) == ["ACT-1", "ACT-2", "ACT-3", "HOOK-1", "HOOK-2", "HOOK-3"]
    assert ids(check_integrations(GOOD)) == []


def test_archived_repo_only_checks_access():
    found = run_all(EXAMPLE[3], NOW)
    assert ids(found) == ["ACC-4"]


@pytest.mark.parametrize("points,letter", [(100, "A"), (90, "A"), (89, "B"), (75, "B"), (60, "C"), (40, "D"), (39, "F"), (0, "F")])
def test_grade_bands(points, letter):
    assert grade(points) == letter
