import json
from pathlib import Path

from repoposture import audit, collect_repo
from repoposture.cli import main

ROOT = Path(__file__).resolve().parent.parent


def fake_api(routes):
    calls = []

    def get(path):
        calls.append(path)
        base = path.split("&per_page")[0].split("?per_page")[0]
        page = 1
        if "page=" in path:
            page = int(path.rsplit("page=", 1)[1])
        val = routes.get(base, (404, None))
        if callable(val):
            return val(page)
        return val
    get.calls = calls
    return get


def test_collector_builds_snapshot_from_api():
    r = "/repos/me/app"
    many = [{"login": f"u{i}", "permissions": {"admin": i == 0}} for i in range(130)]
    routes = {
        r: (200, {"default_branch": "main", "visibility": "private", "archived": False,
                  "security_and_analysis": {"secret_scanning": {"status": "enabled"}}}),
        f"{r}/branches/main/protection": (404, None),
        f"{r}/vulnerability-alerts": (204, None),
        f"{r}/contents/.github/CODEOWNERS": (200, {}),
        f"{r}/collaborators?affiliation=all": lambda page: (200, many[(page - 1) * 100: page * 100]),
        f"{r}/collaborators?affiliation=outside": (200, [{"login": "u5"}]),
        f"{r}/keys": (200, [{"title": "ci", "read_only": False, "created_at": "2025-01-01T00:00:00Z"}]),
        f"{r}/hooks": (200, [{"active": True, "config": {"url": "https://x.example/h", "insecure_ssl": "0", "secret": "********"}}]),
        f"{r}/actions/permissions/workflow": (200, {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False}),
        f"{r}/actions/permissions": (200, {"allowed_actions": "selected"}),
        f"{r}/dependabot/alerts?state=open": (200, [{"security_advisory": {"severity": "high"}}] * 2),
        f"{r}/secret-scanning/alerts?state=open": (200, []),
    }
    snap = collect_repo(fake_api(routes), "me/app")
    assert snap["branch_protection"] is None and snap["vulnerability_alerts_enabled"] is True
    assert snap["files"] == [".github/CODEOWNERS"]
    assert len(snap["collaborators"]) == 130  # followed pagination
    assert [c["login"] for c in snap["collaborators"] if c["type"] == "outside"] == ["u5"]
    assert snap["webhooks"][0]["config"]["secret_set"] is True
    assert snap["open_alerts"] == {"dependabot": {"high": 2}, "secret_scanning": 0}
    summary = audit([snap])
    checks = {f["check"] for f in summary["repos"][0]["findings"]}
    assert "BP-1" in checks and "SEC-6" in checks and "HOOK-3" not in checks


def test_cli_audit_outputs_and_exit_codes(tmp_path, capsys):
    ex = str(ROOT / "examples" / "org_snapshot.json")
    md, js, cs = tmp_path / "r.md", tmp_path / "r.json", tmp_path / "r.csv"
    assert main(["audit", ex, "--now", "2026-12-20", "--md", str(md), "--json", str(js), "--csv", str(cs)]) == 0
    data = json.loads(js.read_text())
    assert {r["repo"]: r["grade"] for r in data["repos"]} == {
        "acme-shop/legacy-billing": "F", "acme-shop/web-frontend": "D",
        "acme-shop/old-prototype": "A", "acme-shop/payments-api": "A"}
    assert "| acme-shop/legacy-billing | F | 0 |" in md.read_text()
    assert cs.read_text().splitlines()[0].startswith("repo,grade,score,severity")
    assert main(["audit", ex, "--now", "2026-12-20", "--fail-under", "60"]) == 1
    bad = tmp_path / "dup.json"
    bad.write_text(json.dumps([{"name": "a"}, {"name": "a"}]))
    assert main(["audit", str(bad)]) == 2
