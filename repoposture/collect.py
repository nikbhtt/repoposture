"""Collect a snapshot of your own repositories' security settings from the GitHub REST API.

Needs a token that can read the repos' settings (for security_and_analysis,
collaborators, keys and hooks that usually means admin on the repo). The token
is read from GITHUB_TOKEN and is only sent to api.github.com.

Everything the checks read is collected here, so audits can run offline on the
JSON file later, and tests can run with a fake transport.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from collections import Counter
from typing import Callable

API = "https://api.github.com"
Transport = Callable[[str], tuple[int, object]]

CODEOWNERS_PATHS = [".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"]
OTHER_FILES = ["SECURITY.md", ".github/SECURITY.md", ".github/dependabot.yml", ".github/dependabot.yaml",
               "renovate.json", ".github/renovate.json"]


def http_transport(token: str | None = None) -> Transport:
    token = token or os.environ.get("GITHUB_TOKEN")
    if not token:
        raise RuntimeError("set GITHUB_TOKEN to a token that can read your repos' settings")

    def get(path: str):
        req = urllib.request.Request(API + path, headers={
            "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "repoposture"})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = resp.read()
                return resp.status, (json.loads(body) if body else None)
        except urllib.error.HTTPError as exc:
            return exc.code, None
    return get


def _list(get: Transport, path: str) -> list | None:
    out, page = [], 1
    while True:
        sep = "&" if "?" in path else "?"
        status, data = get(f"{path}{sep}per_page=100&page={page}")
        if status != 200 or not isinstance(data, list):
            return out if page > 1 else None
        out += data
        if len(data) < 100:
            return out
        page += 1


def collect_repo(get: Transport, full_name: str) -> dict:
    status, meta = get(f"/repos/{full_name}")
    if status != 200:
        raise RuntimeError(f"cannot read {full_name} (HTTP {status})")
    branch = meta.get("default_branch", "main")
    snap = {
        "name": full_name, "visibility": meta.get("visibility"), "default_branch": branch,
        "archived": meta.get("archived", False), "pushed_at": meta.get("pushed_at"),
        "security_and_analysis": meta.get("security_and_analysis"),
    }
    s, bp = get(f"/repos/{full_name}/branches/{branch}/protection")
    snap["branch_protection"] = bp if s == 200 else None
    s, rules = get(f"/repos/{full_name}/rules/branches/{branch}")
    snap["rulesets_apply_to_default"] = s == 200 and bool(rules)
    s, _ = get(f"/repos/{full_name}/vulnerability-alerts")
    snap["vulnerability_alerts_enabled"] = True if s == 204 else (False if s == 404 else None)

    files = []
    for path in CODEOWNERS_PATHS + OTHER_FILES:
        s, _ = get(f"/repos/{full_name}/contents/{path}")
        if s == 200:
            files.append(path)
    snap["files"] = files

    collabs = _list(get, f"/repos/{full_name}/collaborators?affiliation=all") or []
    outside = {c["login"] for c in (_list(get, f"/repos/{full_name}/collaborators?affiliation=outside") or [])}
    snap["collaborators"] = [{"login": c["login"], "permissions": c.get("permissions", {}),
                              "type": "outside" if c["login"] in outside else "member"} for c in collabs]
    snap["deploy_keys"] = [{"title": k.get("title"), "read_only": k.get("read_only"), "created_at": k.get("created_at")}
                           for k in (_list(get, f"/repos/{full_name}/keys") or [])]
    snap["webhooks"] = [{"active": h.get("active"), "config": {
        "url": (h.get("config") or {}).get("url", ""),
        "insecure_ssl": (h.get("config") or {}).get("insecure_ssl", "0"),
        "secret_set": bool((h.get("config") or {}).get("secret"))}}
        for h in (_list(get, f"/repos/{full_name}/hooks") or [])]
    act = {}
    s, wf = get(f"/repos/{full_name}/actions/permissions/workflow")
    if s == 200:
        act.update(wf)
    s, ap = get(f"/repos/{full_name}/actions/permissions")
    if s == 200:
        act["allowed_actions"] = ap.get("allowed_actions")
    snap["actions_permissions"] = act

    dep = _list(get, f"/repos/{full_name}/dependabot/alerts?state=open")
    sec = _list(get, f"/repos/{full_name}/secret-scanning/alerts?state=open")
    snap["open_alerts"] = {
        "dependabot": dict(Counter((a.get("security_advisory") or {}).get("severity", "unknown") for a in dep))
        if dep is not None else None,
        "secret_scanning": len(sec) if sec is not None else None,
    }
    return snap


def collect(get: Transport, repos: list[str]) -> list[dict]:
    return [collect_repo(get, r) for r in repos]
