"""Turn findings into a 0-100 score and a letter grade, per repo and overall."""
from __future__ import annotations

from collections import Counter

from .checks import SEVERITY_WEIGHT, Finding

GRADES = [(90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F")]
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def score(findings: list[Finding]) -> int:
    return max(0, 100 - sum(SEVERITY_WEIGHT[f.severity] for f in findings))


def grade(points: int) -> str:
    return next(g for floor, g in GRADES if points >= floor)


def summarize(results: dict[str, list[Finding]]) -> dict:
    repos = []
    for name, findings in results.items():
        s = score(findings)
        repos.append({
            "repo": name, "score": s, "grade": grade(s),
            "counts": dict(Counter(f.severity for f in findings)),
            "findings": [f.to_dict() for f in sorted(findings, key=lambda f: (ORDER[f.severity], f.check))],
        })
    repos.sort(key=lambda r: (r["score"], r["repo"]))
    check_counts = Counter(f.check for fs in results.values() for f in fs)
    return {
        "repos": repos,
        "overall_score": round(sum(r["score"] for r in repos) / len(repos)) if repos else 100,
        "most_common": [{"check": c, "repos": n} for c, n in check_counts.most_common(5)],
    }
