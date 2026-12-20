"""Text, markdown and CSV renderings of a summary."""
from __future__ import annotations

import csv
import io


def text(summary: dict) -> str:
    lines = [f"Overall score {summary['overall_score']}/100", ""]
    for r in summary["repos"]:
        c = r["counts"]
        lines.append(f"{r['grade']} {r['score']:3d}  {r['repo']}  "
                     f"(critical {c.get('critical', 0)}, high {c.get('high', 0)}, "
                     f"medium {c.get('medium', 0)}, low {c.get('low', 0)})")
        for f in r["findings"]:
            if f["severity"] in ("critical", "high"):
                lines.append(f"      {f['severity'].upper():8} {f['check']:7} {f['title']}: {f['detail']}")
    return "\n".join(lines) + "\n"


def markdown(summary: dict) -> str:
    out = ["# Repository security posture", "",
           f"Overall score: **{summary['overall_score']}/100** across {len(summary['repos'])} repositories.", "",
           "| Repo | Grade | Score | Critical | High | Medium | Low |", "|---|---|---|---|---|---|---|"]
    for r in summary["repos"]:
        c = r["counts"]
        out.append(f"| {r['repo']} | {r['grade']} | {r['score']} | {c.get('critical', 0)} | {c.get('high', 0)} "
                   f"| {c.get('medium', 0)} | {c.get('low', 0)} |")
    if summary["most_common"]:
        out += ["", "## Most common gaps", ""]
        out += [f"- {m['check']}: {m['repos']} repo(s)" for m in summary["most_common"]]
    for r in summary["repos"]:
        if not r["findings"]:
            continue
        out += ["", f"## {r['repo']} ({r['grade']}, {r['score']})", "",
                "| Severity | Check | Finding | Fix |", "|---|---|---|---|"]
        out += [f"| {f['severity']} | {f['check']} | {f['title']}: {f['detail']} | {f['fix']} |" for f in r["findings"]]
    return "\n".join(out) + "\n"


def csv_rows(summary: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["repo", "grade", "score", "severity", "check", "title", "detail", "fix"])
    for r in summary["repos"]:
        for f in r["findings"]:
            w.writerow([r["repo"], r["grade"], r["score"], f["severity"], f["check"], f["title"], f["detail"], f["fix"]])
    return buf.getvalue()
