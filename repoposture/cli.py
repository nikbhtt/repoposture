"""repoposture command line.

    repoposture collect owner/repo [owner/repo ...] -o snapshot.json   (needs GITHUB_TOKEN)
    repoposture audit snapshot.json [--md out.md] [--json out.json] [--csv out.csv] [--fail-under 75]

Exit codes for audit: 0 = every repo at or above --fail-under, 1 = at least one below, 2 = bad input.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone

from .checks import run_all
from .collect import collect, http_transport
from .report import csv_rows, markdown, text
from .score import summarize


def audit(snapshots: list[dict], now: datetime | None = None) -> dict:
    names = [s.get("name") for s in snapshots]
    if any(not n for n in names) or len(set(names)) != len(names):
        raise ValueError("every snapshot needs a unique 'name'")
    return summarize({s["name"]: run_all(s, now) for s in snapshots})


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="repoposture", description="Security posture of your own GitHub repositories.")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("repos", nargs="+", help="owner/name")
    c.add_argument("-o", "--out", required=True)
    a = sub.add_parser("audit")
    a.add_argument("snapshot")
    a.add_argument("--md")
    a.add_argument("--json")
    a.add_argument("--csv")
    a.add_argument("--fail-under", type=int, default=0)
    a.add_argument("--now", help="ISO date to use as 'today' (for reproducible reports)")
    args = p.parse_args(argv)

    if args.cmd == "collect":
        try:
            snaps = collect(http_transport(), args.repos)
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(snaps, fh, indent=2)
        print(f"wrote {len(snaps)} repo snapshot(s) to {args.out}")
        return 0

    try:
        with open(args.snapshot, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            data = [data]
        now = datetime.fromisoformat(args.now).replace(tzinfo=timezone.utc) if args.now else None
        summary = audit(data, now)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for path, render in ((args.md, markdown), (args.csv, csv_rows)):
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(render(summary))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
    print(text(summary), end="")
    return 1 if any(r["score"] < args.fail_under for r in summary["repos"]) else 0


if __name__ == "__main__":
    sys.exit(main())
