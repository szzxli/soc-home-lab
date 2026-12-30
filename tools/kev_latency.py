#!/usr/bin/env python3
"""KEV-to-detection latency: CISA dateAdded vs the date our verified
detection + test pair first landed on main (from git history).

A CVE counts as a verified pair when it is cited by ID in a shipped detector
(07-kev-hunting/detect/*, 08-nodered-flow-audit/detect/*.yml,
02-python-ioc-analyzer/rules/*.yml) AND in a test
(07-kev-hunting/tests/*.py, 08-nodered-flow-audit/tests/*.py) — the same rule
tools/kev_epss_matrix.py uses for coverage "verified_pair".

For every commit on main (first-parent, oldest first) the two sets are
recomputed; the first commit where a CVE is in both sets is its pair date.
Latency = pair date (UTC) - CISA dateAdded, in days. Negative means the pair
existed before CISA added the CVE to KEV.

Also builds the "new KEVs this week" board: KEV entries added in the 7 days
up to the manifest verification date, with detection status.

Usage:
  python3 tools/kev_latency.py --write
  python3 tools/kev_latency.py --scaffold-new OUTDIR   # scaffold pairs for new KEVs lacking a verified pair

Needs full git history (actions/checkout fetch-depth: 0). Stdlib only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import statistics
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import kev_epss_matrix as kem  # noqa: E402

OUT = ROOT / "web" / "data" / "kev-latency.json"
MANIFEST = ROOT / "07-kev-hunting" / "kev-manifest.json"
DET_GLOBS = ["07-kev-hunting/detect/*", "08-nodered-flow-audit/detect/*.yml", "02-python-ioc-analyzer/rules/*.yml"]
TST_GLOBS = ["07-kev-hunting/tests/*.py", "08-nodered-flow-audit/tests/*.py"]


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout


def first_pair_dates(ref: str = "HEAD") -> dict[str, dict]:
    if _git("rev-parse", "--is-shallow-repository").strip() == "true":
        raise SystemExit("shallow clone: full history is required (fetch-depth: 0)")
    commits = [l.split() for l in _git("log", "--first-parent", "--reverse", "--format=%H %cI", ref).splitlines() if l]
    first: dict[str, dict] = {}
    prev: set[str] = set()
    for sha, when in commits:
        files = _git("ls-tree", "-r", "--name-only", sha).split()
        det = [p for p in files if any(fnmatch.fnmatch(p, g) for g in DET_GLOBS)]
        tst = [p for p in files if any(fnmatch.fnmatch(p, g) for g in TST_GLOBS)]
        if not det or not tst:
            prev = set()
            continue
        def refs(paths):
            found = set()
            for p in paths:
                blob = subprocess.run(["git", "show", f"{sha}:{p}"], cwd=ROOT, capture_output=True, text=True).stdout
                found |= {m.upper() for m in kem.CVE_RE.findall(blob)}
            return found
        vp = refs(det) & refs(tst)
        stamp = dt.datetime.fromisoformat(when).astimezone(dt.timezone.utc)
        for cve in sorted(vp - prev):
            first[cve] = {"sha": sha[:7], "date": stamp.date().isoformat()}
        prev = vp
    return first


def build(ref: str = "HEAD") -> dict:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    matrix = kem.build_matrix(offline=True)
    cov = {x["cve"]: x for x in matrix["items"]}
    first = first_pair_dates(ref)
    rows = []
    for cve, item in cov.items():
        added = item.get("dateAdded") or None
        pair = first.get(cve) if item["coverage"] == "verified_pair" else None
        latency = None
        if pair and added:
            latency = (dt.date.fromisoformat(pair["date"]) - dt.date.fromisoformat(added[:10])).days
        rows.append({
            "cve": cve, "vendor": item["vendor"], "product": item["product"],
            "dateAdded": added, "coverage": item["coverage"], "epss": item["epss"],
            "pairDate": pair["date"] if pair else None,
            "pairCommit": pair["sha"] if pair else None,
            "latencyDays": latency,
        })
    lat = sorted(r["latencyDays"] for r in rows if r["latencyDays"] is not None)
    verified_missing_history = [r["cve"] for r in rows if r["coverage"] == "verified_pair" and not r["pairDate"]]

    checked = manifest.get("verified", {}).get("date") or dt.date.today().isoformat()
    end = dt.date.fromisoformat(checked[:10])
    start = end - dt.timedelta(days=7)
    week = [r for r in rows if r["dateAdded"] and start.isoformat() <= r["dateAdded"][:10] <= end.isoformat()]
    week.sort(key=lambda r: (r["dateAdded"], r["cve"]), reverse=True)
    return {
        "schemaVersion": "1.0",
        "definition": "Latency (days) = date the verified detection + test pair first appeared on main (git history, UTC) minus CISA KEV dateAdded. Negative = pair predated the KEV listing.",
        "kevCatalogVersion": matrix["kevCatalogVersion"],
        "summary": {
            "verifiedPairs": sum(1 for r in rows if r["coverage"] == "verified_pair"),
            "withLatency": len(lat),
            "medianLatencyDays": statistics.median(lat) if lat else None,
            "minLatencyDays": lat[0] if lat else None,
            "maxLatencyDays": lat[-1] if lat else None,
            "verifiedMissingHistory": verified_missing_history,
            "weekStart": start.isoformat(),
            "weekEnd": end.isoformat(),
            "newThisWeek": len(week),
            "newThisWeekVerified": sum(1 for r in week if r["coverage"] == "verified_pair"),
        },
        "pairs": sorted([r for r in rows if r["coverage"] == "verified_pair"], key=lambda r: (r["pairDate"] or "", r["cve"])),
        "newThisWeek": week,
    }


def scaffold_new(outdir: Path, ref: str = "HEAD") -> list[str]:
    data = build(ref)
    matrix = kem.build_matrix(offline=True)
    made = []
    for r in data["newThisWeek"]:
        if r["coverage"] == "verified_pair":
            continue
        kem.scaffold_pair(r["cve"], outdir / r["cve"].lower(), matrix)
        made.append(r["cve"])
    return made


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--scaffold-new", metavar="OUTDIR")
    ap.add_argument("--ref", default="HEAD")
    a = ap.parse_args(argv)
    if a.scaffold_new:
        made = scaffold_new(Path(a.scaffold_new), a.ref)
        print("scaffolded:", " ".join(made) if made else "(none)")
        return 0
    data = build(a.ref)
    if a.write:
        OUT.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    s = data["summary"]
    print(json.dumps(s))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
