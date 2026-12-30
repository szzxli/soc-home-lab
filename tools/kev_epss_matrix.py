#!/usr/bin/env python3
"""KEV x EPSS Risk-Prioritized Coverage Matrix & Detection+Test Pair Scaffolder.

Joins CISA KEV entries from 07-kev-hunting/kev-manifest.json with live EPSS
(Exploit Prediction Scoring System) scores from FIRST.org's free public API
and actual shipped detection scripts / pytest suites in this repo.

Usage:
  python3 tools/kev_epss_matrix.py --write
  python3 tools/kev_epss_matrix.py --write --offline
  python3 tools/kev_epss_matrix.py --scaffold CVE-2025-29927 --out-dir /tmp/pair

Stdlib only. Free public FIRST.org EPSS API (no API key).
"""
from __future__ import annotations

import argparse
import datetime as dt
import glob
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / "07-kev-hunting" / "kev-manifest.json"
OUT_JSON = ROOT / "web" / "data" / "kev-epss-matrix.json"
EPSS_API = "https://api.first.org/data/v1/epss"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def fetch_epss_scores(cves: list[str], timeout: int = 15) -> tuple[dict[str, dict[str, Any]], str | None]:
    """Fetch live EPSS scores from FIRST.org in chunks of 50. Returns (scores_map, epss_date)."""
    scores: dict[str, dict[str, Any]] = {}
    epss_date: str | None = None
    unique_cves = sorted({c.upper() for c in cves})
    for i in range(0, len(unique_cves), 50):
        batch = unique_cves[i : i + 50]
        url = f"{EPSS_API}?cve={urllib.parse.quote(','.join(batch))}"
        req = urllib.request.Request(url, headers={"User-Agent": "soc-home-lab/kev-epss-matrix"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            sys.stderr.write(f"[warn] EPSS batch {i} failed: {exc}\n")
            continue
        for row in payload.get("data", []):
            cve_id = str(row.get("cve", "")).upper()
            if not cve_id:
                continue
            try:
                epss_val = round(float(row["epss"]), 5)
                pct_val = round(float(row["percentile"]), 5)
            except (KeyError, ValueError, TypeError):
                continue
            scores[cve_id] = {"epss": epss_val, "percentile": pct_val}
            if row.get("date") and (epss_date is None or str(row["date"]) > epss_date):
                epss_date = str(row["date"])
    return scores, epss_date


def _scan_cve_refs(patterns: list[str]) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for pat in patterns:
        for raw_path in sorted(glob.glob(str(ROOT / pat), recursive=True)):
            p = Path(raw_path)
            if p.is_dir():
                continue
            rel = p.relative_to(ROOT).as_posix()
            text = p.read_text(encoding="utf-8", errors="ignore")
            for cve in sorted({m.upper() for m in CVE_RE.findall(text)}):
                found.setdefault(cve, []).append(rel)
    return found


def compute_priority(
    epss: float | None,
    date_added: str | None,
    coverage: str,
    ref_date: dt.date,
) -> tuple[float, str]:
    """Transparent deterministic risk-priority score (0-100) and tier."""
    # EPSS component (0-70). If unknown in FIRST.org, use neutral 35 and mark unknown separately.
    epss_pts = (epss * 70.0) if epss is not None else 35.0

    # Recency component (0-20)
    recency_pts = 0.0
    if date_added:
        try:
            added = dt.date.fromisoformat(date_added[:10])
            age_days = max(0, (ref_date - added).days)
            if age_days <= 60:
                recency_pts = 20.0
            elif age_days <= 180:
                recency_pts = 10.0
            else:
                recency_pts = 4.0
        except ValueError:
            pass

    # Coverage gap component (0-10)
    gap_pts = {
        "gap": 10.0,
        "checklist_only": 6.0,
        "detector_only": 3.0,
        "verified_pair": 0.0,
    }.get(coverage, 0.0)

    score = round(min(100.0, epss_pts + recency_pts + gap_pts), 1)
    if (epss is not None and epss >= 0.70) or score >= 75.0:
        tier = "critical"
    elif (epss is not None and epss >= 0.30) or score >= 50.0:
        tier = "high"
    else:
        tier = "medium"
    return score, tier


def build_matrix(
    manifest_path: Path = MANIFEST_PATH,
    offline: bool = False,
    epss_override: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    verified = manifest.get("verified", {})
    cves_raw = {k.upper(): v for k, v in manifest.get("cves", {}).items() if v.get("inKev")}

    cl_map = _scan_cve_refs(["07-kev-hunting/hunt-checklist-*.md"])
    det_map = _scan_cve_refs([
        "07-kev-hunting/detect/*.py",
        "07-kev-hunting/detect/*.yml",
        "07-kev-hunting/detect/*.xml",
        "08-nodered-flow-audit/detect/*.yml",
        "02-python-ioc-analyzer/rules/*.yml",
    ])
    tst_map = _scan_cve_refs([
        "07-kev-hunting/tests/*.py",
        "08-nodered-flow-audit/tests/*.py",
    ])

    epss_date: str | None = None
    if epss_override is not None:
        epss_map = epss_override
        epss_date = verified.get("date")
    elif offline:
        epss_map = {}
        if OUT_JSON.exists():
            prev = json.loads(OUT_JSON.read_text(encoding="utf-8"))
            epss_date = prev.get("epssDate")
            for item in prev.get("items", []):
                if item.get("epss") is not None:
                    epss_map[item["cve"]] = {"epss": item["epss"], "percentile": item.get("percentile")}
    else:
        epss_map, epss_date = fetch_epss_scores(list(cves_raw.keys()))

    ref_date_str = epss_date or verified.get("date") or dt.date.today().isoformat()
    try:
        ref_date = dt.date.fromisoformat(ref_date_str[:10])
    except ValueError:
        ref_date = dt.date.today()

    items: list[dict[str, Any]] = []
    counts = {"verified_pair": 0, "detector_only": 0, "checklist_only": 0, "gap": 0}
    critical_gaps = 0

    for cve_id, meta in sorted(cves_raw.items()):
        checklists = cl_map.get(cve_id, [])
        detectors = det_map.get(cve_id, [])
        tests = tst_map.get(cve_id, [])

        if detectors and tests:
            coverage = "verified_pair"
        elif detectors:
            coverage = "detector_only"
        elif checklists:
            coverage = "checklist_only"
        else:
            coverage = "gap"
        counts[coverage] += 1

        epss_info = epss_map.get(cve_id)
        epss_val = epss_info["epss"] if epss_info else None
        pct_val = epss_info.get("percentile") if epss_info else None
        score, tier = compute_priority(epss_val, meta.get("dateAdded"), coverage, ref_date)
        if tier == "critical" and coverage != "verified_pair":
            critical_gaps += 1

        items.append({
            "cve": cve_id,
            "vendor": meta.get("vendorProject", "Unknown"),
            "product": meta.get("product", "Unknown"),
            "name": meta.get("vulnerabilityName", ""),
            "dateAdded": meta.get("dateAdded", ""),
            "dueDate": meta.get("dueDate", ""),
            "epss": epss_val,
            "percentile": pct_val,
            "epssUnknown": epss_val is None,
            "coverage": coverage,
            "priorityScore": score,
            "tier": tier,
            "checklists": checklists,
            "detectors": detectors,
            "tests": tests,
        })

    items.sort(key=lambda x: (-x["priorityScore"], -(x["epss"] or -1.0), x["cve"]))

    return {
        "schemaVersion": "1.0",
        "kevCatalogVersion": verified.get("catalogVersion", "unknown"),
        "kevVerifiedDate": verified.get("date", "unknown"),
        "epssDate": epss_date or "unknown",
        "epssSource": "https://api.first.org/data/v1/epss",
        "kevSource": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "summary": {
            "totalInKev": len(items),
            "verifiedPair": counts["verified_pair"],
            "detectorOnly": counts["detector_only"],
            "checklistOnly": counts["checklist_only"],
            "gap": counts["gap"],
            "criticalUncovered": critical_gaps,
            "epssScored": sum(1 for x in items if not x["epssUnknown"]),
        },
        "items": items,
    }


def scaffold_pair(cve_id: str, out_dir: Path, matrix: dict[str, Any]) -> list[Path]:
    """Generate a Sigma detection rule + positive/negative telemetry + pytest pair."""
    cve_upper = cve_id.upper()
    slug = cve_upper.lower().replace("-", "_")
    entry = next((x for x in matrix["items"] if x["cve"] == cve_upper), None)
    vendor = entry["vendor"] if entry else "Unknown Vendor"
    product = entry["product"] if entry else "Unknown Product"
    vuln_name = entry["name"] if entry else f"Exploitation attempt for {cve_upper}"
    epss_str = f"{entry['epss']:.4f}" if (entry and entry["epss"] is not None) else "unknown"

    out_dir.mkdir(parents=True, exist_ok=True)
    rule_path = out_dir / f"sigma_{slug}.yml"
    telemetry_path = out_dir / f"{slug}_telemetry.jsonl"
    test_path = out_dir / f"test_{slug}.py"

    rule_yml = f"""title: {cve_upper} — {vendor} {product} Exploitation Attempt
id: soc-home-lab-{slug}
status: experimental
description: >
  Starter detection rule scaffolded from CISA KEV + EPSS matrix for {cve_upper}
  ({vuln_name}). EPSS at scaffold time: {epss_str}. Replace the placeholder URI/pattern
  with vendor-verified exploit indicators before production use.
author: David Lee (soc-home-lab)
references:
  - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - https://nvd.nist.gov/vuln/detail/{cve_upper}
logsource:
  category: webserver
detection:
  selection_exploit:
    cs-method:
      - POST
      - GET
    cs-uri-query|contains:
      - "{cve_upper.lower()}-exploit-marker"
      - "../"
    sc-status:
      - 200
      - 302
      - 500
  filter_healthcheck:
    cs-user-agent|startswith:
      - "HealthCheck/"
  condition: selection_exploit and not filter_healthcheck
falsepositives:
  - Internal vulnerability scanners targeting {product}
level: high
tags:
  - attack.initial_access
  - attack.t1190
  - cve.{cve_upper.lower()}
"""

    records = [
        {"_label": "malicious", "cs-method": "POST", "cs-uri-query": f"q={cve_upper.lower()}-exploit-marker", "sc-status": 200, "cs-user-agent": "python-requests/2.31"},
        {"_label": "malicious", "cs-method": "GET", "cs-uri-query": "path=../../etc/passwd", "sc-status": 500, "cs-user-agent": "curl/8.4.0"},
        {"_label": "benign", "cs-method": "GET", "cs-uri-query": "page=home", "sc-status": 200, "cs-user-agent": "Mozilla/5.0"},
        {"_label": "benign", "cs-method": "POST", "cs-uri-query": f"q={cve_upper.lower()}-exploit-marker", "sc-status": 200, "cs-user-agent": "HealthCheck/1.0"},
        {"_label": "benign", "cs-method": "GET", "cs-uri-query": "path=../../etc/passwd", "sc-status": 404, "cs-user-agent": "Mozilla/5.0"},
    ]

    test_py = f'''"""Auto-scaffolded detection + false-positive test pair for {cve_upper}."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _matches_rule(rec: dict) -> bool:
    method = str(rec.get("cs-method", "")).upper()
    query = str(rec.get("cs-uri-query", "")).lower()
    status = rec.get("sc-status")
    ua = str(rec.get("cs-user-agent", ""))
    selection = (
        method in ("POST", "GET")
        and ("{cve_upper.lower()}-exploit-marker" in query or "../" in query)
        and status in (200, 302, 500)
    )
    filtered = ua.startswith("HealthCheck/")
    return selection and not filtered


def test_{slug}_precision_and_recall():
    rows = [json.loads(line) for line in (HERE / "{telemetry_path.name}").read_text().splitlines() if line.strip()]
    tp = fp = fn = tn = 0
    for r in rows:
        hit = _matches_rule(r)
        mal = r["_label"] == "malicious"
        if hit and mal:
            tp += 1
        elif hit and not mal:
            fp += 1
        elif not hit and mal:
            fn += 1
        else:
            tn += 1
    assert tp == 2, f"expected 2 TP, got {{tp}}"
    assert fp == 0, f"expected 0 FP, got {{fp}}"
    assert fn == 0, f"expected 0 FN, got {{fn}}"
'''

    rule_path.write_text(rule_yml, encoding="utf-8")
    telemetry_path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    test_path.write_text(test_py, encoding="utf-8")
    return [rule_path, telemetry_path, test_path]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build KEV x EPSS coverage matrix or scaffold a detection+test pair.")
    ap.add_argument("--write", action="store_true", help="Write web/data/kev-epss-matrix.json")
    ap.add_argument("--offline", action="store_true", help="Skip live FIRST.org EPSS fetch; reuse cached values")
    ap.add_argument("--scaffold", metavar="CVE", help="Scaffold a Sigma rule + telemetry + pytest pair for a CVE")
    ap.add_argument("--out-dir", default=".", help="Output directory for --scaffold")
    args = ap.parse_args(argv)

    matrix = build_matrix(offline=args.offline)
    if args.write:
        OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
        OUT_JSON.write_text(json.dumps(matrix, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        s = matrix["summary"]
        print(
            f"Wrote {OUT_JSON.relative_to(ROOT)}: {s['totalInKev']} KEV CVEs "
            f"(EPSS scored={s['epssScored']}, verified_pair={s['verifiedPair']}, "
            f"detector_only={s['detectorOnly']}, checklist_only={s['checklistOnly']}, gap={s['gap']}, "
            f"critical_uncovered={s['criticalUncovered']})"
        )
    if args.scaffold:
        created = scaffold_pair(args.scaffold, Path(args.out_dir), matrix)
        for p in created:
            print(f"Created {p}")
    if not args.write and not args.scaffold:
        print(json.dumps(matrix["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
