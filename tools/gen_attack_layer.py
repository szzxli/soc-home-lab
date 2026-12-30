#!/usr/bin/env python3
"""Auto-generate MITRE ATT&CK Navigator layer + interactive Coverage & Gap Map
from actual shipped detection rules, verifiers, and tests in soc-home-lab.

Policy:
- Covered techniques MUST be explicitly cited by technique ID (T1xxx / T1xxx.xxx)
  in a shipped detection rule, Wazuh XML, or lab verifier.
- Verified Coverage (score=2): cited in a rule/verifier AND backed by an automated test/verifier.
- Static Citation (score=1): cited in a rule/artifact without an automated test in that lab.
- Priority Gap (score=0): high-frequency enterprise/KEV SOC techniques not yet cited in any
  shipped detector, tracked transparently as backlog gaps.

Usage: python3 tools/gen_attack_layer.py --write
Stdlib only. Deterministic output.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
LAYER_OUT = ROOT / "web" / "layers" / "soc-home-lab.json"
GAP_OUT = ROOT / "web" / "data" / "attack-gap-map.json"

TECH_RE = re.compile(r"\b(T1\d{3}(?:\.\d{3})?)\b", re.IGNORECASE)

# Canonical metadata for ATT&CK Enterprise techniques (tactic + name)
TECH_META: dict[str, tuple[str, str]] = {
    "T1190": ("initial-access", "Exploit Public-Facing Application"),
    "T1133": ("initial-access", "External Remote Services"),
    "T1566.001": ("initial-access", "Phishing: Spearphishing Attachment"),
    "T1059": ("execution", "Command and Scripting Interpreter"),
    "T1059.001": ("execution", "Command and Scripting Interpreter: PowerShell"),
    "T1059.004": ("execution", "Command and Scripting Interpreter: Unix Shell"),
    "T1078.004": ("persistence", "Valid Accounts: Cloud Accounts"),
    "T1098": ("persistence", "Account Manipulation"),
    "T1098.003": ("persistence", "Account Manipulation: Additional Cloud Roles"),
    "T1505.003": ("persistence", "Server Software Component: Web Shell"),
    "T1055": ("defense-evasion", "Process Injection"),
    "T1562.008": ("defense-evasion", "Impair Defenses: Disable or Modify Cloud Logs"),
    "T1003.001": ("credential-access", "OS Credential Dumping: LSASS Memory"),
    "T1110.001": ("credential-access", "Brute Force: Password Guessing"),
    "T1021.002": ("lateral-movement", "Remote Services: SMB/Windows Admin Shares"),
    "T1071.001": ("command-and-control", "Application Layer Protocol: Web Protocols"),
    "T1105": ("command-and-control", "Ingress Tool Transfer"),
    "T1496": ("impact", "Resource Hijacking"),
}

# Priority enterprise/KEV SOC techniques tracked for gap visibility
PRIORITY_BASELINE = [
    "T1190", "T1133", "T1566.001",
    "T1059", "T1059.001", "T1059.004",
    "T1078.004", "T1098", "T1098.003", "T1505.003",
    "T1055", "T1562.008",
    "T1003.001", "T1110.001",
    "T1021.002",
    "T1071.001", "T1105",
    "T1496",
]

SCAN_DIRS = [
    "02-python-ioc-analyzer",
    "07-kev-hunting/detect",
    "08-nodered-flow-audit",
    "09-pcap-forensics",
    "12-siem-cloudtrail-lab",
]


def _lab_has_tests(rel_path: str) -> bool:
    top = rel_path.split("/")[0]
    lab_dir = ROOT / top
    if (lab_dir / "tests").is_dir() and any((lab_dir / "tests").glob("test_*.py")):
        return True
    if (lab_dir / "verify_rules.py").is_file():
        return True
    return False


def scan_citations() -> dict[str, list[str]]:
    """Return mapping techniqueID -> sorted list of relative source files citing it."""
    cited: dict[str, set[str]] = {}
    for sub in SCAN_DIRS:
        base = ROOT / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or p.suffix not in (".yml", ".yaml", ".xml", ".py"):
                continue
            if "__pycache__" in p.parts:
                continue
            rel = p.relative_to(ROOT).as_posix()
            text = p.read_text(encoding="utf-8", errors="ignore")
            for m in TECH_RE.findall(text):
                tid = m.upper()
                cited.setdefault(tid, set()).add(rel)
    return {k: sorted(v) for k, v in sorted(cited.items())}


def build_artifacts() -> tuple[dict[str, Any], dict[str, Any]]:
    cited = scan_citations()
    all_ids = sorted(set(cited.keys()) | set(PRIORITY_BASELINE))

    nav_techniques: list[dict[str, Any]] = []
    gap_items: list[dict[str, Any]] = []
    counts = {"verified": 0, "static": 0, "gap": 0}

    for tid in all_ids:
        tactic, name = TECH_META.get(tid, ("execution", tid))
        sources = cited.get(tid, [])
        if sources:
            verified = any(_lab_has_tests(s) for s in sources)
            status = "verified" if verified else "static"
            score = 2 if verified else 1
            color = "#22c55e" if verified else "#f59e0b"
            comment = (
                f"Verified detection + automated test in {', '.join(sources)}."
                if verified
                else f"Cited in {', '.join(sources)} (no automated test in lab)."
            )
        else:
            status = "gap"
            score = 0
            color = "#ef4444"
            comment = "Priority enterprise/KEV gap: not yet covered by a shipped rule + test in soc-home-lab."

        counts[status] += 1
        nav_techniques.append({
            "techniqueID": tid,
            "tactic": tactic,
            "score": score,
            "color": color,
            "comment": comment,
            "metadata": [{"name": "status", "value": status}] + [{"name": "source", "value": s} for s in sources[:4]],
        })
        gap_items.append({
            "techniqueID": tid,
            "name": name,
            "tactic": tactic,
            "status": status,
            "score": score,
            "sources": sources,
        })

    layer = {
        "name": "soc-home-lab ATT&CK Coverage & Gap Map",
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (
            "Auto-generated from shipped detection rules, verifiers, and tests in soc-home-lab. "
            "Green (2) = cited rule + automated test; Amber (1) = rule/citation only; "
            "Red (0) = priority enterprise/KEV gap not yet covered. Lab coverage only."
        ),
        "sorting": 3,
        "layout": {"layout": "side", "showID": True, "showName": True},
        "hideDisabled": False,
        "gradient": {"colors": ["#ef4444", "#f59e0b", "#22c55e"], "minValue": 0, "maxValue": 2},
        "legendItems": [
            {"label": "Verified (Rule + Automated Test)", "color": "#22c55e"},
            {"label": "Static Citation (No Automated Test)", "color": "#f59e0b"},
            {"label": "Priority Enterprise/KEV Gap", "color": "#ef4444"},
        ],
        "metadata": [
            {"name": "generator", "value": "tools/gen_attack_layer.py"},
            {"name": "policy", "value": "Covered techniques must be explicitly cited by ID in shipped rules/verifiers."},
        ],
        "techniques": nav_techniques,
    }

    gap_map = {
        "schemaVersion": "1.0",
        "summary": {
            "totalTracked": len(gap_items),
            "verified": counts["verified"],
            "static": counts["static"],
            "gaps": counts["gap"],
            "coveragePct": round(((counts["verified"] + counts["static"]) / len(gap_items)) * 100, 1) if gap_items else 0.0,
        },
        "techniques": gap_items,
    }
    return layer, gap_map


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args(argv)
    layer, gap_map = build_artifacts()
    if args.write:
        LAYER_OUT.parent.mkdir(parents=True, exist_ok=True)
        GAP_OUT.parent.mkdir(parents=True, exist_ok=True)
        LAYER_OUT.write_text(json.dumps(layer, indent=2) + "\n", encoding="utf-8")
        GAP_OUT.write_text(json.dumps(gap_map, indent=2) + "\n", encoding="utf-8")
        s = gap_map["summary"]
        print(f"Wrote Navigator layer & gap map: total={s['totalTracked']}, verified={s['verified']}, static={s['static']}, gaps={s['gaps']} ({s['coveragePct']}% covered)")
    else:
        print(json.dumps(gap_map["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
