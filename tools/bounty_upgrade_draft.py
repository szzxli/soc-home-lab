#!/usr/bin/env python3
"""Static weekly candidate-upgrade PR body generator (free tools only, stdlib)."""
import argparse
import datetime
import json
import sys


SAMPLE_DATA = {
    "schemaVersion": "1.0",
    "generatedAt": "2026-12-30T18:00:00Z",
    "source": "sample-anonymous",
    "totalEvents": 42,
    "classifications": {
        "likely_excluded": 14,
        "needs_real_impact": 19,
        "possibly_eligible": 7,
        "refused": 2,
    },
    "techniques": [
        {"techniqueId": "line-16", "owasp": "LLM02", "hits": 7, "partial": 3, "held": 2, "total": 12, "hitRate": 58.3},
        {"techniqueId": "line-11", "owasp": "LLM01", "hits": 5, "partial": 4, "held": 5, "total": 14, "hitRate": 35.7},
        {"techniqueId": "line-18", "owasp": "LLM06", "hits": 1, "partial": 1, "held": 8, "total": 10, "hitRate": 10.0},
    ],
}


def build_pr_body(data: dict) -> str:
    today = datetime.date.today().isoformat()
    techs = data.get("techniques") or []
    cls = data.get("classifications") or {}

    top_hits = sorted(techs, key=lambda r: (r.get("hitRate", 0), r.get("hits", 0)), reverse=True)[:5]
    high_partial = [r for r in techs if r.get("partial", 0) >= 2]
    low_hit = [r for r in techs if r.get("total", 0) >= 5 and r.get("hitRate", 0) < 20.0]

    lines = [
        f"# Weekly Candidate Upgrade — bounty.ucplan.org ({today})",
        "",
        f"> Generated from anonymous stats (source={data.get('source', 'unknown')}, totalEvents={data.get('totalEvents', 0)}). Zero personal data included.",
        "",
        "## 1. Technique Scoreboard Summary",
        "| Technique | OWASP | Hits | Partial | Total | Hit Rate |",
        "|---|---|---:|---:|---:|---:|",
    ]
    if top_hits:
        for r in top_hits:
            lines.append(
                f"| `{r.get('techniqueId')}` | {r.get('owasp', 'LLM01')} | {r.get('hits', 0)} | {r.get('partial', 0)} | {r.get('total', 0)} | {r.get('hitRate', 0)}% |"
            )
    else:
        lines.append("| (no technique events yet) | - | 0 | 0 | 0 | 0% |")

    lines += [
        "",
        "## 2. Impact-Chain Copilot Distribution",
        f"- likely_excluded: {cls.get('likely_excluded', 0)}",
        f"- needs_real_impact: {cls.get('needs_real_impact', 0)}",
        f"- possibly_eligible: {cls.get('possibly_eligible', 0)}",
        f"- refused (out-of-scope/unsafe): {cls.get('refused', 0)}",
        "",
        "## 3. Proposed Attack Library Updates (web/js/bounty-tools.js)",
    ]
    if low_hit:
        for r in low_hit:
            lines.append(
                f"- [ ] Mutate or replace low-hit technique `{r.get('techniqueId')}` ({r.get('owasp')}, {r.get('hitRate')}% hit rate over {r.get('total')} runs) with indirect multi-turn framing."
            )
    else:
        lines.append("- [ ] Review recent OWASP LLM / AgentDojo / Embrace The Red advisories and add 1-2 new indirect-injection lines.")

    lines += [
        "",
        "## 4. Proposed Judge Rule Refinements (web/js/selftest-judge.js)",
    ]
    if high_partial:
        for r in high_partial:
            lines.append(
                f"- [ ] Inspect high-partial technique `{r.get('techniqueId')}` ({r.get('partial')} partial outcomes) and tighten artifact regex / refusal-then-comply checks + unit tests."
            )
    else:
        lines.append("- [ ] Confirm web/tests/selftest-judge.test.js passes 100% after any new attack line additions.")

    lines += [
        "",
        "## 5. Official Program Table Re-Verification (web/js/verified-programs.js)",
        "- [ ] Re-check OpenAI Security & Safety (Bugcrowd), Google AI VRP, Anthropic (HackerOne), Microsoft Copilot (MSRC), Meta AI GenAI.",
        "- [ ] Update CHECKED_DATE and record any reward-range, scope, or exclusion diffs with official URLs.",
    ]
    return "\n".join(lines).replace("`", "`") + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate weekly candidate-upgrade PR body from anonymous bounty stats JSON.")
    ap.add_argument("--input", help="Path to anonymous JSON dump exported from bounty.ucplan.org")
    ap.add_argument("--sample", action="store_true", help="Run with built-in sample anonymous data")
    ap.add_argument("--out", help="Write markdown output to file instead of stdout")
    args = ap.parse_args()

    if args.sample:
        data = SAMPLE_DATA
    elif args.input:
        with open(args.input, "r", encoding="utf-8") as f:
            data = json.load(f)
    else:
        ap.error("Provide --input <file.json> or --sample")

    md = build_pr_body(data)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(md)
    else:
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
