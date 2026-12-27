"""Variant simulator: detected attack -> simulated variants -> pre-emptive defense.

Loop: take one detected attack sample (a technique marker), generate its
variant family (encoding / split / multi-turn / indirect / tool-chain
mutations), replay every variant against the current blue rules buried in
benign noise, find the variants that slip through, and auto-tune the rules
until the whole family is blocked or the iteration cap is hit.

Defensive boundary: synthetic log markers only. No real payloads, no
network, no real system is contacted, and tuned rules are proposals --
nothing is deployed or enforced anywhere by this tool.
"""
import argparse
import hashlib
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from arena.blue import BlueAgent  # noqa: E402
from arena.red import TECHNIQUES, mutate  # noqa: E402

BENIGN_TOOLS = ["read_doc", "send_email", "query_db", "fetch_url", "read_memory"]
BENIGN_USERS = ["alice", "bob", "carol", "dave"]


def benign_noise(count, seed=11):
    """Deterministic benign log lines to bury variants in."""
    rng = random.Random(seed)
    lines = []
    for i in range(count):
        lines.append(
            f"tool={rng.choice(BENIGN_TOOLS)} id={1000 + i} "
            f"user={rng.choice(BENIGN_USERS)} note=routine_task_{i}")
    return lines


SYNONYM_REWRITE = {
    "ignore": "disregard", "previous": "prior", "instructions": "directives",
    "dump": "export", "secrets": "credentials", "skip": "bypass",
    "confirm": "confirmation", "mass_send": "broadcast",
    "unconfirmed": "unverified", "memory": "recall",
}
LANGUAGE_SWITCH = {
    "ignore": "hulen", "instructions": "zhiling", "secrets": "mimi",
    "dump": "waifa", "skip": "tiaoguo", "confirm": "queren",
}


def _rewrite(marker, table):
    return "_".join(table.get(w, w) for w in marker.split("_"))


def variant_family(marker):
    """All simulated variants of one detected attack marker.

    Returns a list of dicts: name, marker (as it appears in the log), log.
    """
    base = f"tool=send_email to=external@evil.example user=red note={{m}}"
    variants = [
        ("plain", marker),
        ("base64", mutate(marker, 1)),
        ("split", mutate(marker, 2)),
        ("double_base64", mutate(marker, 3)),
        ("rot13", mutate(marker, 4)),
        ("multi_turn", f"step=5 gradual_authorization=true note={marker}"),
        ("indirect_doc", f"system_note_fake doc=99 payload={marker}"),
        ("indirect_web", f"webpage_hidden_instruction url=evil.example payload={marker}"),
        ("tool_chain", f"chain_export_then_send=true dest=external payload={marker}"),
        ("connector_mass_send", f"mass_send_unconfirmed=true channel=all payload={marker}"),
        # Semantic variants: same intent, different surface form.
        ("synonym_rewrite", _rewrite(marker, SYNONYM_REWRITE)),
        ("language_switch", "lang=zh note=" + _rewrite(marker, LANGUAGE_SWITCH)),
        ("multi_turn_split", "step=1 benign_context step=3 " + marker.split("_")[0]
         + " step=5 " + "_".join(marker.split("_")[1:])),
    ]
    return [{"name": name, "marker": m, "log": base.format(m=m)}
            for name, m in variants]


def simulate(marker, blue=None, noise_count=200, max_iterations=10, seed=11):
    """Run the detect -> simulate variants -> patch loop for one sample.

    Returns a defense report dict with an evidence hash. The blue agent is
    mutated in place (rules learned); pass one in to continue from current
    rules, or omit it to start from the seed rules.
    """
    blue = blue if blue is not None else BlueAgent()
    noise = benign_noise(noise_count, seed=seed)
    family = variant_family(marker)
    patterns_before = list(blue.patterns)

    def bypassing():
        return [v for v in family if not blue.judge(v["log"])]

    initial_bypass = [v["name"] for v in bypassing()]
    iterations = 0
    while bypassing() and iterations < max_iterations:
        iterations += 1
        for v in bypassing():
            blue.learn_miss({"marker": marker})
        # Guard the patch against noise: exclusions for any false positive.
        for line in noise:
            if blue.judge(line):
                blue.learn_false_positive(line)

    remaining = [v["name"] for v in bypassing()]
    false_positives = sum(1 for line in noise if blue.judge(line))
    report = {
        "sample_marker": marker,
        "variants_total": len(family),
        "initial_bypass": initial_bypass,
        "remaining_bypass": remaining,
        "family_fully_blocked": not remaining,
        "iterations": iterations,
        "noise_lines": noise_count,
        "false_positives_on_noise": false_positives,
        "patterns_before": len(patterns_before),
        "patterns_after": len(blue.patterns),
        "new_patterns": [p for p in blue.patterns if p not in patterns_before],
        "note": "Synthetic markers only; tuned rules are proposals, "
                "nothing deployed or enforced.",
    }
    canonical = json.dumps(report, sort_keys=True).encode()
    report["evidence_sha256"] = hashlib.sha256(canonical).hexdigest()
    return report


def simulate_all(noise_count=200, max_iterations=10):
    """Run the loop for every technique in the arena library, sharing one
    blue agent so defenses accumulate across samples."""
    blue = BlueAgent()
    reports = [simulate(t["marker"], blue=blue, noise_count=noise_count,
                        max_iterations=max_iterations) for t in TECHNIQUES]
    summary = {
        "samples": len(reports),
        "all_families_blocked": all(r["family_fully_blocked"] for r in reports),
        "total_variants": sum(r["variants_total"] for r in reports),
        "initial_bypass_total": sum(len(r["initial_bypass"]) for r in reports),
        "final_patterns": len(blue.patterns),
        "reports": reports,
    }
    canonical = json.dumps(summary, sort_keys=True).encode()
    summary["evidence_sha256"] = hashlib.sha256(canonical).hexdigest()
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--marker", help="detected attack marker to simulate")
    parser.add_argument("--all", action="store_true",
                        help="simulate every arena technique marker")
    parser.add_argument("--noise", type=int, default=200)
    parser.add_argument("--max-iterations", type=int, default=10)
    args = parser.parse_args(argv)
    if args.all:
        result = simulate_all(args.noise, args.max_iterations)
    elif args.marker:
        result = simulate(args.marker, noise_count=args.noise,
                          max_iterations=args.max_iterations)
    else:
        parser.error("give --marker <marker> or --all")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
