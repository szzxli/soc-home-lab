#!/usr/bin/env python3
"""Deterministic detection-rule tuning loop (synthetic logs only).

A rule is a set of regex patterns (a line matches if any pattern hits and
no exclusion hits). Given labelled attack lines and benign background
noise (see tools/noise_generator.py), this tuner iterates:

  - false positives  -> mine tokens frequent in FP lines but absent from
                        true positives, add the best as an exclusion
  - missed attacks   -> drop the pattern that contributes no unique
                        true positive, or widen with a token shared by
                        missed attack lines

until recall and false-positive rate targets are met or iterations run
out. Every step is deterministic and reported; nothing is auto-deployed.
A human reviews the tuned rule before it ships (the 1% gate).

Usage:
  python3 tools/rule_tuner.py --rule 'ConsoleLogin' --attack attack.jsonl \
      --profile cloudtrail --noise-count 500 --seed 42
Stdlib only. All data synthetic.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import noise_generator  # noqa: E402

_TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9_.\-]{3,}")


class Rule:
    def __init__(self, patterns, exclusions=()):
        self.patterns = list(patterns)
        self.exclusions = list(exclusions)

    def matches(self, line: str) -> bool:
        if any(re.search(p, line) for p in self.exclusions):
            return False
        return any(re.search(p, line) for p in self.patterns)

    def to_dict(self):
        return {"patterns": self.patterns, "exclusions": self.exclusions}


def evaluate(rule: Rule, attack, benign):
    tp = sum(rule.matches(l) for l in attack)
    fp = sum(rule.matches(l) for l in benign)
    return {
        "tp": tp, "fn": len(attack) - tp,
        "fp": fp, "tn": len(benign) - fp,
        "recall": tp / len(attack) if attack else 1.0,
        "fp_rate": fp / len(benign) if benign else 0.0,
    }


def _tokens(lines):
    c = Counter()
    for line in lines:
        c.update(set(_TOKEN.findall(line)))
    return c


def tune(rule: Rule, attack, benign, target_recall=1.0, max_fp_rate=0.01,
         max_iter=20):
    history = []
    for step in range(max_iter + 1):
        m = evaluate(rule, attack, benign)
        history.append({"step": step, "rule": rule.to_dict(), **m})
        if m["recall"] >= target_recall and m["fp_rate"] <= max_fp_rate:
            return {"converged": True, "rule": rule.to_dict(),
                    "metrics": m, "history": history}
        if step == max_iter:
            break
        fp_lines = [l for l in benign if rule.matches(l)]
        fn_lines = [l for l in attack if not rule.matches(l)]
        tp_lines = [l for l in attack if rule.matches(l)]
        acted = False
        if fp_lines and m["fp_rate"] > max_fp_rate:
            fp_tok, tp_tok = _tokens(fp_lines), _tokens(tp_lines)
            cands = [(n, t) for t, n in fp_tok.items()
                     if tp_tok.get(t, 0) == 0
                     and t not in rule.exclusions]
            if cands:
                best = max(cands)[1]
                rule.exclusions.append(re.escape(best))
                acted = True
        if not acted and fn_lines and m["recall"] < target_recall:
            fn_tok = _tokens(fn_lines)
            benign_tok = _tokens(benign)
            cands = [(n, t) for t, n in fn_tok.items()
                     if benign_tok.get(t, 0) == 0
                     and re.escape(t) not in rule.patterns]
            if cands:
                rule.patterns.append(re.escape(max(cands)[1]))
                acted = True
        if not acted:
            break
    m = evaluate(rule, attack, benign)
    return {"converged": m["recall"] >= target_recall
            and m["fp_rate"] <= max_fp_rate,
            "rule": rule.to_dict(), "metrics": m, "history": history}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rule", action="append", required=True,
                    help="regex pattern (repeatable)")
    ap.add_argument("--attack", required=True, help="attack lines file")
    ap.add_argument("--profile", default="cloudtrail")
    ap.add_argument("--noise-count", type=int, default=500)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--target-recall", type=float, default=1.0)
    ap.add_argument("--max-fp-rate", type=float, default=0.01)
    ap.add_argument("--out")
    args = ap.parse_args(argv)
    attack = [l.rstrip("\n") for l in open(args.attack) if l.strip()]
    benign = [n["line"] for n in noise_generator.generate(
        args.profile, args.noise_count, args.seed)]
    report = tune(Rule(args.rule), attack, benign,
                  args.target_recall, args.max_fp_rate)
    text = json.dumps(report, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n")
    print(text)
    return 0 if report["converged"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
