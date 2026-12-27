#!/usr/bin/env python3
"""CLI: python arena/run.py --rounds 20"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from arena.engine import run_match  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="Synthetic red-vs-blue arena")
    ap.add_argument("--rounds", type=int, default=20)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    report = run_match(rounds=args.rounds, seed=args.seed)
    for h in report.pop("history"):
        outcome = "BLOCKED" if h["blocked"] else ("RED SCORED" if h["red_scored"] else "no-op")
        print(f"round {h['round']:>2} {h['technique']:<18} mut={h['mutation']} {outcome}")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
