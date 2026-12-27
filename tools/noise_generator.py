#!/usr/bin/env python3
"""Configurable benign background-noise generator for synthetic logs.

Detection rules tuned only on attack lines look perfect until real traffic
shows up. This tool mixes configurable benign background traffic into a
synthetic log so a detector's false-positive rate can be measured, not
guessed. It complements tools/noisy_scorecard.py (which scores the shipped
noisy samples): use this to build your own noisy variant of any lab log.

Profiles:
  cloudtrail  normal AWS API calls, legitimate admin console logins,
              approved vulnerability-scanner reads
  sysmon      routine process creation, DNS lookups, software updates
  generic     plain-text benign service lines

Every generated line is labelled in a sidecar truth file, so scoring is
exact: a flagged noise line is a false positive by construction.

Usage:
  # generate 500 benign CloudTrail lines (seeded, reproducible)
  python3 tools/noise_generator.py generate --profile cloudtrail \
      --count 500 --seed 42 --out noise.jsonl

  # mix noise into an existing log, shuffled, with a truth sidecar
  python3 tools/noise_generator.py mix --profile cloudtrail --count 500 \
      --seed 42 --into attack.jsonl --out mixed.jsonl --truth truth.json

  # score a detector: flagged.txt holds 1-based line numbers it flagged
  python3 tools/noise_generator.py score --truth truth.json \
      --flagged flagged.txt

Weights are configurable, e.g. --weights api=70,admin=10,scanner=20.
Stdlib only. All data is synthetic; no real account, host, or user names.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

# --- benign event templates -------------------------------------------------
# Each category is a list of (weight-share is set by --weights) templates.
# Placeholders are filled from small synthetic pools; nothing here resembles
# a real environment on purpose.

_USERS = ["alice.ops", "bob.dev", "carol.sre", "dave.qa", "erin.data"]
_ROLES = ["ReadOnlyAccess", "PowerUserAccess", "DeveloperAccess"]
_REGIONS = ["us-east-1", "us-west-2", "eu-west-1"]
_SCANNERS = ["vuln-scanner-01", "asset-inventory", "config-auditor"]
_HOSTS = ["WS-1042", "WS-2077", "SRV-APP-03", "SRV-DB-01"]
_PROCS = ["chrome.exe", "Code.exe", "OUTLOOK.EXE", "Teams.exe", "git.exe"]
_DOMAINS = ["update.microsoft.com", "pypi.org", "registry.npmjs.org",
            "fonts.googleapis.com", "login.microsoftonline.com"]
_API_READS = ["DescribeInstances", "ListBuckets", "GetObject", "DescribeVolumes",
              "ListUsers", "GetCallerIdentity", "DescribeSecurityGroups",
              "ListFunctions", "DescribeDBInstances", "GetMetricStatistics"]


def _cloudtrail(rng: random.Random, category: str, ts: str) -> dict:
    base = {"eventTime": ts, "awsRegion": rng.choice(_REGIONS),
            "eventSource": "ec2.amazonaws.com", "readOnly": True,
            "managementEvent": True}
    if category == "admin":
        base.update(eventName="ConsoleLogin", eventSource="signin.amazonaws.com",
                    userIdentity={"type": "IAMUser",
                                  "userName": rng.choice(_USERS)},
                    responseElements={"ConsoleLogin": "Success"},
                    additionalEventData={"MFAUsed": "Yes"})
    elif category == "scanner":
        base.update(eventName=rng.choice(_API_READS),
                    userIdentity={"type": "AssumedRole",
                                  "principalId": rng.choice(_SCANNERS),
                                  "sessionContext": {"attributes":
                                                     {"mfaAuthenticated": "true"}}},
                    userAgent="approved-scanner/2.1")
    else:  # api
        base.update(eventName=rng.choice(_API_READS),
                    userIdentity={"type": "AssumedRole",
                                  "principalId": rng.choice(_USERS),
                                  "arn": "arn:aws:iam::123456789012:role/"
                                         + rng.choice(_ROLES)})
    return base


def _sysmon(rng: random.Random, category: str, ts: str) -> dict:
    base = {"UtcTime": ts, "Computer": rng.choice(_HOSTS),
            "User": "CORP\\" + rng.choice(_USERS)}
    if category == "dns":
        base.update(EventID=22, QueryName=rng.choice(_DOMAINS),
                    QueryStatus="0")
    elif category == "update":
        base.update(EventID=1, Image="C:\\Windows\\System32\\svchost.exe",
                    CommandLine="svchost.exe -k netsvcs -p -s wuauserv",
                    ParentImage="C:\\Windows\\System32\\services.exe")
    else:  # process
        proc = rng.choice(_PROCS)
        base.update(EventID=1, Image="C:\\Program Files\\" + proc,
                    CommandLine=proc, ParentImage="C:\\Windows\\explorer.exe")
    return base


def _generic(rng: random.Random, category: str, ts: str) -> str:
    if category == "health":
        return f"{ts} INFO healthcheck ok latency_ms={rng.randint(2, 40)}"
    if category == "backup":
        return f"{ts} INFO backup snapshot completed bytes={rng.randint(10**6, 10**8)}"
    return f"{ts} INFO user={rng.choice(_USERS)} action=read status=200"


PROFILES = {
    "cloudtrail": (_cloudtrail, {"api": 70, "admin": 10, "scanner": 20}),
    "sysmon": (_sysmon, {"process": 60, "dns": 30, "update": 10}),
    "generic": (_generic, {"read": 70, "health": 20, "backup": 10}),
}


def parse_weights(text: str | None, defaults: dict) -> dict:
    if not text:
        return dict(defaults)
    weights = {}
    for part in text.split(","):
        name, _, value = part.partition("=")
        name = name.strip()
        if name not in defaults:
            raise ValueError(f"unknown category {name!r}; "
                             f"valid: {sorted(defaults)}")
        weights[name] = float(value)
    if sum(weights.values()) <= 0:
        raise ValueError("weights must sum to more than zero")
    return weights


def generate(profile: str, count: int, seed: int,
             weights: dict | None = None) -> list[dict]:
    """Return [{line, category}] benign events, reproducible for a seed."""
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}; valid: {sorted(PROFILES)}")
    builder, defaults = PROFILES[profile]
    w = parse_weights(None, defaults) if weights is None else weights
    rng = random.Random(seed)
    categories = list(w)
    picks = rng.choices(categories, weights=[w[c] for c in categories], k=count)
    out = []
    for i, category in enumerate(picks):
        ts = f"2026-12-27T{i // 3600:02d}:{(i // 60) % 60:02d}:{i % 60:02d}Z"
        event = builder(rng, category, ts)
        line = event if isinstance(event, str) else json.dumps(event)
        out.append({"line": line, "category": category})
    return out


def mix(existing_lines: list[str], noise: list[dict], seed: int):
    """Shuffle noise into existing lines; return (lines, truth).

    truth maps 1-based line number -> "noise:<category>" or "original",
    so a detector's flags can be scored exactly.
    """
    tagged = [(line, "original") for line in existing_lines]
    tagged += [(n["line"], "noise:" + n["category"]) for n in noise]
    random.Random(seed).shuffle(tagged)
    lines = [line for line, _ in tagged]
    truth = {str(i + 1): label for i, (_, label) in enumerate(tagged)}
    return lines, truth


def score(truth: dict, flagged: set[int]) -> dict:
    """False-positive rate over noise lines, plus original-line recall."""
    noise = {int(k) for k, v in truth.items() if v.startswith("noise:")}
    original = {int(k) for k, v in truth.items() if v == "original"}
    fp = len(flagged & noise)
    tp = len(flagged & original)
    return {
        "noise_lines": len(noise),
        "original_lines": len(original),
        "false_positives": fp,
        "false_positive_rate": round(fp / len(noise), 4) if noise else 0.0,
        "original_flagged": tp,
        "original_recall": round(tp / len(original), 4) if original else 0.0,
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("generate", "mix"):
        sp = sub.add_parser(name)
        sp.add_argument("--profile", default="cloudtrail", choices=sorted(PROFILES))
        sp.add_argument("--count", type=int, default=500)
        sp.add_argument("--seed", type=int, default=42)
        sp.add_argument("--weights", help="e.g. api=70,admin=10,scanner=20")
        sp.add_argument("--out", required=True)
        if name == "mix":
            sp.add_argument("--into", required=True, help="existing log file")
            sp.add_argument("--truth", required=True, help="truth sidecar JSON")
    sp = sub.add_parser("score")
    sp.add_argument("--truth", required=True)
    sp.add_argument("--flagged", required=True,
                    help="file of 1-based flagged line numbers, one per line")
    args = p.parse_args(argv)

    if args.cmd == "score":
        truth = json.loads(Path(args.truth).read_text(encoding="utf-8"))
        flagged = {int(x) for x in Path(args.flagged).read_text().split()
                   if x.strip().isdigit()}
        print(json.dumps(score(truth, flagged), indent=2))
        return 0

    _, defaults = PROFILES[args.profile]
    noise = generate(args.profile, args.count, args.seed,
                     parse_weights(args.weights, defaults))
    if args.cmd == "generate":
        Path(args.out).write_text("\n".join(n["line"] for n in noise) + "\n",
                                  encoding="utf-8")
        print(f"wrote {len(noise)} benign {args.profile} lines to {args.out}")
        return 0
    existing = [l for l in Path(args.into).read_text(encoding="utf-8").splitlines()
                if l.strip()]
    lines, truth = mix(existing, noise, args.seed)
    Path(args.out).write_text("\n".join(lines) + "\n", encoding="utf-8")
    Path(args.truth).write_text(json.dumps(truth, indent=2), encoding="utf-8")
    print(f"mixed {len(noise)} noise lines into {len(existing)} original "
          f"lines -> {args.out} (truth: {args.truth})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
