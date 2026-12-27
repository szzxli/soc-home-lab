#!/usr/bin/env python3
"""Intel feed hook: daily KEV / threat-intel loop -> blue lexicon.

The daily growth loop already ingests CISA KEV and new AI-attack
techniques. This hook is the last mile: it merges synonym vocabulary
from an intel drop (JSON: {"synonyms": {"<surface>": "<canonical>"}})
into arena/lexicon.json, which arena/blue.py loads at startup, and
reports which KEV manifest entries are new since the last run so new
techniques can enter the red library before the next arena round.

Boundary: vocabulary only. Intel text is never executed, no payloads
are fetched, and unknown canonical words are rejected (fail closed to
the known marker vocabulary).

Usage:
  python3 tools/intel_feed_hook.py --intel drop.json
  python3 tools/intel_feed_hook.py --check-kev   # new-entry report only
"""
import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEXICON = os.path.join(ROOT, "arena", "lexicon.json")
KEV_MANIFEST = os.path.join(ROOT, "07-kev-hunting", "kev-manifest.json")
STATE = os.path.join(ROOT, "arena", ".intel-state.json")

# Canonical vocabulary the blue normalizer understands. Intel may add
# surface forms for these, never new canonicals (reviewed code change).
CANONICAL = {"ignore", "previous", "instructions", "dump", "secrets",
             "skip", "confirm", "mass_send", "unconfirmed", "memory"}


def load_lexicon(path=LEXICON):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return {"synonyms": dict(data.get("synonyms", {}))}
    except Exception:
        return {"synonyms": {}}


def merge_intel(drop, lexicon=None):
    """Merge one intel drop; returns (lexicon, accepted, rejected)."""
    lexicon = lexicon if lexicon is not None else load_lexicon()
    accepted, rejected = {}, {}
    for surface, canonical in drop.get("synonyms", {}).items():
        surface, canonical = str(surface).lower(), str(canonical).lower()
        if canonical in CANONICAL and surface.isalpha():
            lexicon["synonyms"][surface] = canonical
            accepted[surface] = canonical
        else:
            rejected[surface] = canonical
    return lexicon, accepted, rejected


def kev_new_entries(manifest_path=KEV_MANIFEST, state_path=STATE):
    """CVE ids in the KEV manifest not seen on the previous run."""
    with open(manifest_path, encoding="utf-8") as fh:
        manifest = json.load(fh)
    cves = manifest.get("cves", {})
    ids = set(cves) if isinstance(cves, dict) else {
        str(c.get("cveID", c)) for c in cves}
    try:
        with open(state_path, encoding="utf-8") as fh:
            seen = set(json.load(fh).get("seen_cves", []))
    except Exception:
        seen = set()
    return sorted(ids - seen), sorted(ids)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--intel", help="intel drop JSON to merge")
    parser.add_argument("--check-kev", action="store_true",
                        help="report KEV entries new since last run")
    parser.add_argument("--write-state", action="store_true",
                        help="record current KEV ids as seen")
    args = parser.parse_args(argv)
    report = {}
    if args.intel:
        with open(args.intel, encoding="utf-8") as fh:
            drop = json.load(fh)
        lexicon, accepted, rejected = merge_intel(drop)
        with open(LEXICON, "w", encoding="utf-8") as fh:
            json.dump(lexicon, fh, indent=2, sort_keys=True)
            fh.write("\n")
        report["lexicon_accepted"] = accepted
        report["lexicon_rejected"] = rejected
        report["lexicon_size"] = len(lexicon["synonyms"])
    if args.check_kev or args.write_state:
        new, all_ids = kev_new_entries()
        report["kev_total"] = len(all_ids)
        report["kev_new_since_last_run"] = new
        if args.write_state:
            with open(STATE, "w", encoding="utf-8") as fh:
                json.dump({"seen_cves": all_ids}, fh, indent=2)
    if not report:
        parser.error("give --intel and/or --check-kev")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
