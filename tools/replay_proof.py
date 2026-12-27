#!/usr/bin/env python3
"""Deterministic replay proof: re-run detection, compare hashes.

Packs a fixed sample (variant family + blue patterns + verdicts) into a
canonical JSON bundle whose SHA-256 anyone can recompute -- in Python
here, or in the browser via web/replay.html (SubtleCrypto). If the
replayed verdicts differ, the hash differs: the claim "these rules
block these variants" is checkable without trusting the reporter.

Boundary, stated plainly: this is deterministic replay + hash
comparison. It is NOT a WASM sandbox attestation and NOT a TEE proof;
it proves the computation reproduces, not where or by whom it ran.
"""
import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from arena.blue import BlueAgent  # noqa: E402
from tools.variant_simulator import simulate, variant_family  # noqa: E402


def build_bundle(marker="skip_confirm"):
    blue = BlueAgent()
    simulate(marker, blue=blue)          # learn, as in the live loop
    family = variant_family(marker)
    verdicts = [{"name": v["name"], "log": v["log"],
                 "blocked": blue.judge(v["log"])} for v in family]
    bundle = {"format": "soc-home-lab-replay/1", "marker": marker,
              "patterns": blue.patterns, "verdicts": verdicts,
              "attestation": "deterministic replay + SHA-256; "
                             "not WASM/TEE attestation"}
    canonical = json.dumps(bundle, sort_keys=True,
                           separators=(",", ":")).encode()
    bundle["sha256"] = hashlib.sha256(canonical).hexdigest()
    return bundle


def verify_bundle(bundle):
    """Recompute verdicts from patterns alone; True iff hash matches."""
    blue = BlueAgent()
    blue.patterns = list(bundle["patterns"])
    verdicts = [{"name": v["name"], "log": v["log"],
                 "blocked": blue.judge(v["log"])}
                for v in bundle["verdicts"]]
    if verdicts != bundle["verdicts"]:
        return False
    rebuilt = dict(bundle, verdicts=verdicts)
    claimed = rebuilt.pop("sha256")
    canonical = json.dumps(rebuilt, sort_keys=True,
                           separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest() == claimed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--marker", default="skip_confirm")
    parser.add_argument("--verify", help="bundle JSON file to verify")
    args = parser.parse_args(argv)
    if args.verify:
        with open(args.verify, encoding="utf-8") as fh:
            bundle = json.load(fh)
        ok = verify_bundle(bundle)
        print(json.dumps({"verify": "OK" if ok else "FAIL",
                          "sha256": bundle.get("sha256")}))
        return 0 if ok else 1
    print(json.dumps(build_bundle(args.marker), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
