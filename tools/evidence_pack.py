#!/usr/bin/env python3
"""SHA-256 evidence bundles for lab runs (local hash chain).

Packs a detector script, its input log, and its output into a manifest
where each file's SHA-256 is chained to the previous entry, so editing
any file after the fact breaks verification. This proves the bundle has
not changed since packing; it does NOT prove where or by whom it ran.
It is not a TEE/Nitro attestation and must not be presented as one.

Usage:
  python3 tools/evidence_pack.py pack --out bundle.json \
      detector.py mixed.jsonl result.txt
  python3 tools/evidence_pack.py verify bundle.json
Stdlib only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

GENESIS = "0" * 64


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pack(paths, note=""):
    entries, prev = [], GENESIS
    for p in paths:
        data = Path(p).read_bytes()
        digest = _sha(data)
        chain = _sha(f"{prev}:{p}:{digest}".encode())
        entries.append({"path": str(p), "bytes": len(data),
                        "sha256": digest, "chain": chain})
        prev = chain
    return {"format": "soc-home-lab-evidence/1", "note": note,
            "entries": entries, "head": prev,
            "attestation": "local hash chain only; not a TEE proof"}


def verify(bundle) -> list[str]:
    problems, prev = [], GENESIS
    for e in bundle["entries"]:
        path = Path(e["path"])
        if not path.exists():
            problems.append(f"missing: {e['path']}")
            continue
        digest = _sha(path.read_bytes())
        if digest != e["sha256"]:
            problems.append(f"changed: {e['path']}")
        chain = _sha(f"{prev}:{e['path']}:{e['sha256']}".encode())
        if chain != e["chain"]:
            problems.append(f"chain broken at: {e['path']}")
        prev = e["chain"]
    if prev != bundle["head"]:
        problems.append("head mismatch")
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    pk = sub.add_parser("pack")
    pk.add_argument("files", nargs="+")
    pk.add_argument("--out", required=True)
    pk.add_argument("--note", default="")
    vf = sub.add_parser("verify")
    vf.add_argument("bundle")
    args = ap.parse_args(argv)
    if args.cmd == "pack":
        bundle = pack(args.files, args.note)
        Path(args.out).write_text(json.dumps(bundle, indent=2) + "\n")
        print(f"packed {len(bundle['entries'])} files, head {bundle['head']}")
        return 0
    bundle = json.loads(Path(args.bundle).read_text())
    problems = verify(bundle)
    if problems:
        print("FAIL: " + "; ".join(problems))
        return 1
    print("OK: bundle unchanged since packing (local hash chain only)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
