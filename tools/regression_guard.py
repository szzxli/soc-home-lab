#!/usr/bin/env python3
"""Deterministic regression checks for failure classes this repo has already hit.

The checks are intentionally small and offline. They cover:
  * pack record links appearing in a non-KEV pack file;
  * hunt packs or CVE references missing from the manifest;
  * checklist verified dates drifting from the manifest (including the
    intermediate state created by pushing checklists before the manifest);
  * the global ``[hidden]`` rule being removed or overridden;
  * syntax errors in inline page scripts or shipped JavaScript;
  * demo copy drifting from the shipped demo data shape and counts.

Usage: python3 tools/regression_guard.py [--root PATH]
Exit codes: 0 = all checks pass, 1 = a regression check failed.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

from regression_guard_common import MANIFEST, ROOT, read_required
from regression_guard_web import (
    check_demo_data_shape,
    check_hidden_rule,
    check_javascript_syntax,
)

VERIFIED_RE = re.compile(
    r"Verified against CISA KEV on (\d{4}-\d{2}-\d{2}) "
    r"\(catalog version ([^)]+)\)"
)
LAB_LINK_RE = re.compile(r"lab-record\.html\?lab=([a-z0-9][a-z0-9-]*)&ref=lab-cert")
ANY_LAB_LINK_RE = re.compile(r"lab-record\.html(?:\?[^)\s\"'<>]*)?")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
PACK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")


def load_manifest(root: Path) -> dict:
    return json.loads((root / MANIFEST).read_text(encoding="utf-8"))


def check_manifest_registration(root: Path, manifest: dict | None = None) -> list[str]:
    """Every pack file and pack/intel CVE reference must be registered."""
    problems: list[str] = []
    manifest = load_manifest(root) if manifest is None else manifest

    verified = manifest.get("verified")
    if not isinstance(verified, dict):
        problems.append(f"{MANIFEST}: verified must be an object")
    else:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(verified.get("date", ""))):
            problems.append(f"{MANIFEST}: verified.date must be YYYY-MM-DD")
        if not re.fullmatch(r"\d{4}\.\d{2}\.\d{2}", str(verified.get("catalogVersion", ""))):
            problems.append(f"{MANIFEST}: verified.catalogVersion must be YYYY.MM.DD")

    cves = manifest.get("cves")
    packs = manifest.get("packs")
    intel = manifest.get("intel")
    if not isinstance(cves, dict) or not cves:
        return problems + [f"{MANIFEST}: cves must be a non-empty object"]
    if not isinstance(packs, list) or not packs:
        return problems + [f"{MANIFEST}: packs must be a non-empty list"]
    if not isinstance(intel, list):
        return problems + [f"{MANIFEST}: intel must be a list"]

    for cve, entry in cves.items():
        if not CVE_RE.fullmatch(cve):
            problems.append(f"{MANIFEST}: invalid CVE id {cve!r}")
        if not isinstance(entry, dict) or not isinstance(entry.get("inKev"), bool):
            problems.append(f"{MANIFEST}: {cve} must have a boolean inKev field")

    pack_ids: list[str] = []
    pack_files: list[str] = []
    for pack in packs:
        if not isinstance(pack, dict):
            problems.append(f"{MANIFEST}: every pack must be an object")
            continue
        pack_id = pack.get("id")
        pack_file = pack.get("file")
        pack_cves = pack.get("cves")
        if not isinstance(pack_id, str) or not PACK_ID_RE.fullmatch(pack_id):
            problems.append(f"{MANIFEST}: invalid pack id {pack_id!r}")
        else:
            pack_ids.append(pack_id)
        if not isinstance(pack.get("title"), str) or not pack["title"].strip():
            problems.append(f"{MANIFEST}: pack {pack_id!r} has no title")
        if not isinstance(pack_file, str) or not pack_file:
            problems.append(f"{MANIFEST}: pack {pack_id!r} has no file")
        else:
            pack_files.append(pack_file)
            if not (root / pack_file).is_file():
                problems.append(f"{pack_file}: registered pack file is missing")
        if not isinstance(pack_cves, list):
            problems.append(f"{MANIFEST}: pack {pack_id!r} cves must be a list")
        else:
            for cve in pack_cves:
                if cve not in cves:
                    problems.append(
                        f"{MANIFEST}: pack {pack_id!r} references unregistered {cve}"
                    )

    for label, values in (("pack id", pack_ids), ("pack file", pack_files)):
        for value, count in Counter(values).items():
            if count > 1:
                problems.append(f"{MANIFEST}: duplicate {label} {value!r}")

    registered_files = set(pack_files)
    hunt_dir = root / "07-kev-hunting"
    if hunt_dir.is_dir():
        for path in sorted(hunt_dir.glob("hunt-checklist*.md")):
            rel = path.relative_to(root).as_posix()
            if rel not in registered_files:
                problems.append(f"{rel}: hunt checklist is not registered in {MANIFEST}")

    intel_cves: list[str] = []
    for item in intel:
        if not isinstance(item, dict) or not isinstance(item.get("cve"), str):
            problems.append(f"{MANIFEST}: every intel item must name a CVE")
            continue
        intel_cves.append(item["cve"])
        if item["cve"] not in cves:
            problems.append(f"{MANIFEST}: intel references unregistered {item['cve']}")
    for cve, count in Counter(intel_cves).items():
        if count > 1:
            problems.append(f"{MANIFEST}: duplicate intel CVE {cve}")

    return problems


def _kev_pack_ids(manifest: dict) -> set[str]:
    in_kev = {cve for cve, entry in manifest["cves"].items() if entry.get("inKev")}
    return {
        pack["id"]
        for pack in manifest["packs"]
        if any(cve in in_kev for cve in pack.get("cves") or [])
    }


def check_pack_record_links(root: Path, manifest: dict | None = None) -> list[str]:
    """Only KEV pack files may carry a lab-record link, and only to themselves.

    The homepage may link enabled non-KEV labs; the historical failure was a
    record link inside a non-KEV pack file, so that narrower rule is checked.
    """
    problems: list[str] = []
    manifest = load_manifest(root) if manifest is None else manifest
    kev_ids = _kev_pack_ids(manifest)
    enabled_ids = {pack["id"] for pack in manifest["packs"]}

    for pack in manifest["packs"]:
        text = read_required(root, pack["file"], problems)
        if text is None:
            continue
        links = ANY_LAB_LINK_RE.findall(text)
        named = LAB_LINK_RE.findall(text)
        if pack["id"] in kev_ids:
            if named != [pack["id"]] or len(links) != 1:
                problems.append(
                    f"{pack['file']}: KEV pack must contain exactly one record link "
                    f"to lab={pack['id']}&ref=lab-cert"
                )
        elif links:
            problems.append(
                f"{pack['file']}: non-KEV pack file must not contain a lab-record link"
            )

    web_dir = root / "web"
    if web_dir.is_dir():
        for path in sorted(web_dir.glob("*.html")):
            text = path.read_text(encoding="utf-8")
            for link in ANY_LAB_LINK_RE.findall(text):
                if "?lab=" not in link:
                    continue
                named = LAB_LINK_RE.findall(link)
                if len(named) != 1 or named[0] not in enabled_ids:
                    problems.append(
                        f"{path.relative_to(root).as_posix()}: record link {link!r} "
                        "does not name an enabled pack with ref=lab-cert"
                    )
    return problems


def check_verified_dates(root: Path, manifest: dict | None = None) -> list[str]:
    """Checklist and site verified stamps must equal the manifest stamp.

    This deliberately fails on the intermediate tree where regenerated
    checklists land before the manifest: that tree must not be pushed as-is.
    """
    problems: list[str] = []
    manifest = load_manifest(root) if manifest is None else manifest
    expected = (
        manifest["verified"]["date"],
        manifest["verified"]["catalogVersion"],
    )

    for pack in manifest["packs"]:
        text = read_required(root, pack["file"], problems)
        if text is None:
            continue
        found = VERIFIED_RE.findall(text)
        if found != [expected]:
            problems.append(
                f"{pack['file']}: verified stamp {found!r} does not match "
                f"manifest {expected!r}; push checklists and manifest together"
            )

    for rel in ("07-kev-hunting/README.md", "web/index.html"):
        text = read_required(root, rel, problems)
        if text is None:
            continue
        for found in VERIFIED_RE.findall(text):
            if found != expected:
                problems.append(
                    f"{rel}: verified stamp {found!r} does not match manifest {expected!r}"
                )
    return problems


def run_all(root: Path = ROOT) -> list[str]:
    manifest = load_manifest(root)
    return (
        check_manifest_registration(root, manifest)
        + check_pack_record_links(root, manifest)
        + check_verified_dates(root, manifest)
        + check_hidden_rule(root)
        + check_javascript_syntax(root)
        + check_demo_data_shape(root)
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    problems = run_all(args.root)
    if problems:
        print("Regression guard failed:")
        for problem in problems:
            print(f"- {problem}")
        return 1
    print("Regression guard passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
