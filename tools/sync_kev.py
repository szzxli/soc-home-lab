#!/usr/bin/env python3
"""Sync tracked CVEs, generated KEV blocks and homepage tiles to the CISA KEV feed.

  python3 tools/sync_kev.py [--feed kev.json] [--stamp]

Updates only CVEs already tracked in the manifest. A CVE removed from the feed
stops the sync for manual review. Without changed CVEs (or --stamp) the verified
date is left alone, so an unchanged feed produces no commit. Never touches
bounty files. Stdlib only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import verify_kev as vk  # noqa: E402

TILE = re.compile(r'^<article class="tile[^"]*" data-cve="([^"]*)" data-kev="(yes|partial|no)">.*</article>$')
TAG = re.compile(r'(</h3>)<span class="tag(?: kev)?">(?:KEV|not KEV|KEV: \d+ of \d+)</span>')
ABSENT = re.compile(r"\s*\bNot in CISA KEV(?: at (?:the )?\d{4}-\d{2}-\d{2} check)?\.\s*$", re.I)


def excluded(rel: str) -> bool:
    return "bounty" in rel.lower()


def update_manifest(manifest: dict, feed: dict) -> list[str]:
    idx = vk.feed_index(feed)
    changed = []
    removed = [c for c, m in manifest["cves"].items() if m["inKev"] and c.upper() not in idx]
    if removed:
        raise ValueError("CVEs removed from the CISA KEV feed need manual review: " + ", ".join(removed))
    for cve, m in manifest["cves"].items():
        entry = idx.get(cve.upper())
        if entry is None:
            continue
        if m["inKev"] and all((m.get(f) or "").strip() == (entry.get(f) or "").strip() for f in vk.FIELDS):
            continue
        was = m["inKev"]
        new = dict(m)
        new["inKev"] = True
        for f in vk.FIELDS:
            new[f] = entry[f]
        if not was:
            note = new.get("note", "")
            if note:
                note = ABSENT.sub("", note).strip()
                update = f"Added to CISA KEV {entry['dateAdded']}, federal due {entry['dueDate']}."
                new["note"] = (note + " " + update).strip()
        manifest["cves"][cve] = new
        changed.append(cve)
    return changed


def tile_status(cves: list[str], data: dict) -> str:
    count = sum(1 for c in cves if data.get(c.upper(), {}).get("inKev"))
    if not count:
        return "no"
    return "yes" if count == len(cves) else "partial"


def sync_tiles(html: str, manifest: dict) -> str:
    data = {c.upper(): m for c, m in manifest["cves"].items()}
    lines = html.splitlines(keepends=True)
    priority = {"yes": 0, "partial": 1, "no": 2}
    for i, line in enumerate(lines):
        mt = TILE.match(line.rstrip("\r\n"))
        if not mt or "bounty" in line.lower():
            continue
        cves = mt.group(1).split()
        status = tile_status(cves, data)
        if status == mt.group(2) and status != "partial":
            continue
        count = sum(1 for c in cves if data.get(c.upper(), {}).get("inKev"))
        if cves:
            label = {"yes": '<span class="tag kev">KEV</span>',
                     "no": '<span class="tag">not KEV</span>',
                     "partial": f'<span class="tag kev">KEV: {count} of {len(cves)}</span>'}[status]
            if not TAG.search(line):
                raise ValueError(f"homepage tile has no recognized KEV label: {' '.join(cves)}")
            line = TAG.sub(lambda m: m.group(1) + label, line, count=1)
        line = re.sub(r'data-kev="(?:yes|partial|no)"', f'data-kev="{status}"', line, count=1)
        lines[i] = line

    # Keep KEV packs first within each contiguous group of homepage tiles.
    i = 0
    while i < len(lines):
        if not TILE.match(lines[i].rstrip("\r\n")):
            i += 1
            continue
        j = i
        while j < len(lines) and TILE.match(lines[j].rstrip("\r\n")):
            j += 1
        group = lines[i:j]
        if not any("bounty" in x.lower() for x in group):
            lines[i:j] = sorted(group, key=lambda x: priority[TILE.match(x.rstrip("\r\n")).group(2)])
        i = j
    return "".join(lines)


def update_stamps(manifest: dict, old: dict, root: Path) -> None:
    ver = manifest["verified"]
    files = sorted({p for g in vk.SCAN_GLOBS for p in root.glob(g)})
    for path in files:
        rel = path.relative_to(root).as_posix()
        if excluded(rel) or rel in vk.GENERATED_FEED_PAGES:
            continue
        text = path.read_text(encoding="utf-8")

        def repl(m):
            s = m.group(0)
            # Replace the two captures from the end so offsets stay valid.
            for g in (2, 1):
                a, b = m.start(g) - m.start(0), m.end(g) - m.start(0)
                val = ver["date"] if g == 1 else ver["catalogVersion"]
                s = s[:a] + val + s[b:]
            return s

        new = vk.VERIFIED.sub(repl, text)
        if rel == "web/ai-agent-attacks.html":
            new = new.replace(f"Checked {old['date']} against catalog {old['catalogVersion']}",
                              f"Checked {ver['date']} against catalog {ver['catalogVersion']}")
        if new != text:
            path.write_text(new, encoding="utf-8")


def fix_simple_prose(changed: list[str], manifest: dict, root: Path) -> None:
    """Correct unambiguous one-CVE negative status lines; leave other prose to
    the verifier so an ambiguous claim stops the commit."""
    data = manifest["cves"]
    files = sorted({p for g in vk.SCAN_GLOBS for p in root.glob(g)})
    for path in files:
        rel = path.relative_to(root).as_posix()
        if excluded(rel) or path.suffix != ".md":
            continue
        text = path.read_text(encoding="utf-8")
        protected = [(m.start(), m.end()) for rx in (vk.BLOCK_RE, vk.INTEL_RE) for m in rx.finditer(text)]
        out, pos = [], 0
        for line in text.splitlines(keepends=True):
            new = line
            if not any(a <= pos < b for a, b in protected):
                cves = vk._cves_in(line)
                if len(cves) == 1 and cves[0] in changed:
                    c = cves[0]
                    e = data[c]
                    # Only a trailing status statement, not a mixed sentence.
                    pat = re.compile(r"(\*\*)?not in CISA KEV(\*\*)?\.$", re.I)
                    body = line.rstrip("\n")
                    if pat.search(body) and not vk.POSITIVE.search(body.replace("*", "")):
                        new = pat.sub(lambda m: f"**in CISA KEV** (added {e['dateAdded']}, federal due {e['dueDate']}).",
                                      body) + ("\n" if line.endswith("\n") else "")
            out.append(new)
            pos += len(line)
        result = "".join(out)
        if result != text:
            path.write_text(result, encoding="utf-8")


def sync_lab_records(manifest: dict, root: Path) -> None:
    """Add the self-attested completion link when a checklist becomes a KEV lab."""
    for pack in manifest["packs"]:
        rel = pack["file"]
        pid = str(pack.get("id") or "")
        if excluded(rel) or not pid or not pack.get("title") or not rel.startswith("07-kev-hunting/"):
            continue
        if not any(manifest["cves"][c]["inKev"] for c in pack["cves"]):
            continue
        path = root / rel
        text = path.read_text(encoding="utf-8")
        if f"lab-record.html?lab={pid}&ref=lab-cert" in text:
            continue
        link = (f"Make a [self-attested completion record](https://szzxli.github.io/soc-home-lab/web/"
                f"lab-record.html?lab={pid}&ref=lab-cert). It is not a certificate and cannot be verified.\n\n")
        section = text.rfind("## After you practice")
        marker = text.find("Check your skill gaps", section if section >= 0 else 0)
        if marker >= 0 and section >= 0:
            text = text[:marker] + link + text[marker:]
        else:
            text = text.rstrip() + "\n\n" + link.rstrip() + "\n"
        path.write_text(text, encoding="utf-8")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--feed", help="local CISA KEV JSON copy")
    ap.add_argument("--stamp", action="store_true", help="stamp the current catalog even if tracked CVEs are unchanged")
    ap.add_argument("--repo", default=str(ROOT))
    ap.add_argument("--save-feed", help="save the fetched feed for later steps")
    args = ap.parse_args(argv)
    root = Path(args.repo)
    feed, errors = None, []
    for source in ([args.feed] if args.feed else [vk.FEED_URL, vk.MIRROR_URL]):
        try:
            feed = vk.load_feed(source)
            if not feed["vulnerabilities"] or not feed.get("catalogVersion"):
                raise ValueError("empty feed or missing catalog version")
            break
        except Exception as exc:
            feed = None
            errors.append(f"{source}: {exc}")
    if feed is None:
        print("ERROR: could not load the CISA KEV feed:\n  " + "\n  ".join(errors), file=sys.stderr)
        return 2
    if args.save_feed:
        Path(args.save_feed).write_text(json.dumps(feed), encoding="utf-8")
    manifest = vk.load_manifest(root)
    old = dict(manifest["verified"])
    try:
        changed = update_manifest(manifest, feed)
        index = root / "web" / "index.html"
        new_index = sync_tiles(index.read_text(encoding="utf-8"), manifest) if index.exists() else None
    except (ValueError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if changed or args.stamp:
        today = dt.datetime.now(dt.timezone.utc).date().isoformat()
        manifest["verified"] = {"date": today, "catalogVersion": feed["catalogVersion"]}
        (root / vk.MANIFEST).write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        vk.write_blocks(manifest, root)
        update_stamps(manifest, old, root)
        fix_simple_prose(changed, manifest, root)
    sync_lab_records(manifest, root)
    if new_index is not None:
        # Stamps may have changed the same file; reapply tile changes.
        current = sync_tiles(index.read_text(encoding="utf-8"), manifest)
        if current != index.read_text(encoding="utf-8"):
            index.write_text(current, encoding="utf-8")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
            fh.write(f"changed={'true' if changed or args.stamp else 'false'}\n")
    print(f"CISA KEV catalog {feed['catalogVersion']}: updated {len(changed)} tracked CVE(s)"
          + (": " + ", ".join(changed) if changed else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
