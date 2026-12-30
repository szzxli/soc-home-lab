"""Offline tests for tools/sync_kev.py."""
import json
import sys
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parent.parent
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))
import sync_kev as sk  # noqa: E402
import verify_kev as vk  # noqa: E402


def manifest():
    return {"verified": {"date": "2026-12-29", "catalogVersion": "2026.12.29"},
            "cves": {
                "CVE-2026-10001": {"inKev": False, "vendorProject": "A", "product": "P", "note": "Details. Not in CISA KEV."},
                "CVE-2026-10002": {"inKev": False, "vendorProject": "A", "product": "P"},
            }, "packs": [], "intel": []}


def feed():
    return {"catalogVersion": "2026.12.30", "vulnerabilities": [
        {"cveID": "CVE-2026-10001", "vendorProject": "A", "product": "Product",
         "vulnerabilityName": "A Product Vulnerability", "dateAdded": "2026-12-30", "dueDate": "2027-01-02"}]}


def tile(cves, status="no", label="not KEV", name="pack"):
    return (f'<article class="tile" data-cve="{cves}" data-kev="{status}"><h3><a href="{name}.html">Pack</a></h3>'
            f'<span class="tag">{label}</span><p class="method">Checklist pack: review.</p></article>\n')


def test_sync_updates_tracked_cves_and_is_idempotent():
    m = manifest()
    assert sk.update_manifest(m, feed()) == ["CVE-2026-10001"]
    e = m["cves"]["CVE-2026-10001"]
    assert e["inKev"] and e["product"] == "Product" and e["dueDate"] == "2027-01-02"
    assert "Not in CISA KEV" not in e["note"]
    assert not m["cves"]["CVE-2026-10002"]["inKev"]
    assert sk.update_manifest(m, feed()) == []
    f = feed()
    f["vulnerabilities"][0]["cveID"] = "CVE-2026-10002"
    with pytest.raises(ValueError, match="removed"):
        sk.update_manifest(m, f)


def test_partial_and_full_tiles_are_truthful_and_ordered():
    m = manifest()
    sk.update_manifest(m, feed())
    bounty = tile("", "no", "no CVE", "bounty-tools")
    html = (tile("CVE-2026-10002") +
            tile("CVE-2026-10001 CVE-2026-10002") +
            tile("CVE-2026-10001"))
    out = sk.sync_tiles(html, m)
    lines = out.splitlines()
    assert 'data-kev="yes"' in lines[0] and ">KEV<" in lines[0]
    assert 'data-kev="partial"' in lines[1] and ">KEV: 1 of 2<" in lines[1]
    assert 'data-kev="no"' in lines[2]
    assert sk.sync_tiles(out, m) == out
    assert sk.sync_tiles(bounty, m) == bounty


def test_verifier_rejects_incorrect_partial_label(tmp_path):
    m = manifest()
    sk.update_manifest(m, feed())
    (tmp_path / "web").mkdir()
    p = tmp_path / "web" / "index.html"
    p.write_text(tile("CVE-2026-10001 CVE-2026-10002", "partial", "KEV: 1 of 2"))
    assert vk.scan_claims(m, feed(), tmp_path) == []
    p.write_text(tile("CVE-2026-10001 CVE-2026-10002", "partial", "KEV: 2 of 2"))
    assert vk.scan_claims(m, feed(), tmp_path)
    p.write_text(tile("CVE-2026-10001", "partial", "KEV: 1 of 1"))
    assert vk.scan_claims(m, feed(), tmp_path)


def test_workflow_commits_homepage_and_syncs_daily():
    w = (ROOT / ".github/workflows/kev-week.yml").read_text()
    assert '"web/index.html"' in w
    assert "tools/sync_kev.py" in w
    assert '"47 17 * * 0,2-6"' in w
    assert "--force" not in w


def test_unchanged_feed_does_not_write(tmp_path):
    m = manifest()
    sk.update_manifest(m, feed())
    (tmp_path / "07-kev-hunting").mkdir()
    (tmp_path / "web").mkdir()
    (tmp_path / vk.MANIFEST).write_text(json.dumps(m, indent=2) + "\n")
    (tmp_path / "web/index.html").write_text(sk.sync_tiles(tile("CVE-2026-10001"), m))
    (tmp_path / "web/bounty-tools.html").write_text("verified 2026-12-29 (catalog version 2026.12.29)")
    fp = tmp_path / "feed.json"
    fp.write_text(json.dumps(feed()))
    def snapshot():
        return {p.relative_to(tmp_path).as_posix(): p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    before = snapshot()
    assert sk.main(["--repo", str(tmp_path), "--feed", str(fp)]) == 0
    assert snapshot() == before


def test_lab_record_link_added_for_new_kev_pack(tmp_path):
    m = manifest()
    sk.update_manifest(m, feed())
    m["packs"] = [{"id": "p", "title": "P", "file": "07-kev-hunting/p.md", "cves": ["CVE-2026-10001"]},
                  {"id": "q", "title": "Q", "file": "07-kev-hunting/q.md", "cves": ["CVE-2026-10002"]}]
    (tmp_path / "07-kev-hunting").mkdir()
    for n in ("p", "q"):
        (tmp_path / f"07-kev-hunting/{n}.md").write_text("## After you practice\n\nCheck your skill gaps.\n")
    sk.sync_lab_records(m, tmp_path)
    p = (tmp_path / "07-kev-hunting/p.md").read_text()
    assert p.count("lab-record.html?lab=p&ref=lab-cert") == 1
    assert "lab-record" not in (tmp_path / "07-kev-hunting/q.md").read_text()
    sk.sync_lab_records(m, tmp_path)
    assert (tmp_path / "07-kev-hunting/p.md").read_text() == p
