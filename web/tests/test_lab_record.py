"""Self-study completion record: labs from the manifest, no certificate, name stays local."""
import json
import re
import shutil
import struct
import subprocess
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from test_site import WEB, load

REPO = WEB.parent
PAGE = "lab-record.html"
JS = WEB / "js" / "lab-record.js"
MANIFEST = REPO / "07-kev-hunting" / "kev-manifest.json"
OG = WEB / "img" / "lab-record-og.png"

FORBIDDEN = (
    "certified",
    "certificate of",
    "profile/add",
    "certification_name",
    "licenses & certifications",
    "licenses and certifications",
    "answer hash",
    "sha256",
    "serial=",
)


def _html():
    return (WEB / PAGE).read_text(encoding="utf-8")


def _js():
    return JS.read_text(encoding="utf-8")


def _manifest():
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def _png_size(path):
    data = path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    assert data[12:16] == b"IHDR"
    return struct.unpack(">II", data[16:24])


def test_page_says_record_not_certificate_and_names_only_david_lee():
    html = _html()
    low = html.lower()
    assert "not a certificate" in low
    assert "cannot be verified" in low
    assert "synthetic" in low
    assert "detection practice" in low
    assert "self-attested" in low
    assert html.count("David Lee") == 2
    assert 'placeholder="David Lee"' in html
    assert "Example: David Lee." in html
    for bad in FORBIDDEN:
        assert bad not in low, bad
    assert "David" not in _js()
    for bad in ("localStorage", "sessionStorage", "sendBeacon", "XMLHttpRequest", "indexedDB", "document.cookie"):
        assert bad not in _js(), bad
    assert _js().count("fetch(") == 1
    assert "../07-kev-hunting/kev-manifest.json" in _js()


def test_no_form_and_name_field_is_not_submitted():
    page = load(PAGE)
    assert not any(t == "form" for t, _ in page.tags)
    inputs = [a for t, a in page.tags if t == "input"]
    assert len(inputs) == 1
    assert "name" not in inputs[0]
    assert inputs[0]["id"] == "learner-name"
    assert inputs[0].get("autocomplete") == "off"
    for sid in ("share-linkedin", "share-x", "share-bluesky"):
        share = [a for t, a in page.tags if t == "a" and a.get("id") == sid]
        assert len(share) == 1 and "href" not in share[0], sid
    for t, a in page.tags:
        href = (a.get("href") or "") + (a.get("action") or "")
        low = href.lower()
        assert "profile/add" not in low
        assert "certification" not in low


def test_events_and_inbound_ref():
    html = _html()
    for event in ("lab-record/generate", "lab-record/download", "lab-record/copy-text", "lab-record/share-linkedin", "lab-record/share-x", "lab-record/share-bluesky"):
        assert html.count(f'data-count="{event}"') == 1, event
    index = (WEB / "index.html").read_text(encoding="utf-8")
    assert index.count('href="lab-record.html?ref=lab-cert"') == 2
    sitemap = (REPO / "sitemap.xml").read_text(encoding="utf-8")
    assert "https://szzxli.github.io/soc-home-lab/web/lab-record.html" in sitemap
    assert 'content="https://szzxli.github.io/soc-home-lab/web/img/lab-record-og.png"' in html


def test_og_image_is_1200x627_and_name_free():
    assert _png_size(OG) == (1200, 627)
    raw = OG.read_bytes()
    for needle in (b"David", b"certified", b"certificate of", b"serial"):
        assert needle not in raw


def test_every_manifest_pack_has_a_lab_file():
    manifest = _manifest()
    assert manifest["packs"] and manifest["intel"]
    for pack in manifest["packs"]:
        assert (REPO / pack["file"]).is_file(), pack["id"]
    for item in manifest["intel"]:
        assert item["cve"].startswith("CVE-")
        assert item.get("why")


def test_query_guard_and_pack_split():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    html = _html()
    guard = re.search(r'<script id="lab-record-query-guard">(.*?)</script>', html, re.S)
    assert guard, "query guard script missing"
    cases = [
        "",
        "?lab=plex2shell",
        "?lab=plex2shell&name=David+Lee",
        "?name=David%20Lee",
        "?lab=David%20Lee",
        "?lab=DavidLee",
        "?ref=lab-cert&lab=plex2shell",
        "?ref=shl-share&lab=plex2shell",
        "?ref=other",
        "?nocount=1&lab=plex2shell",
        "?v=DavidLee",
        "?lab=CVE-2026-106931",
        "?lab=cve-2026-106931",
        "?lab=../secret",
        "?cachebust=David",
        "?cb=2&_=9",
        "?foo=bar&lab=m365",
        "?learner=David%20Lee&ref=lab-cert",
    ]
    runner = r"""
const fs = require('fs');
const vm = require('vm');
const cases = %s;
const guardSrc = %s;
const jsSrc = fs.readFileSync(%s, 'utf8');
const jsBox = { URLSearchParams, console };
jsBox.globalThis = jsBox;
vm.createContext(jsBox);
vm.runInContext(jsSrc, jsBox);
const api = jsBox.LabRecord;
const out = cases.map((search) => {
  const history = { url: null, replaceState(_a, _b, url) { this.url = url; } };
  const box = { URLSearchParams, location: { search, pathname: '/soc-home-lab/web/lab-record.html', hash: '' }, history };
  vm.createContext(box);
  vm.runInContext(guardSrc, box);
  const fromGuard = box.history.url == null
    ? (search.charAt(0) === '?' ? search.slice(1) : search)
    : (box.history.url.split('?')[1] || '');
  return {
    search,
    guard: fromGuard,
    js: api.sanitizeSearch(search),
    publicPage: api.publicPage('plex2shell'),
    sharePage: api.sharePage('plex2shell'),
    share: api.shareCopy({ id: 'plex2shell', title: 'Plex2Shell (Plex Media Server RCE chain)', cves: ['CVE-2026-106931'], kevCount: 1 }, '2026-12-21'),
    linkedin: api.linkedInHref('plex2shell'),
    x: api.xHref({ id: 'plex2shell', title: 'Plex2Shell (Plex Media Server RCE chain)' }),
    bluesky: api.blueskyHref({ id: 'plex2shell', title: 'Plex2Shell (Plex Media Server RCE chain)' }),
    file: api.fileName('plex2shell'),
    name: api.cleanName('  David   Lee \n'),
    longName: api.cleanName('A'.repeat(200)).length,
    lists: api.packLists(JSON.parse(fs.readFileSync(%s, 'utf8')))
  };
});
console.log(JSON.stringify(out));
""" % (json.dumps(cases), json.dumps(guard.group(1)), json.dumps(str(JS)), json.dumps(str(MANIFEST)))
    res = json.loads(subprocess.run([node, "-e", runner], capture_output=True, text=True, check=True).stdout)
    manifest = _manifest()
    for row in res:
        assert row["guard"] == row["js"], row
        assert "David" not in row["guard"], row
        assert "name=" not in row["guard"], row
    by_search = {row["search"]: row for row in res}
    assert by_search["?lab=plex2shell&name=David+Lee"]["js"] == "lab=plex2shell"
    assert by_search["?name=David%20Lee"]["js"] == ""
    assert by_search["?lab=David%20Lee"]["js"] == ""
    assert by_search["?lab=DavidLee"]["js"] == ""
    assert by_search["?ref=lab-cert&lab=plex2shell"]["js"] == "lab=plex2shell&ref=lab-cert"
    assert by_search["?ref=shl-share&lab=plex2shell"]["js"] == "lab=plex2shell&ref=shl-share"
    assert by_search["?ref=other"]["js"] == ""
    assert by_search["?v=DavidLee"]["js"] == "v=1"
    assert by_search["?lab=CVE-2026-106931"]["js"] == "lab=CVE-2026-106931"
    assert by_search["?cachebust=David"]["js"] == "cachebust=1"
    assert by_search["?learner=David%20Lee&ref=lab-cert"]["js"] == "ref=lab-cert"
    sample = res[0]
    assert sample["name"] == "David Lee"
    assert sample["longName"] == 80
    assert sample["file"] == "soc-home-lab-self-study-record-plex2shell.png"
    assert "David" not in sample["file"]
    assert sample["publicPage"] == "https://szzxli.github.io/soc-home-lab/web/lab-record.html?lab=plex2shell&ref=lab-cert"
    assert sample["sharePage"] == "https://szzxli.github.io/soc-home-lab/web/lab-record.html?lab=plex2shell&ref=shl-share"
    assert "David" not in sample["share"] and "not a certificate" in sample["share"].lower()
    assert "It covers 1 CVE listed in the CISA KEV catalog." in sample["share"]
    assert "Noted on 2026-12-21." in sample["share"]
    assert sample["share"].rstrip().endswith(sample["sharePage"])
    assert "profile/add" not in sample["linkedin"]
    href = urlparse(sample["linkedin"])
    assert href.netloc == "www.linkedin.com" and href.path == "/sharing/share-offsite/"
    shared = parse_qs(href.query)["url"][0]
    assert shared == sample["sharePage"]
    assert "David" not in sample["linkedin"]
    x_href = urlparse(sample["x"])
    assert x_href.netloc == "x.com" and x_href.path == "/intent/post"
    assert sample["sharePage"] in parse_qs(x_href.query)["text"][0]
    assert "not a certificate" in parse_qs(x_href.query)["text"][0]
    b_href = urlparse(sample["bluesky"])
    assert b_href.netloc == "bsky.app" and b_href.path == "/intent/compose"
    assert sample["sharePage"] in parse_qs(b_href.query)["text"][0]
    lists = sample["lists"]
    assert {p["id"] for p in lists["labs"]} == {p["id"] for p in manifest["packs"]}
    assert {p["id"] for p in lists["unavailable"]} == {p["cve"] for p in manifest["intel"]}
    assert not ({p["id"] for p in lists["labs"]} & {p["id"] for p in lists["unavailable"]})
    for item in lists["unavailable"]:
        assert item["why"]


def _enabled_pack_ids(manifest):
    """Same gate lab-record.js uses before a pack can be selected."""
    ids = set()
    for pack in manifest["packs"]:
        pid = pack.get("id") or ""
        if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}", pid) and pack.get("title"):
            ids.add(pid)
    return ids


def _kev_record_ids(manifest):
    """Enabled packs under 07-kev-hunting that cover a CVE marked inKev."""
    inkev = {c.upper() for c, v in manifest["cves"].items() if v.get("inKev")}
    ids = set()
    for pack in manifest["packs"]:
        path = pack.get("file") or ""
        if not path.startswith("07-kev-hunting/"):
            continue
        if not (REPO / path).is_file():
            continue
        if any(c.upper() in inkev for c in pack.get("cves") or []):
            ids.add(pack["id"])
    return ids


def _lab_record_urls(*texts):
    found = []
    for text in texts:
        found += re.findall(r'href="([^"]*lab-record\.html[^"]*)"', text)
        found += re.findall(r'\]\(([^)]*lab-record\.html[^)]*)\)', text)
    return found


def test_every_lab_record_link_names_an_enabled_pack():
    manifest = _manifest()
    enabled = _enabled_pack_ids(manifest)
    kev_ids = _kev_record_ids(manifest)
    assert "cisco-esa" in kev_ids
    assert kev_ids <= enabled
    intel_ids = {item["cve"] for item in manifest["intel"]}
    non_kev = enabled - kev_ids
    assert non_kev  # non-KEV lab packs stay enabled and may link records
    texts = []
    for path in (WEB.glob("*.html")):
        texts.append(path.read_text(encoding="utf-8"))
    for path in (REPO / "07-kev-hunting").glob("hunt-checklist*.md"):
        texts.append(path.read_text(encoding="utf-8"))
    texts.append((REPO / "08-nodered-flow-audit" / "hunt-checklist.md").read_text(encoding="utf-8"))
    urls = _lab_record_urls(*texts)
    named = []
    for url in urls:
        query = parse_qs(urlparse(url).query)
        if "lab" not in query:
            assert url.endswith("lab-record.html?ref=lab-cert") or url.endswith("lab-record.html"), url
            continue
        lab = query["lab"][0]
        # Any enabled pack with a lab record may be linked, KEV or not;
        # non-KEV lab packs (Mitel, NetScaler, Oracle, Xen, DEUTZ, ...)
        # use the same self-attested record flow.
        assert lab in enabled, lab
        assert lab not in intel_ids
        assert f"lab-record.html?lab={lab}&ref=lab-cert" in url
        named.append(lab)
    index = (WEB / "index.html").read_text(encoding="utf-8")
    assert index.count('href="lab-record.html?ref=lab-cert"') == 2
    assert kev_ids <= set(named) <= enabled
    for pack in manifest["packs"]:
        path = REPO / pack["file"]
        body = path.read_text(encoding="utf-8")
        needle = f"lab-record.html?lab={pack['id']}&ref=lab-cert"
        if pack["id"] in kev_ids:
            assert needle in body, pack["id"]
            assert "self-attested completion record" in body
            assert "not a certificate" in body
        else:
            assert "lab-record.html" not in body, pack["id"]
    aoc = (WEB / "aoc26.html").read_text(encoding="utf-8")
    assert "lab-record.html" not in aoc
