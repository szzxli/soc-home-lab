"""Advent of Cyber 2026 side-practice index: covered days, ref tags, and real files."""
import re
from pathlib import Path
from urllib.parse import urlparse

from test_site import WEB, load

AOC = "aoc26.html"
REPO = WEB.parent


def _html():
    return (WEB / AOC).read_text(encoding="utf-8")


def test_lists_only_matching_days_and_affiliation():
    html = _html()
    assert "Not affiliated with TryHackMe." in html
    assert "After 24 December 2026" in html
    assert "archive" in html
    assert 'href="kev-this-week.html?ref=aoc26"' in html
    assert "4PM GMT" in html
    assert "1 to 24 December 2026" in html
    assert "synthetic" in html.lower()
    for day, topic in (
        ("D03", "Phishing Awareness"),
        ("D11", "AI Security"),
        ("D16", "Log Analysis"),
        ("D22", "AI Security"),
    ):
        assert day in html and topic in html
    for absent in ("D01", "D02", "D06", "D13", "D18", "AI Fundamentals", "Blue Team",
                   "fake", "fabricated", "prize", "walkthrough"):
        assert absent.lower() not in html.lower(), absent
    assert "https://tryhackme.com/adventofcyber26" in html
    assert "https://tryhackme.com/adventofcyber26/creators" in html
    assert "adventofcyber2026" not in html


def test_internal_links_carry_ref_before_any_fragment():
    html = _html()
    page = load(AOC)
    assert 'href="../03-phishing-analysis-lab/?ref=aoc26"' in html
    assert 'href="ai-agent-attacks.html?ref=aoc26"' in html
    assert 'href="sigma.html?ref=aoc26"' in html
    for href in page.hrefs():
        if href.startswith("#"):
            continue
        parsed = urlparse(href)
        if parsed.scheme in ("http", "https"):
            host = parsed.netloc.lower()
            if "tryhackme.com" in host or host.endswith("github.com") or "goatcounter.com" in host:
                assert "ref=" not in href, href
                continue
            assert "ref=aoc26" in parsed.query, href
        else:
            path = href.split("#", 1)[0].split("?", 1)[0]
            if path in ("aoc26.html",):
                continue
            assert "ref=aoc26" in href, href
        if "#" in href and "?" in href:
            assert href.index("?") < href.index("#"), href


def test_local_targets_exist_and_nav_is_linked():
    page = load(AOC)
    for href in page.hrefs():
        if href.startswith("#") or urlparse(href).scheme:
            continue
        path = href.split("#", 1)[0].split("?", 1)[0]
        if path in ("", "./"):
            assert (WEB / "index.html").exists()
            continue
        target = (WEB / path).resolve()
        if target.is_dir():
            assert (target / "README.md").exists() or (target / "index.html").exists(), href
        else:
            assert target.is_file(), href
    index = (WEB / "index.html").read_text(encoding="utf-8")
    nav = index[index.index('<nav class="nav"'):index.index("</nav>")]
    assert 'href="aoc26.html"' in nav
    sitemap = (REPO / "sitemap.xml").read_text(encoding="utf-8")
    assert "https://szzxli.github.io/soc-home-lab/web/aoc26.html" in sitemap
    assert any(a.get("src") == "js/analytics.js" for t, a in page.tags if t == "script")


def test_lab_links_still_match_open_lab_events():
    js = (WEB / "js" / "analytics.js").read_text(encoding="utf-8")
    assert r"demo\.html(?:$|[?#])" in js
    demo = re.compile(r"(^|/)demo\.html(?:$|[?#])")
    assert demo.search("demo.html")
    assert demo.search("demo.html?ref=aoc26")
    assert demo.search("./demo.html?ref=aoc26#report")
    assert not demo.search("demo.html.bak")
    lab = re.compile(r"(?:^|/)(0\d-[a-z0-9\-]+)", re.I)
    m = lab.search("../03-phishing-analysis-lab/?ref=aoc26")
    assert m and m.group(1).lower() == "03-phishing-analysis-lab"
    assert "open-lab/" in js
