"""Basic smoke checks for the static site in web/.

Guards the things the redesign must keep: the main CTAs, the GoatCounter /
analytics.js event hooks (open-lab/*, run-demo/*), SEO/OG meta, alt text, and
that every local link or asset resolves to a real file. Stdlib only.
Run: python -m pytest web/tests -q
"""
import json
import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

import pytest

WEB = Path(__file__).resolve().parent.parent
REPO = "https://github.com/szzxli/soc-home-lab"
LABS = ["01-mini-soc", "02-python-ioc-analyzer", "03-phishing-analysis-lab", "04-rea-triage",
        "05-soc-skills", "06-ghostaction-supply-chain", "07-kev-hunting", "08-nodered-flow-audit",
        "09-pcap-forensics", "10-multi-agent-lab"]


class Page(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.tags = []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def find(self, tag):
        return [a for t, a in self.tags if t == tag]

    def hrefs(self):
        return [a.get("href", "") for t, a in self.tags if t == "a"]


def load(name):
    return Page((WEB / name).read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def index():
    return load("index.html")


@pytest.fixture(scope="module")
def demo():
    return load("demo.html")


@pytest.fixture(scope="module")
def ai_agent_attacks():
    return load("ai-agent-attacks.html")


def test_primary_cta_goes_to_demo(index):
    prim = [a for t, a in index.tags if t == "a" and "btn-primary" in (a.get("class") or "").split()]
    assert len(prim) == 1, "exactly one primary CTA"
    assert prim[0]["href"] == "demo.html"


def test_main_functions_reachable_from_homepage(index):
    h = index.hrefs()
    assert "demo.html" in h                                   # run the demo
    assert "#kev" in h and any(a.get("id") == "kev" for _, a in index.tags)  # browse KEV labs
    assert f"{REPO}/blob/main/START_HERE.md" in h               # start here
    assert REPO in h                                           # repo
    for lab in LABS:                                           # open every lab
        assert any(x.endswith("/" + lab) for x in h), lab


def test_collapsible_sections_exist(index, demo):
    assert len(index.find("details")) >= 5
    assert len(demo.find("details")) >= 1


def test_analytics_loaded_on_every_page(index, demo, ai_agent_attacks):
    for p in (index, demo, ai_agent_attacks):
        assert any(a.get("src") == "js/analytics.js" for t, a in p.tags if t == "script")


def test_analytics_hooks_intact():
    js = (WEB / "js" / "analytics.js").read_text(encoding="utf-8")
    assert "GOATCOUNTER_CODE = 'szzxli'" in js
    for needle in ("'open-lab/'", "open-lab/live-demo", "open-lab/repo", "run-demo/sample",
                   "run-demo/pasted", "runSample", "runCustom", "customJson", "data-count"):
        assert needle in js, needle


def test_demo_controls_match_analytics_ids(demo):
    for id_ in ("runSample", "runCustom", "customJson", "report"):
        assert any(a.get("id") == id_ for _, a in demo.tags), id_


@pytest.mark.parametrize("name", ["index.html", "demo.html", "ai-agent-attacks.html", "ai-bug-bounty-scope.html", "aoc26.html", "lab-record.html"])
def test_seo_and_og_meta(name):
    p = load(name)
    props = {a.get("property") for t, a in p.tags if t == "meta"}
    names = {a.get("name") for t, a in p.tags if t == "meta"}
    assert {"og:title", "og:description", "og:url", "og:image", "og:type"} <= props
    assert {"description", "viewport", "twitter:card", "twitter:title", "twitter:image"} <= names
    assert any(a.get("rel") == "canonical" for t, a in p.tags if t == "link")
    assert any(t == "html" and a.get("lang") == "en" for t, a in p.tags)


def test_jsonld_present(index):
    assert any(a.get("type") == "application/ld+json" for t, a in index.tags if t == "script")


@pytest.mark.parametrize("name", ["index.html", "demo.html", "ai-agent-attacks.html", "ai-bug-bounty-scope.html", "lab-record.html"])
def test_images_have_alt_and_local_refs_resolve(name):
    p = load(name)
    for t, a in p.tags:
        if t == "img":
            assert (a.get("alt") or "").strip(), "img needs alt text"
        ref = a.get("href") if t in ("a", "link") else a.get("src") if t in ("img", "script") else None
        if not ref or ref.startswith("#") or urlparse(ref).scheme:
            continue
        path = ref.split("#")[0].split("?")[0] or "index.html"
        target = WEB / path
        if target.is_dir():
            target = target / "index.html"
        assert target.exists(), f"{name}: broken local ref {ref}"


# --- credibility pass (2026-10): honesty note, differentiators, go deeper, KEV tiles, noisy demo ---

def _text(name):
    return (WEB / name).read_text(encoding="utf-8")


def test_what_this_is_isnt_note_is_collapsed_in_hero():
    html = _text("index.html")
    hero = html[html.index('<div class="hero">'):html.index('<section id="labs"')]
    assert '<details class="isnt" id="what-this-is">' in hero and "<details class=\"isnt\" id=\"what-this-is\" open" not in hero
    for phrase in ("beginner-to-intermediate", "synthetic", "isn't</b> proof of job readiness", "real SOC volume"):
        assert phrase in hero, phrase


def test_differentiators_visible_in_hero():
    html = _text("index.html")
    hero = html[html.index('<div class="hero">'):html.index('<section id="labs"')]
    assert "re-verified weekly" in hero and "CISA" in hero
    assert "runs in your browser" in hero.lower()
    assert 'href="https://szzxli.github.io/soc-skills/web/?ref=home-lab"' in hero and "gap analysis" in hero


GO_DEEPER = ["https://github.com/redcanaryco/atomic-red-team", "https://bots.splunk.com/",
             "https://cyberdefenders.org/blueteam-ctf-challenges/", "https://letsdefend.io/",
             "https://blueteamlabs.online/"]


def test_go_deeper_collapsible_links(index):
    html = _text("index.html")
    block = html[html.index('<details id="go-deeper">'):]
    block = block[:block.index("</details>")]
    for url in GO_DEEPER:
        assert f'href="{url}"' in block, url
    for name in ("Atomic Red Team", "Splunk", "CyberDefenders", "LetsDefend", "Blue Team Labs Online"):
        assert name in block


def test_every_kev_tile_declares_its_kev_status(index):
    tiles = [a for t, a in index.tags if t == "article" and "data-kev" in a]
    # Every hunt-pack tile declares KEV status truthfully against the
    # manifest: data-kev="yes" only when every named CVE is in KEV,
    # data-kev="no" only when none is (or the pack has no CVE).
    # Lab 08 is a separate project tile and does not carry data-kev.
    assert tiles
    manifest = json.loads((WEB.parent / "07-kev-hunting" / "kev-manifest.json").read_text(encoding="utf-8"))
    for a in tiles:
        cves = a.get("data-cve", "").split()
        in_kev = [manifest["cves"][c]["inKev"] for c in cves]
        if a["data-kev"] == "yes":
            assert cves and all(in_kev), a
        elif a["data-kev"] == "partial":
            assert any(in_kev) and not all(in_kev), a
        else:
            assert a["data-kev"] == "no" and not any(in_kev), a
    html = _text("index.html")
    assert "PRA" not in html  # KEV, NVD and BT26-05 name Remote Support only


def test_demo_noisy_sample_button_and_files():
    demo = _text("demo.html")
    assert 'id="runNoisy"' in demo and "iocScore" in demo
    for rel in ("../02-python-ioc-analyzer/sample_data/sample_cloudtrail_noisy.json",
                "../02-python-ioc-analyzer/sample_data/sample_cloudtrail_noisy.truth.json"):
        assert f'"{rel}"' in demo and (WEB / rel).resolve().exists(), rel
    assert "run-demo/noisy" in _text("js/analytics.js")


# --- cognitive-path pass (2026-10-29): where to start, honest prerequisites, KEV legend/order, exit ---

def _section(html, sid):
    start = html.index(f'<section id="{sid}"')
    return html[start:html.index("</section>", start)]


def test_start_here_is_on_site_and_right_under_hero(index):
    html = _text("index.html")
    hero_end = html.index("</figure>")
    assert html.index('<section id="start"') < html.index('<section id="labs"')
    assert html.index('<section id="start"') > hero_end
    start = _section(html, "start")
    for path in ("New to SOC", "Practicing detection", "Interview prep"):
        assert path in start, path
    assert "03-phishing-analysis-lab" in start and "demo.html" in start
    note = start[start.index('class="sec-note start-first"'):]
    assert "path 1 first" in note[:200] and "Intermediate" in note[:200]
    assert start.index("start-first") < start.index("New to SOC")
    hero = html[html.index('<div class="hero">'):hero_end]
    assert 'href="#start"' in hero
    assert 'START_HERE.md" data-count="open-start-here">Start here' not in html


def test_hero_does_not_mention_aws_price():
    html = _text("index.html")
    hero = html[html.index('<div class="hero">'):html.index("</figure>")]
    assert "No login, no setup." not in hero
    assert "Python" in hero and "AWS" in hero
    assert "$5–15/month" not in hero
    assert "needs your own AWS account" in hero
    assert "lab 02" in hero and "not a KEV hunt pack" in hero


def test_kev_cards_method_order_and_legend(index):
    html = _text("index.html")
    kev = _section(html, "kev")
    tiles = [a for t, a in index.tags if t == "article" and "data-kev" in a]
    kinds = [a["data-kev"] for a in tiles]
    assert kinds == sorted(kinds, key=lambda k: {"yes": 0, "partial": 1, "no": 2}[k]), "KEV packs first"
    assert kev.count('class="method"') == len(tiles)
    assert kev.count("tile-noisy") == 3
    assert 'class="legend"' in kev
    assert '<span class="tag">log</span>' not in kev and '<span class="tag">detect</span>' not in kev


def test_lab_descriptions_not_duplicated():
    html = _text("index.html")
    assert 'id="lab-details"' not in html
    assert html.count("Problem:</b>") == 0


def test_after_you_finish_exit_is_last(index):
    html = _text("index.html")
    after = _section(html, "after")
    assert html.rindex("<section") == html.index('<section id="after"')
    assert "#resume-bullets-copy-ready" in after
    assert "soc-skills/web/?ref=home-lab" in after
    assert "talking points" in after.lower()


def test_sister_links_carry_ref_tag(index):
    for h in index.hrefs():
        if "szzxli.github.io/soc-skills" in h:
            assert "ref=home-lab" in h, h
            assert "ref=shl" not in h.replace("ref=home-lab", ""), h
    assert "https://szzxli.github.io/soc-skills/web/?ref=home-lab" in index.hrefs()


# --- AI agent attacks pass (2026-12-01): entry page, honest KEV status, exercise anchors ---

AI_CVES = ["CVE-2026-77936", "CVE-2026-75128", "CVE-2026-77932", "CVE-2026-109442", "CVE-2026-109437"]


def _tile_block(html, title):
    pos = html.index(title)
    start = html.rindex("<article", 0, pos)
    return html[start:html.index("</article>", pos)]


def test_ai_agent_attacks_page_structure(ai_agent_attacks):
    html = _text("ai-agent-attacks.html")
    prim = [a for t, a in ai_agent_attacks.tags if t == "a" and "btn-primary" in (a.get("class") or "").split()]
    assert len(prim) == 1, "exactly one primary CTA on AI agent attacks page"
    assert prim[0]["href"] == "#exercise-prompt-injection"
    ids = {a.get("id") for _, a in ai_agent_attacks.tags}
    for anchor in ("exercise-prompt-injection", "exercise-tool-abuse", "exercise-unauth-rce", "exercise-log-telemetry"):
        assert anchor in ids, anchor
    for event in ("ai-agent-attacks-open", "ai-exercise-prompt-injection", "ai-exercise-tool-abuse", "ai-exercise-unauth-rce"):
        assert f'data-count="{event}"' in html, event
    assert "synthetic training data" in html
    assert "plain access logs are not enough" in html


def test_ai_agent_attacks_kev_status_is_honest():
    html = _text("ai-agent-attacks.html")
    for cve in AI_CVES:
        assert cve in html, cve
    assert "not in CISA KEV" in html
    assert "ARTEX has <b>no CVE</b>" in html and "no KEV entry" in html
    manifest = json.loads((WEB.parent / "07-kev-hunting" / "kev-manifest.json").read_text(encoding="utf-8"))
    assert f"Checked {manifest['verified']['date']}" in html
    assert f"catalog {manifest['verified']['catalogVersion']}" in html
    assert 'href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"' in html
    for mapping in ("OWASP LLM01:2025 Prompt Injection", "AML.T0051 LLM Prompt Injection",
                    "OWASP LLM06:2025 Excessive Agency", "AML.T0053 AI Agent Tool Invocation",
                    "OWASP LLM02:2025 Sensitive Information Disclosure"):
        assert mapping in html, mapping


def test_ai_agent_attacks_linked_from_homepage_and_sitemap(index):
    html = _text("index.html")
    assert "ai-agent-attacks.html" in index.hrefs()
    nav = html[html.index('<nav class="nav"'):html.index("</nav>")]
    assert 'href="ai-agent-attacks.html"' in nav
    start = _section(html, "start")
    assert 'href="ai-agent-attacks.html#exercise-prompt-injection"' in start
    sitemap = (WEB.parent / "sitemap.xml").read_text(encoding="utf-8")
    assert "https://szzxli.github.io/soc-home-lab/web/ai-agent-attacks.html" in sitemap
    assert "<lastmod>2026-12-25</lastmod>" in sitemap


def test_ai_tiles_are_not_labeled_kev():
    html = _text("index.html")
    unauth = _tile_block(html, "Unauthenticated AI agent tools")
    assert 'data-kev="no"' in unauth and '<span class="tag">not KEV</span>' in unauth
    assert 'href="ai-agent-attacks.html#exercise-unauth-rce"' in unauth
    assert '<span class="tag kev">KEV</span>' not in unauth
    artex = _tile_block(html, "ARTEX agentic attacks")
    assert 'data-kev="no"' in artex and '<span class="tag">no CVE</span>' in artex
    assert 'href="ai-agent-attacks.html#exercise-tool-abuse"' in artex
    assert '<span class="tag kev">KEV</span>' not in artex
    assert re.search(r'data-cve="[^"]*CVE-2026-77936[^"]*" data-kev="no"', html)


def test_prompt_injection_sample_is_labeled_synthetic():
    sample = WEB.parent / "07-kev-hunting" / "samples" / "prompt-injection-access.log"
    text = sample.read_text(encoding="utf-8")
    assert text.startswith("# SYNTHETIC training log")
    assert "ALL DATA SYNTHETIC" in text
    assert "Ignore previous instructions" in text
    assert "quoted training phrase" in text


# --- AI bug bounty scope page (2026-12-02): policy view, sourced and dated ---

def test_bounty_scope_page_structure_and_links():
    html = _text("ai-bug-bounty-scope.html")
    page = load("ai-bug-bounty-scope.html")
    ids = {a.get("id") for _, a in page.tags}
    for anchor in ("basics", "report-checklist", "scope-map", "payout-caps"):
        assert anchor in ids, anchor
    prim = [a for t, a in page.tags if t == "a" and "btn-primary" in (a.get("class") or "").split()]
    assert len(prim) == 1 and prim[0]["href"] == "#scope-map"
    assert any(a.get("src") == "js/analytics.js" for t, a in page.tags if t == "script")
    for ex in ("exercise-prompt-injection", "exercise-tool-abuse", "exercise-unauth-rce", "exercise-log-telemetry"):
        assert f"ai-agent-attacks.html?ref=bounty-scope#{ex}" in html, ex
    assert "ai-bug-bounty-scope.html" in _text("ai-agent-attacks.html")
    assert "ai-bug-bounty-scope.html?ref=bounty-scope" in _text("index.html")
    sitemap = (WEB.parent / "sitemap.xml").read_text(encoding="utf-8")
    assert "https://szzxli.github.io/soc-home-lab/web/ai-bug-bounty-scope.html" in sitemap


def test_bounty_scope_page_every_figure_is_dated_and_sourced():
    html = _text("ai-bug-bounty-scope.html")
    assert "2026-12-02" in html and "not legal advice" in html
    for url in ("https://bughunters.google.com/about/rules/google-friends/ai-vulnerability-reward-program-rules",
                "https://www.microsoft.com/en-us/msrc/bounty-ai",
                "https://openai.com/index/safety-bug-bounty/",
                "https://openai.com/index/rewarding-defenders-with-bigger-bug-bounties/",
                "https://www.hackerone.com/policies/code-of-conduct",
                "https://www.bugcrowd.com/blog/bugcrowd-policy-changes-to-address-ai-slop-submissions/",
                "https://www.cisa.gov/resources-tools/resources/vulnerability-disclosure-policy-template",
                "https://www.defense.gov/News/Feature-Stories/Story/Article/2082161/who-wants-to-work-with-a-hacker/"):
        assert f'href="{url}"' in html, url
    for fig in ("$20,000", "$30,000", "$100,000", "$172,000", "$3,000"):
        assert fig in html, fig
    low = html.lower()
    assert "guarantee" not in low and "jun li" not in low
    assert "plain jailbreaks are generally not rewarded" in low


def test_bounty_scope_page_has_no_attack_steps():
    low = _text("ai-bug-bounty-scope.html").lower()
    for bad in ("payload", "exploit code", "proof-of-concept code", "ignore previous instructions", "curl "):
        assert bad not in low, bad


# --- weekly practice pass (2026-12-10): ten labs, site image, KEV status, next step ---

OG = "https://szzxli.github.io/soc-home-lab/web/img/og.png"
SKILL_GAPS = "https://szzxli.github.io/soc-skills/web/?ref=home-lab"


def test_homepage_lists_ten_labs():
    html = _text("index.html")
    labs = _section(html, "labs")
    assert "Ten hands-on projects" in labs
    assert "Eight hands-on" not in html
    for num, folder in (("09", "09-pcap-forensics"), ("10", "10-multi-agent-lab")):
        assert f'<span class="num">{num}</span>' in labs
        assert folder in labs


def test_site_og_image_is_local_1200x627():
    import struct
    png = WEB / "img" / "og.png"
    data = png.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    assert struct.unpack(">II", data[16:24]) == (1200, 627)
    for bad in (b"Jun Li", b"Li Jun", b"SZZXLI", b"szzxli"):
        assert bad not in data
    for name in ("index.html", "demo.html", "sigma.html", "aoc26.html", "attack-layer.html",
                 "ai-agent-attacks.html", "ai-bug-bounty-scope.html", "kev-this-week.html"):
        html = _text(name)
        assert "opengraph.githubassets.com" not in html
        assert f'property="og:image" content="{OG}"' in html
        assert f'name="twitter:image" content="{OG}"' in html


def test_kev_week_status_and_intel_reasons():
    # Counts come from the generated page itself (tools/gen_kev_week.py),
    # never hardcoded here: covered + intel-only + explicitly uncovered must
    # add up to the new entries, and the homepage summary must match.
    html = _text("kev-this-week.html")
    m = re.search(
        r'id="week-status">This week: (\d+) new KEV entries; '
        r'(\d+) covered by (\d+) hunt packs; '
        r'(\d+) intel-only with reasons recorded'
        r'(?:; (\d+) not covered yet)?\. '
        r'Next weekly update: (\d{4}-\d{2}-\d{2})\.</p>', html)
    assert m, "week-status summary missing or malformed"
    new_entries, covered, packs, intel = (int(m.group(i)) for i in range(1, 5))
    uncovered = int(m.group(5) or 0)
    assert uncovered == html.count("<td>not covered yet</td>"), "uncovered count differs from the weekly table"
    assert covered + intel + uncovered == new_entries
    assert 0 < packs <= covered or covered == 0
    summary = m.group(0).split(">", 1)[1].removesuffix("</p>")
    assert summary in _text("index.html"), "homepage weekly summary out of sync"
    assert SKILL_GAPS in html


def test_checklist_packs_are_not_labelled_python():
    # Checklist-only packs ship no detection script, so their tiles must
    # not carry the Python prerequisite tag; script packs must.
    html = _text("index.html")
    tiles = re.findall(
        r'<article class="tile[^"]*" data-[^>]*data-kev="(?:yes|partial|no)">(.*?)</article>',
        html, re.S)
    assert tiles
    for tile in tiles:
        if 'class="method">Checklist pack:' in tile:
            assert '<span class="pq">Python</span>' not in tile
        else:
            assert '<span class="pq">Python</span>' in tile
    assert "Every pack includes" not in html


def test_tile_long_words_wrap_on_narrow_screens():
    # Long unbroken names (IOSurfaceAccelerator) must not overflow a
    # 360px tile: headings and body text both wrap anywhere.
    css = (WEB / "css" / "style.css").read_text(encoding="utf-8")
    assert ".tile h3 a, .tile p { overflow-wrap: anywhere; }" in css


def test_after_you_practice_links_hunt_pages():
    assert 'id="after-you-practice"' in _text("index.html")
    assert SKILL_GAPS in _text("index.html")
    for path in (WEB.parent / "07-kev-hunting").glob("hunt-checklist*.md"):
        assert SKILL_GAPS in path.read_text(encoding="utf-8"), path.name


def test_kev_week_page_does_not_repeat_a_cve_row():
    import re
    rows = re.findall(r"<tr><td>(CVE-[0-9]+-[0-9]+)</td>", _text("kev-this-week.html"))
    assert rows and len(rows) == len(set(rows)), "a CVE appears in both tables"


def test_kev_week_tables_scroll_inside_a_wrapper():
    html = _text("kev-this-week.html")
    assert html.count('<div class="table-wrap">\n<table class="sum">') == 2
    css = (WEB / "css" / "style.css").read_text(encoding="utf-8")
    assert ".table-wrap { overflow-x: auto; }" in css


SOC_SKILL_FOLDERS = [
    "alert-triage",
    "incident-report",
    "cloudtrail-ioc",
    "phishing-analysis",
    "binary-triage",
    "detection-engineering",
    "yaral-detection",
    "sigma-rule-pack",
    "intent-drift-ledger",
]


def test_soc_agent_skill_pack_counts_nine_skills():
    # Tier-1 is the analyst loop all nine skills cover, not a subset of six.
    folders = sorted(p.name for p in (WEB.parent / "05-soc-skills" / "skills").iterdir() if p.is_dir())
    assert folders == sorted(SOC_SKILL_FOLDERS)
    block = _tile_block(_text("index.html"), "SOC agent skill pack")
    assert (
        "Nine Tier-1 agent skills (triage, incident report, CloudTrail, phishing, "
        "binary triage, detection engineering, YARA-L, Sigma rules, intent-drift ledger) "
        "to copy into an agent."
    ) in block
    for page in WEB.glob("*.html"):
        assert "Six Tier-1" not in page.read_text(encoding="utf-8"), page.name


def test_every_soc_skills_link_uses_home_lab_ref():
    root = WEB.parent
    bad = []
    for path in root.rglob("*"):
        if path.suffix not in {".html", ".md", ".py"} or ".git" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        for url in re.findall(r"https://szzxli\.github\.io/soc-skills/web/\?[^\"'\s)>]+", text):
            if "ref=home-lab" not in url:
                bad.append(f"{path.relative_to(root)}: {url}")
    assert not bad, bad
