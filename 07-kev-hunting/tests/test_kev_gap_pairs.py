"""Verified detection + test pairs for high-EPSS KEV gaps.

Each pair = a Sigma rule in 07-kev-hunting/detect/ + labeled synthetic telemetry
(malicious + benign look-alikes) in 07-kev-hunting/samples/pairs/. The rule is
evaluated with the same engine the browser benchmark uses
(web/js/sigma-benchmark.js), so the pytest result and the sigma.html score agree.

CVEs covered: CVE-2026-109618, CVE-2026-109619 (php2shell), CVE-2022-0342 (Zyxel),
CVE-2026-142748 (NemesIIS), CVE-2025-29927 (Next.js), CVE-2025-4123 (Grafana),
CVE-2026-105519 (IIS), CVE-2026-104935 (Ivanti), CVE-2026-105134 and CVE-2026-105133 (AhsayCBS),
CVE-2026-123903 (vCenter), CVE-2026-125615 (Movable Type), CVE-2026-42897 (Exchange),
CVE-2026-145705 (iis2bleed), CVE-2026-142383 (FortiWeb).
Skipped CVEs are recorded in ../kev-gap-skips.md so a skip note is not counted as a test.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
DETECT = ROOT / "07-kev-hunting" / "detect"
PAIRS = ROOT / "07-kev-hunting" / "samples" / "pairs"
ENGINE = ROOT / "web" / "js" / "sigma-benchmark.js"

CASES = {
    "php2shell": ("php2shell-sysmon-sigma.yml", "php2shell-sysmon.jsonl", ["CVE-2026-109618", "CVE-2026-109619"]),
    "zyxel-2022-0342": ("cve-2022-0342-zyxel-sigma.yml", "cve-2022-0342-zyxel.jsonl", ["CVE-2022-0342"]),
    "nemesiis-2026-142748": ("cve-2026-142748-nemesiis-sigma.yml", "cve-2026-142748-nemesiis.jsonl", ["CVE-2026-142748"]),
    "nextjs-2025-29927": ("cve-2025-29927-nextjs-sigma.yml", "cve-2025-29927-nextjs.jsonl", ["CVE-2025-29927"]),
    "grafana-2025-4123": ("cve-2025-4123-grafana-sigma.yml", "cve-2025-4123-grafana.jsonl", ["CVE-2025-4123"]),
    "iis-2026-105519": ("cve-2026-105519-iis-sigma.yml", "cve-2026-105519-iis.jsonl", ["CVE-2026-105519"]),
    "ivanti-2026-104935": ("cve-2026-104935-ivanti-sigma.yml", "cve-2026-104935-ivanti.jsonl", ["CVE-2026-104935"]),
    "ahsay-2026-105134": ("cve-2026-105134-ahsay-sigma.yml", "cve-2026-105134-ahsay.jsonl", ["CVE-2026-105134"]),
    "ahsay-2026-105133": ("cve-2026-105133-ahsay-sigma.yml", "cve-2026-105133-ahsay.jsonl", ["CVE-2026-105133"]),
    "vcenter-2026-123903": ("cve-2026-123903-vcenter-sigma.yml", "cve-2026-123903-vcenter.jsonl", ["CVE-2026-123903"]),
    "movabletype-2026-125615": ("cve-2026-125615-movabletype-sigma.yml", "cve-2026-125615-movabletype.jsonl", ["CVE-2026-125615"]),
    "exchange-2026-42897": ("cve-2026-42897-exchange-sigma.yml", "cve-2026-42897-exchange.jsonl", ["CVE-2026-42897"]),
    "iis2bleed-2026-145705": ("cve-2026-145705-iis2bleed-sigma.yml", "cve-2026-145705-iis2bleed.jsonl", ["CVE-2026-145705"]),
    "fortiweb-2026-142383": ("cve-2026-142383-fortiweb-sigma.yml", "cve-2026-142383-fortiweb.jsonl", ["CVE-2026-142383"]),
}

NODE = shutil.which("node")

SCRIPT = r'''
const fs = require("fs");
const sb = require(process.argv[1]);
const rule = sb.parseSigmaYaml(fs.readFileSync(process.argv[2], "utf8"));
const records = fs.readFileSync(process.argv[3], "utf8").split(/\r?\n/).filter(Boolean).map(JSON.parse);
const res = sb.scoreRuleOnPack(rule, { records });
const hits = records.filter(r => sb.matchRule(rule, r)).map(r => r._id);
console.log(JSON.stringify({ tp: res.tp, fp: res.fp, fn: res.fn, tn: res.tn, hits,
  fpIds: res.falsePositives.map(r => r._id) }));
'''


def score(rule: Path, data: Path) -> dict:
    proc = subprocess.run([NODE, "-e", SCRIPT, str(ENGINE), str(rule), str(data)],
                          capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


pytestmark = pytest.mark.skipif(NODE is None, reason="node is required to run the Sigma engine")


@pytest.mark.parametrize("case", sorted(CASES))
def test_pair_detects_malicious_records(case):
    rule, data, cves = CASES[case]
    text = (DETECT / rule).read_text(encoding="utf-8")
    for cve in cves:
        assert cve in text, f"{rule} must cite {cve}"
    assert "references:" in text and "https://" in text
    rows = [json.loads(l) for l in (PAIRS / data).read_text(encoding="utf-8").splitlines() if l.strip()]
    assert any(r["_label"] == "malicious" for r in rows)
    assert any(r["_label"] == "benign" and "look-alike" in r["_reason"] for r in rows)
    res = score(DETECT / rule, PAIRS / data)
    assert res["fn"] == 0, res
    assert res["tp"] >= 1, res


@pytest.mark.parametrize("case", [
    "zyxel-2022-0342", "nemesiis-2026-142748", "nextjs-2025-29927",
    "grafana-2025-4123", "iis-2026-105519", "ivanti-2026-104935",
    "ahsay-2026-105134", "ahsay-2026-105133", "vcenter-2026-123903",
    "movabletype-2026-125615", "exchange-2026-42897", "iis2bleed-2026-145705",
    "fortiweb-2026-142383",
])
def test_web_pairs_have_no_false_positives(case):
    rule, data, _ = CASES[case]
    res = score(DETECT / rule, PAIRS / data)
    assert res["fp"] == 0, res


def test_php2shell_only_false_positive_is_known_application_shell_out():
    rule, data, _ = CASES["php2shell"]
    res = score(DETECT / rule, PAIRS / data)
    rows = {json.loads(l)["_id"]: json.loads(l) for l in (PAIRS / data).read_text(encoding="utf-8").splitlines() if l.strip()}
    assert res["fp"] == 1, res
    assert rows[res["fpIds"][0]]["Computer"] == "web-02"
