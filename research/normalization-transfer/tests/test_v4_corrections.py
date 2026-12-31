import json
import math
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def load(name):
    return json.loads((ROOT / "results" / name).read_text())

def check_rate(m):
    k, n = m["fp"], m["n"]
    assert n > 0 and 0 <= k <= n
    p = k / n
    z = 1.959963984540054
    den = 1 + z*z/n
    center = (p + z*z/(2*n))/den
    half = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))/den
    assert abs(m["fpr"]-p) < 1e-6
    assert abs(m["alerts_per_10k"]-p*10000) <= 0.0051
    assert abs(m["wilson95"][0]-max(0,center-half)) < 1e-6
    assert abs(m["wilson95"][1]-min(1,center+half)) < 1e-6

def test_task_d_uses_applicable_events():
    d = load("v4_results.json")["task_d_100k_benign"]
    assert d == load("v4_sysmon_tasks.json")["task_d_100k_benign"]
    assert d["n_total_context"] == 110000
    expected = {"process_creation":447, "process_access":20423,
                "registry_set":8204, "service:sysmon":65486}
    for tier in ("raw","light","medium","strict"):
        t = d["tiers"][tier]
        assert len(t["sigma_applicable"]) == 4
        for name, s in t["sigma_applicable"].items():
            check_rate(s["union"])
            for source, m in s["logsources"].items():
                assert m["n"] == expected[source]
                check_rate(m)
            if name in ("SigmaCommunity36","SigmaCommunity77"):
                assert s["union"]["n"] == 447
        assert len(t["ad_applicable"]) == 5
        for detector in t["ad_applicable"].values():
            assert detector["all_applicable"]["n"] == 29074
            for source in ("process_creation","process_access","registry_set"):
                assert detector[source]["n"] == expected[source]
            for m in detector.values():
                check_rate(m)

def test_community_and_attribution_controls():
    v = load("v4_results.json")
    c = load("v4_community_applicable.json")
    assert c["n_applicable"] == 156 and c["outside_scope_hits"] == 0
    for tier, values in c["tiers"].items():
        for key, value in values.items():
            assert v["task_c_tiers"]["tiers"][tier][key] == value
    for domain in ("hdfs","bgl"):
        a = v["task_b_attribution"][domain]["additional_attribution_controls"]
        assert a == load(f"v4_attribution_controls_{domain}.json")
        assert set(a["pooled"]) == {"XuPCA","IsolationForest","LogCluster","DeepLog","LogAnomaly"}
        for detector in a["pooled"].values():
            for control in ("nearest","adapted","parser_free_word","parser_free_char"):
                m = detector[control]
                if m["share"] is not None:
                    assert len(m["share_ci95"]) == 2
                    assert m["share_ci95"][0] <= m["share_ci95"][1]

def test_manuscript_claims_and_denominators():
    tex = (ROOT/"paper/paper.tex").read_text()
    assert "consistent with parser fragmentation as the dominant mechanism" in tex
    assert not re.search(r"(?i)\bprove[sd]?\b",tex)
    assert "0/110,000" not in tex and "5/110,000" not in tex
    assert "0/447" in tex
    assert "[Authors TBD]" in tex and "[Tool name/version]" in tex
    for p in (ROOT/"tables_v4").glob("*.tex"):
        assert p.read_text().strip() in tex, p.name
