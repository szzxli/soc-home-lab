"""Unit tests for tools/kev_epss_matrix.py and web/data/kev-epss-matrix.json."""
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import kev_epss_matrix as kem


def test_priority_scoring_and_unknown_handling():
    ref = dt.date(2026, 12, 30)
    score_crit, tier_crit = kem.compute_priority(0.95, "2026-12-15", "gap", ref)
    assert tier_crit == "critical"
    assert score_crit >= 90.0

    score_unk, tier_unk = kem.compute_priority(None, "2026-12-20", "checklist_only", ref)
    assert 50.0 <= score_unk <= 70.0
    assert tier_unk == "high"

    score_cov, tier_cov = kem.compute_priority(0.05, "2024-01-01", "verified_pair", ref)
    assert tier_cov == "medium"
    assert score_cov < 20.0


def test_generated_matrix_json_is_valid_and_honest():
    data = json.loads((ROOT / "web" / "data" / "kev-epss-matrix.json").read_text(encoding="utf-8"))
    s = data["summary"]
    assert s["totalInKev"] == len(data["items"]) > 50
    assert s["verifiedPair"] + s["detectorOnly"] + s["checklistOnly"] + s["gap"] == s["totalInKev"]
    assert s["epssScored"] <= s["totalInKev"]
    for item in data["items"]:
        if item["epssUnknown"]:
            assert item["epss"] is None
        else:
            assert 0.0 <= item["epss"] <= 1.0


def test_scaffold_pair_generates_passing_pytest_suite(tmp_path):
    matrix = kem.build_matrix(offline=True)
    created = kem.scaffold_pair("CVE-2025-29927", tmp_path, matrix)
    assert len(created) == 3
    rule_yml, tel_jsonl, test_py = created
    assert "attack.t1190" in rule_yml.read_text(encoding="utf-8")
    assert len(tel_jsonl.read_text(encoding="utf-8").splitlines()) == 5
    proc = subprocess.run([sys.executable, "-m", "pytest", "-q", str(test_py)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
