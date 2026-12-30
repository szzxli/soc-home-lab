"""Tests for tools/kev_latency.py."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import kev_latency as kl


def test_latency_file_matches_matrix_verified_pairs():
    data = json.loads((ROOT / "web" / "data" / "kev-latency.json").read_text(encoding="utf-8"))
    matrix = json.loads((ROOT / "web" / "data" / "kev-epss-matrix.json").read_text(encoding="utf-8"))
    verified = {x["cve"] for x in matrix["items"] if x["coverage"] == "verified_pair"}
    assert {p["cve"] for p in data["pairs"]} == verified
    assert data["summary"]["verifiedMissingHistory"] == []
    for p in data["pairs"]:
        assert p["pairDate"] and p["dateAdded"]
    assert data["summary"]["medianLatencyDays"] is not None


def test_week_board_rows_are_recent_kev_entries():
    data = json.loads((ROOT / "web" / "data" / "kev-latency.json").read_text(encoding="utf-8"))
    s = data["summary"]
    for r in data["newThisWeek"]:
        assert s["weekStart"] <= r["dateAdded"] <= s["weekEnd"]
    assert s["newThisWeek"] == len(data["newThisWeek"])
