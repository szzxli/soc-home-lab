"""Unit tests for tools/build_telemetry_benchmark.py and web/data/telemetry-benchmarks.json."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def test_telemetry_benchmarks_json_valid():
    data = json.loads((ROOT / "web" / "data" / "telemetry-benchmarks.json").read_text(encoding="utf-8"))
    packs = {p["id"]: p for p in data["packs"]}
    assert "cloudtrail-noisy" in packs
    assert "kev-web-noisy" in packs
    for pid, p in packs.items():
        assert p["totalRecords"] == len(p["records"])
        assert p["maliciousCount"] > 0
        assert p["benignCount"] > 0
        assert p["maliciousCount"] + p["benignCount"] == p["totalRecords"]
        assert "detection:" in p["starterYaml"]
