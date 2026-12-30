"""Unit tests for tools/gen_attack_layer.py and generated Navigator layer + gap map."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import gen_attack_layer as gal


def test_generated_layer_and_gap_map_match_repo_citations():
    layer = json.loads((ROOT / "web" / "layers" / "soc-home-lab.json").read_text(encoding="utf-8"))
    gap = json.loads((ROOT / "web" / "data" / "attack-gap-map.json").read_text(encoding="utf-8"))
    assert layer["domain"] == "enterprise-attack"
    assert len(layer["techniques"]) == gap["summary"]["totalTracked"]
    assert gap["summary"]["verified"] >= 8, "expected at least 8 verified ATT&CK techniques across shipped labs"
    assert gap["summary"]["gaps"] >= 5, "expected honest uncovered priority gaps"

    # Every cited source file must exist and actually contain the technique ID
    for item in gap["techniques"]:
        for src in item["sources"]:
            p = ROOT / src
            assert p.is_file(), f"missing cited source {src}"
            assert item["techniqueID"].lower() in p.read_text(encoding="utf-8", errors="ignore").lower()
