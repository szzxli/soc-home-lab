"""Tests for the revised three-dataset experiment."""
from __future__ import annotations
import hashlib, json, sys
from pathlib import Path
import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src import v2_transforms as t

def test_provenance_and_labels():
    src = json.loads((ROOT / "data/sources.json").read_text())
    p = ROOT / "data/hdfs_v1_blocks.jsonl"
    assert hashlib.sha256(p.read_bytes()).hexdigest() == src["hdfs"]["sha256"]
    rows = [json.loads(l) for l in p.read_text().splitlines()]
    assert sum(r["label"] == 0 for r in rows) == 1200
    assert sum(r["label"] == 1 for r in rows) == 150
    assert all("blk_" not in r["text"] for r in rows)
    assert "logpai/loghub" in (ROOT / "data/LICENSE_LOGHUB.txt").read_text()
    for group, folder in [("community", "community_rules"), ("obfuscation", "obfuscation_rules")]:
        for item in src["sigmahq"][group]:
            f = ROOT / folder / Path(item["path"]).name
            assert hashlib.sha256(f.read_bytes()).hexdigest() == item["sha256"]

@pytest.mark.parametrize("op", t.FAMILIES)
def test_each_normalization_step_restores_its_family(op):
    text = "failed to read message prefix on /bgl/apps/run.elf"
    changed = t.perturb(text, op, 7, "bgl", 1.0)
    assert changed != text
    assert t.normalize(changed, t.FULL, "/") == t.normalize(text, t.FULL, "/")

def test_unicode_heldout_and_negative_control():
    assert t.normalize("\uff50\uff4fwer", t.CONFIGS["only_unicode"]) == "power"
    assert t.normalize("p\u043ewershell", t.CONFIGS["only_unicode"]) == "powershell"
    text = "failed to read message prefix"
    caret = t.perturb(text, "heldout", 3, "bgl", 1.0)
    assert "^" in t.normalize(caret, t.FULL)
    rec = {"EventID": 1, "CommandLine": text}
    neg = t.apply_item(rec, "negative", 3, "sysmon")
    assert {k: v for k, v in neg.items() if not k.startswith("_")} == rec

def test_community_rules_and_retained_obfuscation_evidence():
    from src import run_v2 as r
    cyr = [{"EventID": 1, "CommandLine": "cmd /c p\u043ewershell", "Image": "C:\\Windows\\System32\\cmd.exe"}]
    det = r.Rules([ROOT / "obfuscation_rules"])
    assert det.predict(cyr).tolist() == [1]
    norm = [t.norm_item(cyr[0], t.FULL, "sysmon")]
    assert det.predict(norm).tolist() == [0]
    benign = "Receiving block BLK src /10.0.0.1:5000"
    for kind in r.COST_KINDS:
        x = t.obfuscation_only(benign, kind, "hdfs")
        assert r.delta_vector([x], "hdfs", "selective").tolist() == [1], kind
    assert r.delta_vector([r.benign_format(benign, 0, "hdfs")], "hdfs", "selective").tolist() == [0]

def test_sigma_nested_all_and_windash():
    from src import run_v2 as r
    from sigma.collection import SigmaCollection
    doc = """
title: Nested test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    - CommandLine|contains|windash: ' -clear'
    - CommandLine|contains|all:
        - alpha
        - beta
  condition: selection
"""
    rules = r.Rules(list(SigmaCollection.from_yaml(doc).rules))
    recs = [
        {"CommandLine": "auditpol /clear"},
        {"CommandLine": "auditpol -clear"},
        {"CommandLine": "beta alpha"},
        {"CommandLine": "alpha"},
    ]
    assert rules.predict(recs).tolist() == [1, 1, 1, 0]

def test_revised_detectors():
    from src.v2_detectors import Suite
    try:
        import torch
        neural = True
    except ImportError:
        neural = False
    train = ["receiving block BLK from server", "receiving block BLK from server",
             "deleting block BLK", "deleting block BLK"] * 6
    s = Suite(train, 101, neural=neural)
    p = s.predict(train[:4] + ["completely unrelated payload"])
    expected = {"IsolationForest", "PCA", "LogCluster"}
    if neural:
        expected.add("LSTM")
    assert set(p) == expected
    for v in p.values():
        assert v.shape == (5,)
        assert set(np.unique(v)).issubset({0, 1})
