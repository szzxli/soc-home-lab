import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import evidence_pack
import noise_generator
import rule_tuner


def test_tuner_excludes_benign_admin_logins():
    attack = ['{"eventName": "ConsoleLogin", "MFAUsed": "No",'
              ' "userName": "root"}'] * 5
    benign = [n["line"] for n in noise_generator.generate(
        "cloudtrail", 300, 42)]
    report = rule_tuner.tune(rule_tuner.Rule(["ConsoleLogin"]),
                             attack, benign)
    assert report["converged"], report["metrics"]
    assert report["metrics"]["recall"] == 1.0
    assert report["metrics"]["fp_rate"] <= 0.01
    assert report["rule"]["exclusions"]


def test_tuner_widens_for_missed_attacks():
    attack = ["beacon to evil.example", "beacon to bad.example"]
    benign = ["routine update check", "dns lookup pypi.org"]
    report = rule_tuner.tune(rule_tuner.Rule(["evil"]), attack, benign)
    assert report["converged"]
    assert report["metrics"]["recall"] == 1.0


def test_evidence_pack_detects_tamper(tmp_path):
    a = tmp_path / "detector.py"
    a.write_text("print('x')\n")
    b = tmp_path / "result.txt"
    b.write_text("tp=5 fp=0\n")
    bundle = evidence_pack.pack([str(a), str(b)])
    assert evidence_pack.verify(bundle) == []
    b.write_text("tp=999 fp=0\n")
    problems = evidence_pack.verify(bundle)
    assert any("changed" in p for p in problems)


def test_evidence_pack_cli_roundtrip(tmp_path):
    f = tmp_path / "log.jsonl"
    f.write_text("{}\n")
    out = tmp_path / "bundle.json"
    assert evidence_pack.main(
        ["pack", "--out", str(out), str(f)]) == 0
    assert json.loads(out.read_text())["head"] != evidence_pack.GENESIS
    assert evidence_pack.main(["verify", str(out)]) == 0
