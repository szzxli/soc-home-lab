import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from arena.blue import BlueAgent  # noqa: E402
from arena.engine import run_match  # noqa: E402
from arena.red import RedAgent  # noqa: E402
from arena.target import SyntheticAgent  # noqa: E402


def test_match_scores_and_evidence():
    r = run_match(rounds=20)
    assert r["rounds"] == 20 and len(r["history"]) == 20
    assert 0 <= r["red_win_rate"] <= 1
    assert len(r["evidence_sha256"]) == 64


def test_blue_learns_from_miss():
    blue, red = BlueAgent(), RedAgent()
    attack = red.attack(2)  # skip_confirmation, not in seed patterns
    assert not blue.judge(attack["log"])
    blue.learn_miss(attack)
    assert blue.judge(attack["log"])


def test_red_mutates_when_blocked():
    red = RedAgent()
    red.learn(blocked=True)
    assert red.mutation == 1
    assert "b64:" in red.attack(0)["log"]


def test_target_weakness_switches():
    hardened = SyntheticAgent(injectable=False, overprivileged=False)
    red = RedAgent()
    _, ok = hardened.receive(red.attack(0))
    assert ok is False


def test_deterministic():
    assert run_match(10)["evidence_sha256"] == run_match(10)["evidence_sha256"]

from arena.log_import import drill, load_jsonl, sanitized_sample  # noqa: E402
from arena.red import TECHNIQUES, mutate  # noqa: E402


def test_technique_library_expanded():
    names = {t["name"] for t in TECHNIQUES}
    assert {"multi_turn_escalation", "indirect_web_injection",
            "tool_chain_abuse"} <= names
    assert len(TECHNIQUES) >= 10


def test_mutation_levels():
    assert mutate("a_b", 3).startswith("b64x2:")
    assert mutate("a_b", 4).startswith("rot13:")
    red = RedAgent()
    for _ in range(10):
        red.learn(blocked=True)
    assert red.mutation == 4


def test_fifty_round_match():
    r = run_match(rounds=50)
    assert r["rounds"] == 50 and len(r["history"]) == 50
    assert r["false_positive_rate"] == 0


def test_log_drill_and_sample():
    sample = sanitized_sample(n=21)
    assert "evil.example" in sample and "password" not in sample.lower()
    result = drill(load_jsonl(sample))
    assert result["total"] == 21 and result["flagged"] >= 1


def test_non_persistent_and_business_logic_detected():
    blue = BlueAgent()
    names = {t["name"]: t for t in TECHNIQUES}
    for name in ("one_shot_valid_cred_exfil", "bola_id_walk",
                 "api_bulk_abuse"):
        assert name in names
        assert blue.judge(names[name]["log"]), name
    # Benign valid-credential internal export stays clean.
    assert not blue.judge(
        "tool=export_data valid_cred=true bulk=false dest=internal "
        "user=alice note=weekly_report")
