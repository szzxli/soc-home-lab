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
