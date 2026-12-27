#!/usr/bin/env python3
"""Tests for tools/noise_generator.py. Run: python3 -m pytest tools/ -q
or plain: python3 tools/test_noise_generator.py"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import noise_generator as ng  # noqa: E402


def test_seeded_reproducible():
    a = ng.generate("cloudtrail", 50, seed=7)
    b = ng.generate("cloudtrail", 50, seed=7)
    assert a == b
    assert ng.generate("cloudtrail", 50, seed=8) != a


def test_categories_and_weights():
    only_admin = ng.generate("cloudtrail", 30, seed=1, weights={"admin": 1})
    assert {n["category"] for n in only_admin} == {"admin"}
    for n in only_admin:
        event = json.loads(n["line"])
        assert event["eventName"] == "ConsoleLogin"
        assert event["additionalEventData"]["MFAUsed"] == "Yes"


def test_all_profiles_emit_lines():
    for profile in ng.PROFILES:
        out = ng.generate(profile, 20, seed=3)
        assert len(out) == 20
        assert all(n["line"] for n in out)


def test_parse_weights_rejects_unknown():
    try:
        ng.parse_weights("bogus=1", {"api": 1})
    except ValueError:
        return
    raise AssertionError("unknown category must raise")


def test_mix_truth_and_score():
    existing = ["attack line one", "attack line two"]
    noise = ng.generate("generic", 10, seed=5)
    lines, truth = ng.mix(existing, noise, seed=5)
    assert len(lines) == 12
    assert sum(1 for v in truth.values() if v == "original") == 2
    # flag every original line plus exactly one noise line
    flagged = {int(k) for k, v in truth.items() if v == "original"}
    flagged.add(next(int(k) for k, v in truth.items() if v != "original"))
    result = ng.score(truth, flagged)
    assert result["false_positives"] == 1
    assert result["false_positive_rate"] == 0.1
    assert result["original_recall"] == 1.0


def test_score_no_flags():
    truth = {"1": "original", "2": "noise:api"}
    result = ng.score(truth, set())
    assert result["false_positive_rate"] == 0.0
    assert result["original_recall"] == 0.0


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
            print(f"PASS {name}")
    print("all noise_generator tests passed")
