"""Generalization-rate history: one row per day, appended by the daily
loop, so the single-line and sequence-context holdout rates form a
visible curve instead of a one-off claim.

Usage:
  python3 tools/benchmark_history.py --append   # run evals, append row
  python3 tools/benchmark_history.py --show     # print the curve

Rows land in docs/benchmark-history.jsonl (date, single-line rate,
sequence rate, interleaved rates per noise level, false positives).
Same-day re-runs replace that day's row. Synthetic markers only.
"""
import argparse
import datetime
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tools.holdout_eval import evaluate as holdout_evaluate  # noqa: E402
from tools.interleaved_eval import evaluate as interleaved_evaluate  # noqa: E402

HISTORY_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "docs", "benchmark-history.jsonl")
NL_HISTORY_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "docs", "nl-benchmark-history.jsonl")


def latest_nl_metrics(path=NL_HISTORY_PATH):
    """Latest NL-detector benchmark row, carried into the daily row
    so the generalization curve shows NL holdout/transfer rates
    alongside the synthetic arena rates. Datasets are not vendored,
    so the daily loop reads the last recorded NL evaluation instead
    of re-running it; new NL rows land when detectors change."""
    if not os.path.exists(path):
        return None
    rows = [json.loads(line) for line in open(path, encoding="utf-8")
            if line.strip()]
    return rows[-1] if rows else None


def current_row(date=None):
    holdout = holdout_evaluate()
    interleaved = interleaved_evaluate()
    return {
        "date": date or datetime.date.today().isoformat(),
        "single_line_rate": holdout["holdout_detection_rate"],
        "single_line_detected": holdout["holdout_detected"],
        "holdout_variants": holdout["holdout_variants"],
        "sequence_rate": holdout["sequence_context"]
        ["holdout_detection_rate"],
        "interleaved_rates": {
            str(l["benign_lines_interleaved"]): l["detection_rate"]
            for l in interleaved["levels"]},
        "false_positives": holdout["false_positives_on_noise"]
        + sum(l["benign_false_positives"] for l in interleaved["levels"]),
        "evidence_sha256": holdout["evidence_sha256"],
        "nl_latest": latest_nl_metrics(),
    }


def load_rows(path=HISTORY_PATH):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def append_row(row, path=HISTORY_PATH):
    rows = [r for r in load_rows(path) if r["date"] != row["date"]]
    rows.append(row)
    rows.sort(key=lambda r: r["date"])
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    return rows


def show(rows):
    lines = ["date        single  sequence  interleaved(0/3/6/12)  FP"]
    for r in rows:
        inter = "/".join(f"{r['interleaved_rates'].get(k, 0):.3f}"
                         for k in ("0", "3", "6", "12"))
        lines.append(f"{r['date']}  {r['single_line_rate']:.3f}   "
                     f"{r['sequence_rate']:.3f}     {inter}  "
                     f"{r['false_positives']}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--append", action="store_true")
    parser.add_argument("--show", action="store_true")
    parser.add_argument("--date", default=None,
                        help="override row date (YYYY-MM-DD)")
    args = parser.parse_args(argv)
    if args.append:
        row = current_row(args.date)
        append_row(row)
        print(json.dumps(row, indent=2))
    if args.show or not args.append:
        print(show(load_rows()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
