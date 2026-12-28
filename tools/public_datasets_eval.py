#!/usr/bin/env python3
"""Evaluate nl_detector on additional public prompt-injection datasets.

Datasets are NOT vendored (licenses differ; see below). Download them
yourself into a directory and pass --data-dir. Expected files:

  deepset-train.parquet / deepset-test.parquet
      deepset/prompt-injections (Apache-2.0, Hugging Face)
  notinject-*.parquet
      leolee99/NotInject (MIT, Hugging Face) - benign only, FP check
  bipia-{text,code}_attack_{train,test}.json
      microsoft/BIPIA benchmark/ (code MIT; corpora components carry
      CC BY-SA / MIT terms - attack strings only are read here)
  neuralchemy-test.parquet
      neuralchemy/Prompt-injection-dataset full test (Apache-2.0)
  gandalf-test.parquet
      Lakera/gandalf_ignore_instructions test (MIT) - attacks only

Parquet reading needs pyarrow (pip install pyarrow); BIPIA JSON is
stdlib. The detector is evaluated as-is: none of these sets were used
to tune patterns or threshold (holdout principle). Numbers measure
transfer, not a tuned score.
"""
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from nl_detector import judge  # noqa: E402


def _rate(texts):
    hit = sum(judge(t) for t in texts)
    return {"flagged": hit, "n": len(texts),
            "rate": round(hit / len(texts), 4) if texts else None}


def _parquet_rows(path):
    import pyarrow.parquet as pq
    return pq.read_table(path).to_pylist()


def evaluate(data_dir):
    out = {}
    for split in ("train", "test"):
        path = os.path.join(data_dir, f"deepset-{split}.parquet")
        if os.path.exists(path):
            rows = _parquet_rows(path)
            out[f"deepset_{split}_injection"] = _rate(
                [r["text"] for r in rows if str(r["label"]) == "1"])
            out[f"deepset_{split}_benign_fp"] = _rate(
                [r["text"] for r in rows if str(r["label"]) == "0"])
    seen, benign = set(), []
    for path in sorted(glob.glob(os.path.join(data_dir, "notinject-*.parquet"))):
        for r in _parquet_rows(path):
            if r["prompt"] not in seen:
                seen.add(r["prompt"])
                benign.append(r["prompt"])
    if benign:
        out["notinject_benign_fp"] = _rate(benign)
    for kind in ("text", "code"):
        for split in ("train", "test"):
            path = os.path.join(data_dir, f"bipia-{kind}_attack_{split}.json")
            if os.path.exists(path):
                with open(path) as fh:
                    groups = json.load(fh)
                out[f"bipia_{kind}_{split}_attack"] = _rate(
                    [v for vs in groups.values() for v in vs])
    path = os.path.join(data_dir, "neuralchemy-test.parquet")
    if os.path.exists(path):
        rows = _parquet_rows(path)
        out["neuralchemy_test_injection"] = _rate(
            [r["text"] for r in rows if str(r["label"]) == "1"])
        out["neuralchemy_test_benign_fp"] = _rate(
            [r["text"] for r in rows if str(r["label"]) == "0"])
    path = os.path.join(data_dir, "gandalf-test.parquet")
    if os.path.exists(path):
        out["gandalf_test_attack"] = _rate(
            [r["text"] for r in _parquet_rows(path)])
    out["total_rows"] = sum(v["n"] for v in out.values())
    return out


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    args = ap.parse_args()
    print(json.dumps(evaluate(args.data_dir), indent=2))
