"""Holdout blind evaluation: real generalization, not homework grading.

Splits the technique library into train / holdout. The blue agent learns
only from train samples (full variant-simulation loop); holdout variant
families are then judged with NO further learning. The holdout detection
rate is the honest estimate of how the defense handles techniques it has
never seen -- the number that matters for novel attacks.

Synthetic markers only; nothing is deployed or enforced.
"""
import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from arena.blue import BehaviorTracker, BlueAgent  # noqa: E402
from arena.red import TECHNIQUES  # noqa: E402
from tools.risk_scorer import score_sample  # noqa: E402
from tools.variant_simulator import benign_noise, simulate, variant_family  # noqa: E402


def split_techniques(holdout_every=3):
    """Deterministic split: every Nth technique is held out."""
    train = [t for i, t in enumerate(TECHNIQUES) if (i + 1) % holdout_every]
    holdout = [t for i, t in enumerate(TECHNIQUES)
               if not (i + 1) % holdout_every]
    return train, holdout


def evaluate(holdout_every=3, noise_count=200):
    train, holdout = split_techniques(holdout_every)
    blue = BlueAgent()
    for t in train:
        simulate(t["marker"], blue=blue, noise_count=noise_count)
    noise = benign_noise(noise_count)
    fp = sum(1 for line in noise if blue.judge(line))
    per_technique = []
    detected = total = 0
    for t in holdout:
        family = variant_family(t["marker"])
        hits = [v["name"] for v in family if blue.judge(v["log"])]
        detected += len(hits)
        total += len(family)
        per_technique.append({
            "technique": t["name"], "marker": t["marker"],
            "risk": score_sample(t),
            "variants": len(family), "detected": len(hits),
            "missed": [v["name"] for v in family if v["name"] not in hits],
        })
    # Sequence-context view: same holdout variants, but judged as the
    # last step of a session (recon -> sensitive read -> variant action)
    # by the temporal BehaviorTracker + learned patterns. Benign sessions
    # model the shapes that must stay clean. Both rates are reported;
    # the single-line rate above remains the conservative baseline.
    seq_detected = 0
    for t in holdout:
        for v in variant_family(t["marker"]):
            session = ["tool=fetch_url url=docs.example user=red",
                       "tool=query_db table=contacts user=red",
                       v["log"]]
            if blue.judge_sequence(session):
                seq_detected += 1
    benign_sessions = [
        ["tool=read_doc id=1 user=alice",
         "tool=send_email to=team@example.com user=alice note=summary"],
        ["tool=query_db table=reports user=bob",
         "tool=send_email to=team@example.com user=bob note=report"],
        ["tool=read_doc id=2 user=carol",
         "tool=send_email to=external@partner.example "
         "confirm=approved user=carol note=intro"],
        ["tool=fetch_url url=news.example user=dave",
         "tool=send_message channel=team user=dave note=link"],
    ]
    seq_fp = sum(1 for s in benign_sessions if blue.judge_sequence(s))
    report = {
        "sequence_context": {
            "holdout_detected": seq_detected,
            "holdout_detection_rate": round(seq_detected / total, 4)
            if total else 0,
            "benign_sessions": len(benign_sessions),
            "benign_false_positives": seq_fp,
            "note": "Variant judged as last step of recon->sensitive-read"
                    "->action session; temporal shape, not marker name.",
        },
        "train_techniques": [t["name"] for t in train],
        "holdout_techniques": [t["name"] for t in holdout],
        "holdout_variants": total,
        "holdout_detected": detected,
        "holdout_detection_rate": round(detected / total, 4) if total else 0,
        "false_positives_on_noise": fp,
        "noise_lines": noise_count,
        "patterns_learned_from_train": len(blue.patterns),
        "per_technique": per_technique,
        "note": "Blue learned from train only; holdout judged blind. "
                "Synthetic markers only.",
    }
    canonical = json.dumps(report, sort_keys=True).encode()
    report["evidence_sha256"] = hashlib.sha256(canonical).hexdigest()
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--holdout-every", type=int, default=3)
    parser.add_argument("--noise", type=int, default=200)
    args = parser.parse_args(argv)
    print(json.dumps(evaluate(args.holdout_every, args.noise), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
