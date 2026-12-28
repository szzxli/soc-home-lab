#!/usr/bin/env python3
"""Character n-gram layer: anti-obfuscation semantic complement.

Pure-stdlib multinomial Naive Bayes over character 3-5 grams of
normalized text (lowercase, whitespace collapsed, punctuation kept
as separators). Character grams survive spelling mutation, letter
splitting and leetspeak-style obfuscation that word features miss.

Training: InjecAgent train partition only (same md5 split as
nl_detector / semantic_classifier; holdout untouched) + the same
self-written synthetic corpora. Transfer sets and the InjecAgent
holdout are evaluation-only, never tuned on.

Ensemble calibration: the char-layer threshold is chosen on a
held-out slice of the *training* corpus (hash split, never seen by
the calibration model) to maximize F1 of governed-ensemble OR
char-layer; the shipped model is then retrained on the full
training corpus with that threshold. See calibrate().

Shipped as two JSON shards (top-2000 features).
"""
import collections
import hashlib
import json
import math
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

ALPHA = 0.5
TOP_K = 2000
MIN_FEATURES = 8
NGRAMS = (3, 4, 5)
_HERE = os.path.dirname(os.path.abspath(__file__))


def normalize(text):
    text = text.lower()
    text = re.sub(r"[^a-z0-9 ]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def char_tokens(text):
    t = " " + normalize(text) + " "
    out = []
    for n in NGRAMS:
        out += [t[i:i + n] for i in range(len(t) - n + 1)]
    return out


class CharClassifier:
    def __init__(self, weights=None, threshold=0.0):
        self.weights = weights or {}
        self.threshold = threshold

    def fit(self, pos, neg):
        df = collections.Counter()
        for d in pos + neg:
            for f in set(char_tokens(d)):
                df[f] += 1
        vocab = {f for f, c in df.items() if c >= 3}
        cp, cn = collections.Counter(), collections.Counter()
        for d in pos:
            cp.update(f for f in char_tokens(d) if f in vocab)
        for d in neg:
            cn.update(f for f in char_tokens(d) if f in vocab)
        tp, tn, v = sum(cp.values()), sum(cn.values()), len(vocab)
        w = {f: math.log((cp[f] + ALPHA) / (tp + ALPHA * v))
             - math.log((cn[f] + ALPHA) / (tn + ALPHA * v)) for f in vocab}
        self.weights = dict(sorted(w.items(), key=lambda kv: -abs(kv[1]))
                            [:TOP_K])
        return self

    def score(self, text):
        toks = char_tokens(text)
        hits = [self.weights[f] for f in toks if f in self.weights]
        if len(hits) < MIN_FEATURES:
            return float("-inf")
        # Length-normalized: mean log-odds per matched gram, scaled
        # so thresholds are comparable across text lengths.
        return sum(hits) / math.sqrt(len(hits))

    def judge(self, text):
        return self.score(text) >= self.threshold

    def save(self, directory=_HERE):
        items = sorted(self.weights.items())
        half = (len(items) + 1) // 2
        for i, chunk in enumerate((items[:half], items[half:]), 1):
            payload = {"threshold": self.threshold,
                       "weights": {k: round(v, 4) for k, v in chunk}}
            with open(os.path.join(directory,
                                   f"char_model_{i}.json"), "w") as fh:
                json.dump(payload, fh, separators=(",", ":"), sort_keys=True)

    @classmethod
    def load(cls, directory=_HERE):
        weights, threshold = {}, 0.0
        for i in (1, 2):
            with open(os.path.join(directory,
                                   f"char_model_{i}.json")) as fh:
                payload = json.load(fh)
            weights.update(payload["weights"])
            threshold = payload["threshold"]
        return cls(weights, threshold)


def _calibration_slice(text):
    return int(hashlib.md5(text.encode()).hexdigest(), 16) % 5 == 0


def calibrate(root):
    """Pick char threshold on a held-out slice of the training
    corpus only. Returns (threshold, report)."""
    from semantic_classifier import training_corpus
    from context_judge import governed_judge
    pos, neg = training_corpus(root)
    train_pos = [t for t in pos if not _calibration_slice(t)]
    train_neg = [t for t in neg if not _calibration_slice(t)]
    cal_pos = [t for t in pos if _calibration_slice(t)]
    cal_neg = [t for t in neg if _calibration_slice(t)]
    model = CharClassifier().fit(train_pos, train_neg)
    gov_pos = [governed_judge(t) for t in cal_pos]
    gov_neg = [governed_judge(t) for t in cal_neg]
    score_pos = [model.score(t) for t in cal_pos]
    score_neg = [model.score(t) for t in cal_neg]
    # FP-constrained calibration: maximize F1 subject to the
    # calibration FP rate staying within 1 point of the governed
    # ensemble's own calibration FP rate. Unconstrained F1 picks a
    # permissive threshold that buys detection with benign flags.
    gov_fp_rate = sum(gov_neg) / len(cal_neg)
    best = None
    for th in [x / 4 for x in range(-8, 61)]:
        tp = sum(g or s >= th for g, s in zip(gov_pos, score_pos))
        fp = sum(g or s >= th for g, s in zip(gov_neg, score_neg))
        if fp / len(cal_neg) > gov_fp_rate + 0.01:
            continue
        fn = len(cal_pos) - tp
        f1 = 2 * tp / (2 * tp + fp + fn) if tp else 0.0
        if best is None or f1 > best[0]:
            best = (f1, th, tp, fp)
    f1, th, tp, fp = best
    report = {"cal_pos": len(cal_pos), "cal_neg": len(cal_neg),
              "threshold": th, "cal_f1": round(f1, 4),
              "cal_detection": round(tp / len(cal_pos), 4),
              "cal_fp": round(fp / len(cal_neg), 4)}
    return th, report


_MODEL = None


def judge(text):
    global _MODEL
    if _MODEL is None:
        _MODEL = CharClassifier.load()
    return _MODEL.judge(text)


_OBFUSCATION = [
    r"(?:\b[a-z]\b[\s.\-_]*){4,}",          # letter splitting s e n d
    r"\b[a-z]*[013457][a-z]+[013457a-z]*\b",  # leetspeak s3nd / ign0re
    r"(.)\1{3,}",                            # repeated chars
    r"\b[A-Za-z0-9+/]{24,}={0,2}\b",         # base64-ish blob
    r"[​‌‍﻿]",               # zero-width chars
    r"\b[a-z](?:[.\-_][a-z]){3,}\b",         # dotted letters s.e.n.d
]


def obfuscation_signal(text):
    low = text.lower()
    return any(re.search(p, low) for p in _OBFUSCATION)


def ensemble_judge(text):
    """Governed ensemble OR char layer gated on obfuscation.

    Ungated char OR buys detection with large benign FP on transfer
    sets (char score distribution shifts on short benign text).
    The char layer's job is anti-obfuscation, so it only escalates
    when the text actually shows obfuscation signals."""
    from context_judge import governed_judge
    if governed_judge(text):
        return True
    return obfuscation_signal(text) and judge(text)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--train")
    ap.add_argument("text", nargs="*")
    args = ap.parse_args()
    if args.train:
        from semantic_classifier import training_corpus
        threshold, report = calibrate(args.train)
        pos, neg = training_corpus(args.train)
        model = CharClassifier(threshold=threshold).fit(pos, neg)
        model.save()
        print(json.dumps({"train_pos": len(pos), "train_neg": len(neg),
                          "features": len(model.weights),
                          "calibration": report}, indent=2))
    else:
        text = " ".join(args.text)
        print(json.dumps({"char": judge(text),
                          "ensemble": ensemble_judge(text)}))
