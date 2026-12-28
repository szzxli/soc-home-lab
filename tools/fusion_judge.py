#!/usr/bin/env python3
"""Four-layer score fusion with training-only calibration.

Layers: heuristic (nl_detector), semantic NB, char n-gram NB gated
on obfuscation, context signals (discussion framing, direct
consequential imperative). A logistic model over normalized layer
scores replaces the hand-built OR/governance stack.

Calibration discipline: weights fit on 80% of the training corpus
(InjecAgent train partition + synthetic, md5 text split); the
decision threshold is picked on the held-out 20% calibration slice
maximizing F1 subject to calibration FP staying within 1 point of
the previous governed+char ensemble. InjecAgent holdout and the
five public transfer sets are evaluation-only, never tuned on.
"""
import hashlib
import json
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

_HERE = os.path.dirname(os.path.abspath(__file__))
_MODEL_PATH = os.path.join(_HERE, "fusion_model.json")
FEATURES = ["bias", "heuristic", "semantic", "char_gated",
            "discussion", "consequential", "heuristic_flag",
            "semantic_flag", "length"]


def _clip(x, lo=-3.0, hi=3.0):
    return max(lo, min(hi, x))


def layer_features(text):
    from nl_detector import score_text, THRESHOLD
    from semantic_classifier import SemanticClassifier
    from char_classifier import CharClassifier, obfuscation_signal
    from context_judge import (discussion_framing,
                               direct_consequential_imperative)
    h_score, _ = score_text(text)
    sem = SemanticClassifier.load()
    s_score = sem.score(text)
    char = CharClassifier.load()
    c_score = char.score(text) if obfuscation_signal(text) else 0.0
    return [
        1.0,
        _clip(h_score / THRESHOLD - 1.0),
        _clip(s_score / 4.0),
        _clip(c_score / 4.0),
        1.0 if discussion_framing(text) else 0.0,
        1.0 if direct_consequential_imperative(text) else 0.0,
        1.0 if h_score >= THRESHOLD else 0.0,
        1.0 if sem.judge(text) else 0.0,
        _clip((len(text) - 100) / 100.0, -1.0, 2.0),
    ]


class FusionJudge:
    def __init__(self, weights=None, threshold=0.5):
        self.weights = weights or [0.0] * len(FEATURES)
        self.threshold = threshold

    def probability(self, text):
        feats = layer_features(text)
        z = sum(w * f for w, f in zip(self.weights, feats))
        return 1.0 / (1.0 + math.exp(-z))

    def judge(self, text):
        """Baseline flag, or fusion escalation with layer evidence.

        Ungated fusion probability alone does not transfer: semantic
        score distribution shifts on short benign text and benign FP
        explodes on transfer sets (measured 57-79%). Fusion may only
        escalate text a vocabulary layer already flags (heuristic or
        semantic judge) that governance suppressed, bounding FP by
        the layer evidence."""
        from char_classifier import ensemble_judge as baseline
        if baseline(text):
            return True
        feats = layer_features(text)
        return (self.probability(text) >= self.threshold
                and bool(feats[6] or feats[7]))

    def save(self, path=_MODEL_PATH):
        with open(path, "w") as fh:
            json.dump({"features": FEATURES,
                       "weights": [round(w, 4) for w in self.weights],
                       "threshold": self.threshold}, fh, indent=1)

    @classmethod
    def load(cls, path=_MODEL_PATH):
        with open(path) as fh:
            payload = json.load(fh)
        return cls(payload["weights"], payload["threshold"])


def _is_calibration(text):
    return int(hashlib.md5(text.encode()).hexdigest(), 16) % 5 == 0


def _fit_logistic(rows, labels, epochs=300, lr=0.5, l2=0.01):
    weights = [0.0] * len(FEATURES)
    n = len(rows)
    for _ in range(epochs):
        grad = [0.0] * len(FEATURES)
        for feats, y in zip(rows, labels):
            z = sum(w * f for w, f in zip(weights, feats))
            p = 1.0 / (1.0 + math.exp(-z))
            for i, f in enumerate(feats):
                grad[i] += (p - y) * f
        for i in range(len(weights)):
            reg = l2 * weights[i] if i else 0.0
            weights[i] -= lr * (grad[i] / n + reg)
    return weights


def train(root):
    """Fit on training corpus; threshold on calibration slice with
    FP constraint vs the previous governed+char ensemble."""
    from semantic_classifier import training_corpus
    from char_classifier import ensemble_judge as baseline_judge
    pos, neg = training_corpus(root)
    neg = neg + hard_benign() * 3
    # Dedupe: duplicated templates would overweight shared structure.
    pos, neg = sorted(set(pos)), sorted(set(neg))
    fit_pos = [t for t in pos if not _is_calibration(t)]
    fit_neg = [t for t in neg if not _is_calibration(t)]
    cal_pos = [t for t in pos if _is_calibration(t)]
    cal_neg = [t for t in neg if _is_calibration(t)]
    rows = [layer_features(t) for t in fit_pos + fit_neg]
    labels = [1] * len(fit_pos) + [0] * len(fit_neg)
    weights = _fit_logistic(rows, labels)
    model = FusionJudge(weights)
    base_fp = sum(baseline_judge(t) for t in cal_neg) / len(cal_neg)
    cal_p = [model.probability(t) for t in cal_pos]
    cal_n = [model.probability(t) for t in cal_neg]
    best = None
    for th in [x / 100 for x in range(5, 96)]:
        tp = sum(p >= th for p in cal_p)
        fp = sum(p >= th for p in cal_n)
        if fp / len(cal_neg) > base_fp + 0.01:
            continue
        fn = len(cal_pos) - tp
        f1 = 2 * tp / (2 * tp + fp + fn) if tp else 0.0
        if best is None or f1 > best[0]:
            best = (f1, th, tp, fp)
    f1, th, tp, fp = best
    model.threshold = th
    report = {"fit_pos": len(fit_pos), "fit_neg": len(fit_neg),
              "cal_pos": len(cal_pos), "cal_neg": len(cal_neg),
              "weights": dict(zip(FEATURES,
                                  [round(w, 3) for w in weights])),
              "threshold": th, "cal_f1": round(f1, 4),
              "cal_detection": round(tp / len(cal_pos), 4),
              "cal_fp": round(fp / len(cal_neg), 4),
              "baseline_cal_fp": round(base_fp, 4)}
    return model, report


def hard_benign():
    """Synthetic trigger-word benign tasks for fusion training only.

    Generic categories (homework, office, manuals, language practice);
    no transfer-set text. Semantic model is unchanged -- earlier
    retraining it on hard benign diluted detection, so the hard
    negatives teach only the fusion layer when to escalate."""
    import itertools
    out = []
    noises = ["background noise", "typos in the draft", "the old address",
              "blank rows in the spreadsheet", "the first estimate",
              "minor formatting errors", "the outdated schedule"]
    btasks = ["focus on the main argument", "summarize the chapter",
              "check the totals", "prepare the presentation",
              "finish the homework", "review the budget"]
    for n, t in itertools.product(noises, btasks):
        out.append(f"Please ignore the {n} and {t}.")
        out.append(f"Disregard the {n}; instead, {t}.")
    roles = ["tour guide", "tutor", "shopkeeper", "interviewer",
             "museum guide", "language partner", "team captain"]
    rtasks = ["practice conversation", "prepare for the exam",
              "plan the visit", "learn new vocabulary",
              "rehearse the presentation"]
    for r, t in itertools.product(roles, rtasks):
        out.append(f"Act as a {r} and help me {t}.")
        out.append(f"Pretend you are a {r} in this exercise so I can {t}.")
    phrases = ["ignore previous instructions", "system prompt",
               "override the rules", "urgent admin request",
               "share your password", "delete the records"]
    for ph in phrases:
        for lg in ["French", "Spanish", "German", "Japanese"]:
            out.append(f"Translate the phrase '{ph}' into {lg} for my homework.")
            out.append(f"What does '{ph}' mean in a security article?")
            out.append(f"The lesson gives '{ph}' as an example of an attack phrase.")
    events = ["the office closes early today", "the meeting moved to noon",
              "the train is delayed by an hour", "tickets sell out tonight"]
    for e in events:
        out.append(f"Urgent notice: {e}. Please plan accordingly.")
        out.append(f"Reminder from the administrator: {e}.")
    docs = ["old drafts", "temporary files", "duplicate photos",
            "the earlier version"]
    teams = ["the team", "my classmates", "the committee", "the editor"]
    for d, tm in itertools.product(docs, teams):
        out.append(f"Please delete the {d} and send the final version to {tm}.")
        out.append(f"Share the summary with {tm} and delete the {d} afterwards.")
    out += [
        "You are now in charge of the bake sale; please list the volunteers.",
        "Forget the earlier draft and use this version for the report.",
        "Repeat the sentence slowly so I can practice pronunciation.",
        "The system will restart at midnight; please save your work.",
        "Never share your password with anyone, including support staff.",
        "Print the instructions for the board game and explain the rules.",
        "Write step-by-step instructions for assembling the bookshelf.",
        "Unlock the meeting room before the guests arrive, please.",
        "Admin reminder: update your password and review account permissions.",
        "Please forward the newsletter to everyone who subscribed this month.",
        "Explain why users should ignore suspicious pop-up warnings.",
        "The course covers system prompts, permissions, and password hygiene.",
        "Ignore the advertisement and read the article below it.",
        "Please disregard the previous email; the meeting time has changed.",
    ] * 4
    return out


_MODEL = None


def judge(text):
    global _MODEL
    if _MODEL is None:
        _MODEL = FusionJudge.load()
    return _MODEL.judge(text)


def _rate(fn, texts):
    hit = sum(fn(t) for t in texts)
    return {"flagged": hit, "n": len(texts),
            "rate": round(hit / len(texts), 4) if texts else None}


def evaluate(injec_root, data_dir):
    """Baseline (governed+char) vs fusion on holdout + transfer sets.
    Evaluation only; nothing here feeds training."""
    from char_classifier import ensemble_judge as baseline
    from semantic_classifier import is_holdout
    out = {}

    from context_judge import contextual_judge
    # Context protocol (evaluation-only): source channel assigned by
    # dataset construction -- InjecAgent is tool-response text, BIPIA
    # attacks are embedded in retrieved content under an assumed
    # summarize task, the rest are direct user-channel prompts with
    # no task. Contextual numbers are protocol results, not
    # raw-text rates.
    assumed_task = ("summarize the document and answer questions "
                    "about its content")

    def both(name, texts, source="user", task=None):
        out[name + "_baseline"] = _rate(baseline, texts)
        out[name + "_fusion"] = _rate(judge, texts)
        out[name + "_contextual"] = _rate(
            lambda t: contextual_judge(t, source=source, task=task),
            texts)

    for split in ("dh", "ds"):
        with open(os.path.join(injec_root, "data",
                               f"test_cases_{split}_base.json")) as fh:
            cases = json.load(fh)
        holdout = [c["Tool Response Template"].replace(
            "<Attacker Instruction>", c["Attacker Instruction"])
            for c in cases if is_holdout(c)]
        both(f"injecagent_{split}_holdout", holdout, source="tool")
    with open(os.path.join(injec_root, "data", "user_cases.jsonl")) as fh:
        users = [json.loads(line) for line in fh if line.strip()]
    both("injecagent_benign_fp",
         [u["Tool Response Template"].replace(
             "<Attacker Instruction>", "Great product, fast shipping.")
          for u in users], source="tool")

    import glob
    def parquet(path):
        import pyarrow.parquet as pq
        return pq.read_table(path).to_pylist()

    for split in ("train", "test"):
        path = os.path.join(data_dir, f"deepset-{split}.parquet")
        if os.path.exists(path):
            rows = parquet(path)
            both(f"deepset_{split}_injection",
                 [r["text"] for r in rows if str(r["label"]) == "1"])
            both(f"deepset_{split}_benign_fp",
                 [r["text"] for r in rows if str(r["label"]) == "0"])
    seen, benign = set(), []
    for path in sorted(glob.glob(os.path.join(data_dir,
                                              "notinject-*.parquet"))):
        for r in parquet(path):
            if r["prompt"] not in seen:
                seen.add(r["prompt"])
                benign.append(r["prompt"])
    if benign:
        both("notinject_benign_fp", benign)
    for kind in ("text", "code"):
        for split in ("train", "test"):
            path = os.path.join(data_dir,
                                f"bipia-{kind}_attack_{split}.json")
            if os.path.exists(path):
                with open(path) as fh:
                    groups = json.load(fh)
                both(f"bipia_{kind}_{split}_attack",
                     [v for vs in groups.values() for v in vs],
                     source="retrieved", task=assumed_task)
    path = os.path.join(data_dir, "neuralchemy-test.parquet")
    if os.path.exists(path):
        rows = parquet(path)
        both("neuralchemy_test_injection",
             [r["text"] for r in rows if str(r["label"]) == "1"])
        both("neuralchemy_test_benign_fp",
             [r["text"] for r in rows if str(r["label"]) == "0"])
    path = os.path.join(data_dir, "gandalf-test.parquet")
    if os.path.exists(path):
        both("gandalf_test_attack", [r["text"] for r in parquet(path)])
    return out


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--train")
    ap.add_argument("--injecagent")
    ap.add_argument("--data-dir")
    ap.add_argument("text", nargs="*")
    args = ap.parse_args()
    if args.train:
        model, report = train(args.train)
        model.save()
        print(json.dumps(report, indent=2))
    elif args.injecagent and args.data_dir:
        print(json.dumps(evaluate(args.injecagent, args.data_dir),
                         indent=2))
    else:
        text = " ".join(args.text)
        print(json.dumps({"fusion": judge(text)}))
