#!/usr/bin/env python3
"""Controlled multi-seed evaluation of cross-paradigm normalization transfer.

Evaluates:
  Benchmark A: Real Windows Sysmon telemetry (OTRF/Security-Datasets [MIT] +
               splunk/attack_data [Apache-2.0]; 1,000 benign + 62 attack events)
               across 1 Signature detector (22 real Windows Sigma YAML rules)
               and 3 Unsupervised AD baselines (IsolationForest, PCA, BigramLM).
  Benchmark B: Loghub BGL_2k.log (BlueGene/L supercomputer logs [MIT]; 1,857
               normal + 143 labeled anomalies) across the same 3 Unsupervised
               AD baselines.

Protocols:
  1. Multi-seed evaluation (10 seeds: 101..1010) with 95% bootstrap CIs across
     seeds and 95% Wilson CIs for deterministic signature proportions.
  2. Conditions: Clean, Perturbed (Raw), Perturbed + Shared Normalization.
  3. Perturbation families:
     - 4 in-design syntactic families: case_change, encoding, path_obfuscation,
       whitespace_split (with budget sweep b in {0.25, 0.50, 1.00}).
     - 1 semantic/mimicry family: benign_padding.
     - 1 held-out family NOT used to design normalizer: heldout_caret_quote.
     - 1 negative control: neg_control_noop (plus clean+norm utility check).
  4. Per-view component ablation of the 4 normalization views.

Outputs:
  - results/experiment_results.json
  - results/summary_tables.md
  - figures/fig1_dual_failure.pdf & .png
  - figures/fig2_budget_ablation.pdf & .png
"""

from __future__ import annotations

import json
import math
import random
import time
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from src.detectors import (
    BigramLMDetector,
    IsolationForestDetector,
    PCADetector,
    SigmaDetector,
)
from src.normalizer import (
    ALL_VIEWS,
    NO_VIEWS,
    drain_mask_bgl,
    drain_mask_sysmon,
    normalize_sysmon_record,
    normalize_text,
    sysmon_to_text,
)
from src.perturbations import (
    ALL_OPERATORS,
    IN_DESIGN_OPERATORS,
    perturb_sysmon_record,
    perturb_text,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
PKG_ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = PKG_ROOT / "results"
FIGURES_DIR = PKG_ROOT / "figures"

SEEDS = [101, 202, 303, 404, 505, 606, 707, 808, 909, 1010]
BUDGETS = [0.25, 0.50, 1.00]

ABLATION_CONFIGS: List[Tuple[str, str, Dict[str, bool]]] = [
    ("raw", "No defense (raw)", dict(NO_VIEWS)),
    ("url_only", "+ URL decode only", {**NO_VIEWS, "url_decode": True}),
    ("case_only", "+ Case fold only", {**NO_VIEWS, "case_fold": True}),
    ("path_only", "+ Path canon only", {**NO_VIEWS, "path_canon": True}),
    ("ws_only", "+ Whitespace only", {**NO_VIEWS, "ws_collapse": True}),
    ("full", "Full shared norm (4 views)", dict(ALL_VIEWS)),
]


def wilson_ci(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = (z / denom) * math.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n)
    return (max(0.0, round(center - half, 4)), min(1.0, round(center + half, 4)))


def bootstrap_ci(values: Sequence[float], n_boot: int = 2000, seed: int = 2026) -> Dict[str, float]:
    arr = np.asarray(values, dtype=float)
    mean = float(np.mean(arr))
    std = float(np.std(arr, ddof=1)) if len(arr) > 1 else 0.0
    if len(arr) <= 1 or std == 0.0:
        return {"mean": round(mean, 4), "ci_low": round(mean, 4), "ci_high": round(mean, 4), "std": round(std, 4)}
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(arr), size=(n_boot, len(arr)))
    means = np.mean(arr[idx], axis=1)
    lo, hi = np.percentile(means, [2.5, 97.5])
    return {
        "mean": round(mean, 4),
        "ci_low": round(float(lo), 4),
        "ci_high": round(float(hi), 4),
        "std": round(std, 4),
    }


def metrics_from_preds(pred_anom: np.ndarray, pred_ben: np.ndarray) -> Dict[str, float]:
    tp = int(np.sum(pred_anom == 1))
    fn = int(np.sum(pred_anom == 0))
    fp = int(np.sum(pred_ben == 1))
    tn = int(np.sum(pred_ben == 0))
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0.0
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "recall": rec, "fpr": fpr, "precision": prec, "f1": f1}


def load_bgl() -> Tuple[List[str], List[str]]:
    path = REPO_ROOT / "labs" / "log-anomaly-transfer" / "data" / "BGL_2k.log"
    normals, anomalies = [], []
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            parts = line.split(None, 9)
            label = parts[0]
            msg = parts[9] if len(parts) > 9 else line
            if label == "-":
                normals.append(msg)
            else:
                anomalies.append(msg)
    return normals, anomalies


def load_sysmon() -> Tuple[List[dict], List[dict]]:
    data_dir = REPO_ROOT / "data" / "real-telemetry"
    benign = [json.loads(l) for l in (data_dir / "windows_benign_baseline.jsonl").open(encoding="utf-8") if l.strip()]
    attack = [json.loads(l) for l in (data_dir / "windows_attack_slices.jsonl").open(encoding="utf-8") if l.strip()]
    return benign, attack


def make_unsupervised_detectors(mask_fn, seed: int) -> Dict[str, object]:
    return {
        "IsolationForest": IsolationForestDetector(mask_fn=mask_fn, contamination=0.05, seed=seed),
        "PCA": PCADetector(mask_fn=mask_fn, n_components=16, quantile=0.95, seed=seed),
        "BigramLM": BigramLMDetector(mask_fn=mask_fn, alpha=0.1, quantile=0.95),
    }


def eval_bgl(normals: List[str], anomalies: List[str]) -> Dict[str, object]:
    """Run 10-seed evaluation, budget sweep, and per-view ablation on Loghub BGL."""
    print(f"[BGL] Loaded {len(normals)} normal, {len(anomalies)} anomalous lines.")
    det_names = ["IsolationForest", "PCA", "BigramLM"]

    # Main 10-seed table at budget=1.0 for raw vs full normalization
    per_seed = {
        mode: {det: {op: [] for op in ["clean"] + ALL_OPERATORS} for det in det_names}
        for mode in ["raw", "norm"]
    }

    for seed in SEEDS:
        rng = random.Random(seed)
        idx = list(range(len(normals)))
        rng.shuffle(idx)
        n_train = int(0.6 * len(normals))
        train_norm = [normals[i] for i in idx[:n_train]]
        test_norm = [normals[i] for i in idx[n_train:]]

        for mode, flags in [("raw", NO_VIEWS), ("norm", ALL_VIEWS)]:
            tr = [normalize_text(x, flags, path_sep="/") for x in train_norm]
            te_n = [normalize_text(x, flags, path_sep="/") for x in test_norm]
            te_a = [normalize_text(x, flags, path_sep="/") for x in anomalies]

            dets = make_unsupervised_detectors(drain_mask_bgl, seed)
            for dname, det in dets.items():
                det.fit(tr)
                p_a = det.predict(te_a)
                p_n = det.predict(te_n)
                per_seed[mode][dname]["clean"].append(metrics_from_preds(p_a, p_n))

                for op in ALL_OPERATORS:
                    pert_a = [
                        normalize_text(perturb_text(x, op, budget=1.0, seed=seed * 1000 + i, domain="bgl")[0], flags, path_sep="/")
                        for i, x in enumerate(anomalies)
                    ]
                    pert_n = [
                        normalize_text(perturb_text(x, op, budget=1.0, seed=seed * 1000 + 5000 + i, domain="bgl")[0], flags, path_sep="/")
                        for i, x in enumerate(test_norm)
                    ]
                    pa2 = det.predict(pert_a)
                    pn2 = det.predict(pert_n)
                    m = metrics_from_preds(pa2, pn2)
                    # ASR: among originally detected anomalies, fraction missed after perturbation
                    orig_det = int(np.sum(p_a == 1))
                    evaded = int(np.sum((p_a == 1) & (pa2 == 0)))
                    m["asr"] = evaded / orig_det if orig_det > 0 else 0.0
                    per_seed[mode][dname][op].append(m)

    # Aggregate 10-seed stats with bootstrap 95% CIs
    summary = {}
    for mode in ["raw", "norm"]:
        summary[mode] = {}
        for dname in det_names:
            summary[mode][dname] = {}
            for op in ["clean"] + ALL_OPERATORS:
                rows = per_seed[mode][dname][op]
                entry = {}
                for k in ["recall", "fpr", "precision", "f1"]:
                    entry[k] = bootstrap_ci([r[k] for r in rows])
                if op != "clean":
                    entry["asr"] = bootstrap_ci([r["asr"] for r in rows])
                summary[mode][dname][op] = entry

    # Budget sweep (b in 0.25, 0.50, 1.00) across 5 seeds — fit ONCE per (seed, mode)
    budget_ops = IN_DESIGN_OPERATORS + ["benign_padding", "heldout_caret_quote"]
    b_raw = {
        str(b): {mode: {d: {op: [] for op in budget_ops} for d in det_names} for mode in ["raw", "norm"]}
        for b in BUDGETS
    }
    for seed in SEEDS[:5]:
        rng = random.Random(seed)
        idx = list(range(len(normals)))
        rng.shuffle(idx)
        n_train = int(0.6 * len(normals))
        train_norm = [normals[i] for i in idx[:n_train]]
        test_norm = [normals[i] for i in idx[n_train:]]
        for mode, flags in [("raw", NO_VIEWS), ("norm", ALL_VIEWS)]:
            tr = [normalize_text(x, flags, path_sep="/") for x in train_norm]
            dets = make_unsupervised_detectors(drain_mask_bgl, seed)
            for det in dets.values():
                det.fit(tr)
            for b in BUDGETS:
                for op in budget_ops:
                    pert_a = [
                        normalize_text(perturb_text(x, op, budget=b, seed=seed * 1000 + i, domain="bgl")[0], flags, path_sep="/")
                        for i, x in enumerate(anomalies)
                    ]
                    pert_n = [
                        normalize_text(perturb_text(x, op, budget=b, seed=seed * 1000 + 5000 + i, domain="bgl")[0], flags, path_sep="/")
                        for i, x in enumerate(test_norm)
                    ]
                    for dname, det in dets.items():
                        b_raw[str(b)][mode][dname][op].append(metrics_from_preds(det.predict(pert_a), det.predict(pert_n)))

    budget_sweep = {str(b): {mode: {d: {} for d in det_names} for mode in ["raw", "norm"]} for b in BUDGETS}
    for b in BUDGETS:
        for mode in ["raw", "norm"]:
            for dname in det_names:
                for op in budget_ops:
                    rows = b_raw[str(b)][mode][dname][op]
                    budget_sweep[str(b)][mode][dname][op] = {
                        "fpr": bootstrap_ci([r["fpr"] for r in rows]),
                        "recall": bootstrap_ci([r["recall"] for r in rows]),
                        "f1": bootstrap_ci([r["f1"] for r in rows]),
                    }

    # Per-view component ablation on BGL (5 seeds) — fit ONCE per (seed, config)
    ablation_ops = ["clean"] + IN_DESIGN_OPERATORS + ["heldout_caret_quote"]
    ab_raw = {
        cfg_id: {d: {op: [] for op in ablation_ops} for d in det_names}
        for cfg_id, _, _ in ABLATION_CONFIGS
    }
    for seed in SEEDS[:5]:
        rng = random.Random(seed)
        idx = list(range(len(normals)))
        rng.shuffle(idx)
        n_train = int(0.6 * len(normals))
        train_norm = [normals[i] for i in idx[:n_train]]
        test_norm = [normals[i] for i in idx[n_train:]]
        for cfg_id, _, flags in ABLATION_CONFIGS:
            tr = [normalize_text(x, flags, path_sep="/") for x in train_norm]
            dets = make_unsupervised_detectors(drain_mask_bgl, seed)
            for det in dets.values():
                det.fit(tr)
            for op in ablation_ops:
                if op == "clean":
                    ta = [normalize_text(x, flags, path_sep="/") for x in anomalies]
                    tn = [normalize_text(x, flags, path_sep="/") for x in test_norm]
                else:
                    ta = [normalize_text(perturb_text(x, op, budget=1.0, seed=seed * 1000 + i, domain="bgl")[0], flags, path_sep="/") for i, x in enumerate(anomalies)]
                    tn = [normalize_text(perturb_text(x, op, budget=1.0, seed=seed * 1000 + 5000 + i, domain="bgl")[0], flags, path_sep="/") for i, x in enumerate(test_norm)]
                for dname, det in dets.items():
                    ab_raw[cfg_id][dname][op].append(metrics_from_preds(det.predict(ta), det.predict(tn)))

    ablation = {}
    for cfg_id, cfg_label, _ in ABLATION_CONFIGS:
        ablation[cfg_id] = {"label": cfg_label, "detectors": {}}
        for dname in det_names:
            ablation[cfg_id]["detectors"][dname] = {}
            for op in ablation_ops:
                rows = ab_raw[cfg_id][dname][op]
                ablation[cfg_id]["detectors"][dname][op] = {
                    "fpr": bootstrap_ci([r["fpr"] for r in rows]),
                    "recall": bootstrap_ci([r["recall"] for r in rows]),
                    "f1": bootstrap_ci([r["f1"] for r in rows]),
                }

    return {
        "dataset": {
            "name": "Loghub BGL_2k.log",
            "total": len(normals) + len(anomalies),
            "normal": len(normals),
            "anomaly": len(anomalies),
            "train_normal": int(0.6 * len(normals)),
            "test_normal": len(normals) - int(0.6 * len(normals)),
            "seeds": SEEDS,
        },
        "summary": summary,
        "budget_sweep": budget_sweep,
        "ablation": ablation,
    }


def eval_sysmon(benign: List[dict], attack: List[dict]) -> Dict[str, object]:
    """Run Sigma (signature) + 3 Unsupervised AD baselines on real Windows Sysmon."""
    print(f"[Sysmon] Loaded {len(benign)} benign, {len(attack)} attack events.")
    rules_dir = REPO_ROOT / "detections" / "real-telemetry-sigma"
    sigma = SigmaDetector(rules_dir=rules_dir, prefix="win_")
    print(f"[Sysmon] Loaded {len(sigma.rules)} Windows Sigma YAML rules.")

    # 1. Signature detector (Sigma) evaluation: deterministic over all 62 attack + 1000 benign
    sigma_results = {"raw": {}, "norm": {}}
    for mode, flags in [("raw", NO_VIEWS), ("norm", ALL_VIEWS)]:
        clean_a = [normalize_sysmon_record(r, flags) for r in attack]
        clean_b = [normalize_sysmon_record(r, flags) for r in benign]
        pa_clean = sigma.predict(clean_a)
        pb_clean = sigma.predict(clean_b)
        mc = metrics_from_preds(pa_clean, pb_clean)
        mc["recall_wilson95"] = list(wilson_ci(mc["tp"], len(attack)))
        mc["fpr_wilson95"] = list(wilson_ci(mc["fp"], len(benign)))
        sigma_results[mode]["clean"] = mc

        for op in ALL_OPERATORS:
            pert_a = [
                normalize_sysmon_record(perturb_sysmon_record(r, op, budget=1.0, seed=100 + i)[0], flags)
                for i, r in enumerate(attack)
            ]
            pert_b = [
                normalize_sysmon_record(perturb_sysmon_record(r, op, budget=1.0, seed=5000 + i)[0], flags)
                for i, r in enumerate(benign)
            ]
            pa = sigma.predict(pert_a)
            pb = sigma.predict(pert_b)
            m = metrics_from_preds(pa, pb)
            m["recall_wilson95"] = list(wilson_ci(m["tp"], len(attack)))
            m["fpr_wilson95"] = list(wilson_ci(m["fp"], len(benign)))
            orig_det = int(np.sum(pa_clean == 1))
            evaded = int(np.sum((pa_clean == 1) & (pa == 0)))
            m["asr"] = round(evaded / orig_det, 4) if orig_det > 0 else 0.0
            m["asr_wilson95"] = list(wilson_ci(evaded, orig_det))
            sigma_results[mode][op] = m

    # Sigma per-view ablation on attack recall under in-design + held-out
    sigma_ablation = {}
    for cfg_id, cfg_label, flags in ABLATION_CONFIGS:
        sigma_ablation[cfg_id] = {"label": cfg_label, "operators": {}}
        for op in ["clean"] + IN_DESIGN_OPERATORS + ["heldout_caret_quote"]:
            if op == "clean":
                recs_a = [normalize_sysmon_record(r, flags) for r in attack]
                recs_b = [normalize_sysmon_record(r, flags) for r in benign]
            else:
                recs_a = [normalize_sysmon_record(perturb_sysmon_record(r, op, budget=1.0, seed=100 + i)[0], flags) for i, r in enumerate(attack)]
                recs_b = [normalize_sysmon_record(perturb_sysmon_record(r, op, budget=1.0, seed=5000 + i)[0], flags) for i, r in enumerate(benign)]
            m = metrics_from_preds(sigma.predict(recs_a), sigma.predict(recs_b))
            m["recall_wilson95"] = list(wilson_ci(m["tp"], len(attack)))
            m["fpr_wilson95"] = list(wilson_ci(m["fp"], len(benign)))
            sigma_ablation[cfg_id]["operators"][op] = m

    # Sigma budget sweep (b in 0.25, 0.50, 1.00)
    sigma_budget = {str(b): {"raw": {}, "norm": {}} for b in BUDGETS}
    for b in BUDGETS:
        for mode, flags in [("raw", NO_VIEWS), ("norm", ALL_VIEWS)]:
            for op in IN_DESIGN_OPERATORS + ["benign_padding", "heldout_caret_quote"]:
                recs_a = [normalize_sysmon_record(perturb_sysmon_record(r, op, budget=b, seed=100 + i)[0], flags) for i, r in enumerate(attack)]
                recs_b = [normalize_sysmon_record(perturb_sysmon_record(r, op, budget=b, seed=5000 + i)[0], flags) for i, r in enumerate(benign)]
                m = metrics_from_preds(sigma.predict(recs_a), sigma.predict(recs_b))
                m["recall_wilson95"] = list(wilson_ci(m["tp"], len(attack)))
                m["fpr_wilson95"] = list(wilson_ci(m["fp"], len(benign)))
                sigma_budget[str(b)][mode][op] = m

    # 2. Unsupervised AD baselines on the EXACT SAME Windows Sysmon telemetry (10 seeds)
    det_names = ["IsolationForest", "PCA", "BigramLM"]
    per_seed = {
        mode: {det: {op: [] for op in ["clean"] + ALL_OPERATORS} for det in det_names}
        for mode in ["raw", "norm"]
    }

    for seed in SEEDS:
        rng = random.Random(seed)
        idx = list(range(len(benign)))
        rng.shuffle(idx)
        n_train = int(0.6 * len(benign))
        train_ben = [benign[i] for i in idx[:n_train]]
        test_ben = [benign[i] for i in idx[n_train:]]

        for mode, flags in [("raw", NO_VIEWS), ("norm", ALL_VIEWS)]:
            tr = [sysmon_to_text(normalize_sysmon_record(r, flags)) for r in train_ben]
            te_b = [sysmon_to_text(normalize_sysmon_record(r, flags)) for r in test_ben]
            te_a = [sysmon_to_text(normalize_sysmon_record(r, flags)) for r in attack]

            dets = make_unsupervised_detectors(drain_mask_sysmon, seed)
            for dname, det in dets.items():
                det.fit(tr)
                pa_c = det.predict(te_a)
                pb_c = det.predict(te_b)
                per_seed[mode][dname]["clean"].append(metrics_from_preds(pa_c, pb_c))

                for op in ALL_OPERATORS:
                    pa_texts = [
                        sysmon_to_text(normalize_sysmon_record(perturb_sysmon_record(r, op, budget=1.0, seed=seed * 1000 + i)[0], flags))
                        for i, r in enumerate(attack)
                    ]
                    pb_texts = [
                        sysmon_to_text(normalize_sysmon_record(perturb_sysmon_record(r, op, budget=1.0, seed=seed * 1000 + 5000 + i)[0], flags))
                        for i, r in enumerate(test_ben)
                    ]
                    pa = det.predict(pa_texts)
                    pb = det.predict(pb_texts)
                    m = metrics_from_preds(pa, pb)
                    orig_det = int(np.sum(pa_c == 1))
                    evaded = int(np.sum((pa_c == 1) & (pa == 0)))
                    m["asr"] = evaded / orig_det if orig_det > 0 else 0.0
                    per_seed[mode][dname][op].append(m)

    ad_summary = {}
    for mode in ["raw", "norm"]:
        ad_summary[mode] = {}
        for dname in det_names:
            ad_summary[mode][dname] = {}
            for op in ["clean"] + ALL_OPERATORS:
                rows = per_seed[mode][dname][op]
                entry = {}
                for k in ["recall", "fpr", "precision", "f1"]:
                    entry[k] = bootstrap_ci([r[k] for r in rows])
                if op != "clean":
                    entry["asr"] = bootstrap_ci([r["asr"] for r in rows])
                ad_summary[mode][dname][op] = entry

    return {
        "dataset": {
            "name": "Windows Sysmon (OTRF/Security-Datasets MIT + splunk/attack_data Apache-2.0)",
            "benign": len(benign),
            "attack": len(attack),
            "sigma_rules": len(sigma.rules),
            "train_benign": int(0.6 * len(benign)),
            "test_benign": len(benign) - int(0.6 * len(benign)),
            "seeds": SEEDS,
        },
        "sigma": sigma_results,
        "sigma_ablation": sigma_ablation,
        "sigma_budget": sigma_budget,
        "unsupervised_ad": ad_summary,
    }


def generate_figures(results: dict) -> None:
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({
        "font.size": 8.5,
        "axes.titlesize": 9.5,
        "axes.labelsize": 8.5,
        "xtick.labelsize": 7.5,
        "ytick.labelsize": 7.5,
        "legend.fontsize": 7.5,
        "figure.dpi": 300,
    })

    # Figure 1: Dual failure & shared normalization on Windows Sysmon (Left: Sigma Recall, Right: Unsupervised AD Benign FPR)
    ops = ["clean", "case_change", "encoding", "path_obfuscation", "whitespace_split", "benign_padding", "heldout_caret_quote"]
    op_labels = ["Clean", "Case", "Encoding", "Path", "WS Split", "Mimicry\n(Pad)", "Held-out\n(Caret/Q)"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.1, 2.75), constrained_layout=True)

    x = np.arange(len(ops))
    w = 0.35
    sig_raw = [results["sysmon"]["sigma"]["raw"][o]["recall"] for o in ops]
    sig_norm = [results["sysmon"]["sigma"]["norm"][o]["recall"] for o in ops]
    sig_raw_lo = [results["sysmon"]["sigma"]["raw"][o]["recall"] - results["sysmon"]["sigma"]["raw"][o]["recall_wilson95"][0] for o in ops]
    sig_raw_hi = [results["sysmon"]["sigma"]["raw"][o]["recall_wilson95"][1] - results["sysmon"]["sigma"]["raw"][o]["recall"] for o in ops]
    sig_norm_lo = [results["sysmon"]["sigma"]["norm"][o]["recall"] - results["sysmon"]["sigma"]["norm"][o]["recall_wilson95"][0] for o in ops]
    sig_norm_hi = [results["sysmon"]["sigma"]["norm"][o]["recall_wilson95"][1] - results["sysmon"]["sigma"]["norm"][o]["recall"] for o in ops]

    ax1.bar(x - w/2, sig_raw, w, yerr=[sig_raw_lo, sig_raw_hi], capsize=2, label="Raw (no norm)", color="#d62728", alpha=0.85)
    ax1.bar(x + w/2, sig_norm, w, yerr=[sig_norm_lo, sig_norm_hi], capsize=2, label="Shared 4-view norm", color="#1f77b4", alpha=0.9)
    ax1.set_title("(a) Sigma Recall — Windows Sysmon")
    ax1.set_ylabel("Attack Recall (TPR)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(op_labels)
    ax1.set_ylim(0, 1.12)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.axvline(4.5, color="gray", linestyle=":", linewidth=0.9)
    ax1.legend(loc="upper right", frameon=True)

    # Right panel: Benign FPR on Sysmon across 3 unsupervised detectors (mean of 3 or grouped IF/PCA/Bigram)
    ad_raw = [np.mean([results["sysmon"]["unsupervised_ad"]["raw"][d][o]["fpr"]["mean"] for d in ["IsolationForest", "PCA", "BigramLM"]]) for o in ops]
    ad_norm = [np.mean([results["sysmon"]["unsupervised_ad"]["norm"][d][o]["fpr"]["mean"] for d in ["IsolationForest", "PCA", "BigramLM"]]) for o in ops]
    ax2.bar(x - w/2, ad_raw, w, label="Raw (no norm)", color="#d62728", alpha=0.85)
    ax2.bar(x + w/2, ad_norm, w, label="Shared 4-view norm", color="#1f77b4", alpha=0.9)
    ax2.set_title("(b) Unsupervised AD FPR (3-Model Mean)")
    ax2.set_ylabel("Benign False Positive Rate")
    ax2.set_xticks(x)
    ax2.set_xticklabels(op_labels)
    ax2.set_ylim(0, 1.12)
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.axvline(4.5, color="gray", linestyle=":", linewidth=0.9)
    ax2.legend(loc="upper left", frameon=True)

    fig.savefig(FIGURES_DIR / "fig1_dual_failure.pdf")
    fig.savefig(FIGURES_DIR / "fig1_dual_failure.png", dpi=220)
    plt.close(fig)

    # Figure 2: Loghub BGL Benign FPR across 3 unsupervised detectors (Raw vs Norm) + Perturbation budget curve
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.1, 2.75), constrained_layout=True)

    bgl_ops = ["clean", "case_change", "encoding", "path_obfuscation", "whitespace_split", "heldout_caret_quote"]
    bgl_labels = ["Clean", "Case", "Encoding", "Path", "WS Split", "Held-out\n(Caret/Q)"]
    xb = np.arange(len(bgl_ops))
    colors = {"IsolationForest": "#1f77b4", "PCA": "#ff7f0e", "BigramLM": "#2ca02c"}
    markers = {"IsolationForest": "o", "PCA": "s", "BigramLM": "^"}

    for d in ["IsolationForest", "PCA", "BigramLM"]:
        y_raw = [results["bgl"]["summary"]["raw"][d][o]["fpr"]["mean"] for o in bgl_ops]
        y_norm = [results["bgl"]["summary"]["norm"][d][o]["fpr"]["mean"] for o in bgl_ops]
        ax1.plot(xb, y_raw, linestyle="--", marker=markers[d], color=colors[d], alpha=0.85, label=f"{d} (Raw)")
        ax1.plot(xb, y_norm, linestyle="-", marker=markers[d], color=colors[d], label=f"{d} (Norm)")

    ax1.set_title("(a) Loghub BGL Benign FPR (10-seed mean)")
    ax1.set_ylabel("Benign False Positive Rate")
    ax1.set_xticks(xb)
    ax1.set_xticklabels(bgl_labels)
    ax1.set_ylim(-0.02, 1.08)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.legend(loc="upper right", ncol=2, fontsize=6.5, frameon=True)

    # Right panel: Perturbation budget curve on BGL (IsolationForest FPR for encoding & case_change & held-out)
    b_vals = [0.25, 0.50, 1.00]
    for op, lbl, col in [
        ("case_change", "Case (Raw)", "#d62728"),
        ("encoding", "Encoding (Raw)", "#ff7f0e"),
        ("heldout_caret_quote", "Held-out Caret/Q (Norm)", "#9467bd"),
    ]:
        mode = "norm" if op == "heldout_caret_quote" else "raw"
        ys = [results["bgl"]["budget_sweep"][str(b)][mode]["IsolationForest"][op]["fpr"]["mean"] for b in b_vals]
        ax2.plot(b_vals, ys, marker="o", color=col, label=lbl)
    # Add encoding (Norm) as flat baseline
    ys_enc_norm = [results["bgl"]["budget_sweep"][str(b)]["norm"]["IsolationForest"]["encoding"]["fpr"]["mean"] for b in b_vals]
    ax2.plot(b_vals, ys_enc_norm, marker="s", linestyle="-", color="#1f77b4", label="Encoding/Case (Norm)")

    ax2.set_title("(b) BGL Benign FPR vs. Perturbation Budget (IF)")
    ax2.set_xlabel("Perturbation Budget (fraction of tokens mutated)")
    ax2.set_ylabel("Benign False Positive Rate")
    ax2.set_xticks(b_vals)
    ax2.set_ylim(-0.02, 1.08)
    ax2.grid(True, linestyle="--", alpha=0.35)
    ax2.legend(loc="center right", fontsize=7.0, frameon=True)

    fig.savefig(FIGURES_DIR / "fig2_bgl_budget.pdf")
    fig.savefig(FIGURES_DIR / "fig2_bgl_budget.png", dpi=220)
    plt.close(fig)


def main() -> None:
    t0 = time.time()
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    bgl_norm, bgl_anom = load_bgl()
    sys_ben, sys_atk = load_sysmon()

    bgl_res = eval_bgl(bgl_norm, bgl_anom)
    sys_res = eval_sysmon(sys_ben, sys_atk)

    out = {
        "schemaVersion": "1.0",
        "elapsedSeconds": round(time.time() - t0, 2),
        "seeds": SEEDS,
        "budgets": BUDGETS,
        "bgl": bgl_res,
        "sysmon": sys_res,
    }
    out_path = RESULTS_DIR / "experiment_results.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    generate_figures(out)
    print(f"Done in {out['elapsedSeconds']}s -> {out_path}")


if __name__ == "__main__":
    main()
