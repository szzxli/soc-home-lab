#!/usr/bin/env python3
"""Full-scale v3 benchmark for DIMVA 2027 conference paper.
Runs 5-seed evaluation on:
  - Expanded Windows Sysmon (162 attacks across 29 ATT&CK techniques, 1,410 benign)
  - Full Loghub BGL chronological slice (250,000 lines -> 12,500 20-line windows)
  - Full Loghub HDFS v1 (50,000 complete blocks preserving real 2.93% anomaly prevalence)
Includes:
  - Faithful Drain + XuPCA, IsolationForest, LogCluster, DeepLog, LogAnomaly
  - Blind-selected SigmaHQ community rules + Default + Hardened Sigma
  - Validation-set threshold tuning (90/95/98/99th pct) + ROC-AUC & PR-AUC
  - Budget sweep b in {0.0, 0.1, 0.25, 0.5, 0.75, 1.0}
  - 14-config per-step & leave-one-out ablation
  - Non-circular obfuscation-as-signal side-effect study (structural edit-distance delta)
  - Per-ATT&CK-technique error analysis & concrete case studies
  - Single-core runtime / throughput overhead benchmark
  - B=1,000 stratified bootstrap 95% CIs + Holm-Bonferroni paired tests
"""
from __future__ import annotations
import os
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")
import copy, json, math, platform, random, re, sys, time, warnings
from collections import Counter, defaultdict
from multiprocessing import get_context
from pathlib import Path
import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

warnings.filterwarnings("ignore")

CODE_DIR = Path(__file__).resolve().parent
WORK_DIR = CODE_DIR.parent
REPO_DIR = Path("/workspace/paper-audit-clone")
for p in (str(CODE_DIR), str(REPO_DIR / "02-python-ioc-analyzer"), str(REPO_DIR / "research/normalization-transfer")):
    if p not in sys.path:
        sys.path.insert(0, p)

from v3_transforms import (
    STEPS, FULL, RAW, CONFIGS, FAMILIES, OPERATORS,
    normalize, perturb_text, apply_sysmon, norm_sysmon, sysmon_to_text,
    obfuscation_only_text, benign_format_text, structural_delta_score,
)
from v3_detectors import SessionADSuite, EventADSuite

SEEDS = [101, 202, 303, 404, 505]
BUDGETS = [0.0, 0.1, 0.25, 0.5, 0.75, 1.0]
COST_KINDS = ["encoding", "double_encoding", "path", "unicode", "caret_quote"]
AD_NAMES = ["XuPCA", "IsolationForest", "LogCluster", "DeepLog", "LogAnomaly"]

# ---------- Sigma Engine Helpers ----------
def _setup_sigma():
    from src.detectors import _install_fast_sigma_matcher
    from src.run_v2 import install_community_support
    _install_fast_sigma_matcher()
    install_community_support()

class SigmaRuleSet:
    def __init__(self, paths):
        _setup_sigma()
        from sigma_engine import load_rules
        self.rules = []
        if isinstance(paths, (list, tuple)) and paths and isinstance(paths[0], Path):
            for p in paths:
                rs, probs = load_rules(str(p))
                # Skip any single malformed community rule rather than crashing
                self.rules.extend(r for r in rs if getattr(r.logsource, "product", None) == "windows")
        else:
            self.rules = list(paths)
        self.cache = {}

    def predict(self, records):
        from sigma_engine import rule_matches
        out = np.zeros(len(records), dtype=np.uint8)
        for i, r in enumerate(records):
            key = json.dumps({k: v for k, v in r.items() if not k.startswith("_")}, sort_keys=True, ensure_ascii=False)
            hit = self.cache.get(key)
            if hit is None:
                hit = 0
                for rule in self.rules:
                    try:
                        if rule_matches(rule, r):
                            hit = 1
                            break
                    except Exception:
                        continue
                self.cache[key] = hit
            out[i] = hit
        return out

def load_sigma_baselines():
    import yaml
    from sigma.collection import SigmaCollection
    default_dir = REPO_DIR / "detections/real-telemetry-sigma"
    blind_dir = WORK_DIR / "data/sigmahq_blind"
    sig_default = SigmaRuleSet([default_dir])
    # Load blind-selected SigmaHQ rules cleanly from directory
    sig_comm = SigmaRuleSet([blind_dir])

    # Derived hardened rules (windash + OriginalFileName alternatives)
    def walk(x):
        if isinstance(x, list): return [walk(v) for v in x]
        if not isinstance(x, dict): return x
        out = {}
        for k, v in x.items():
            nk = k
            if isinstance(k, str) and k.startswith("CommandLine|contains") and "windash" not in k:
                vals = v if isinstance(v, list) else [v]
                if any(isinstance(a, str) and re.search(r"(^|\s)[-/][A-Za-z]", a) for a in vals):
                    nk = k + "|windash"
            out[nk] = walk(v)
        return out

    h_rules = []
    for p in sorted(default_dir.glob("win_*.yml")):
        doc = yaml.safe_load(p.read_text())
        for orig in (doc if isinstance(doc, list) else [doc]):
            d = copy.deepcopy(orig)
            if d.get("logsource", {}).get("product") != "windows": continue
            det = d["detection"]
            for name, val in list(det.items()):
                if name in ("condition", "timeframe") or not isinstance(val, dict):
                    if isinstance(val, list): det[name] = walk(val)
                    continue
                nv = walk(val)
                det[name] = nv
                if "Image|endswith" in nv and not name.startswith("filter"):
                    imgs = nv["Image|endswith"]
                    imgs = imgs if isinstance(imgs, list) else [imgs]
                    names = [str(a).replace("/", "\\").split("\\")[-1] for a in imgs]
                    if names and all(n.lower().endswith(".exe") for n in names):
                        alt = {k: v for k, v in nv.items() if k != "Image|endswith"}
                        alt["OriginalFileName"] = names
                        altname = "hardened_alt_" + name
                        det[altname] = alt
                        cond = det["condition"]
                        def rw(c):
                            if re.search(r"\bof\b", c): return c
                            return re.sub(r"(?<![\w*])" + re.escape(name) + r"(?![\w*])", f"({name} or {altname})", c)
                        det["condition"] = [rw(c) for c in cond] if isinstance(cond, list) else rw(cond)
            h_rules.extend(SigmaCollection.from_yaml(yaml.safe_dump(d, sort_keys=False)).rules)
    sig_hard = SigmaRuleSet(h_rules)
    return {"SigmaDefault": sig_default, "SigmaCommunity": sig_comm, "SigmaHardened": sig_hard}

# ---------- Metrics & Bootstrap ----------
def calc_metrics(tp, fp, npos, nneg):
    rec = tp / npos if npos > 0 else 0.0
    fpr = fp / nneg if nneg > 0 else 0.0
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0.0
    return {"recall": rec, "fnr": 1.0 - rec, "fpr": fpr, "precision": prec, "f1": f1}

def bootstrap_ci_and_diff(a_runs, b_runs, nboot=1000, seed=20261231):
    """Stratified event/session bootstrap across seeds (B=1,000)."""
    rng = np.random.default_rng(seed)
    npos = len(a_runs[0])
    nneg = len(b_runs[0])
    S = len(a_runs)
    Wp = rng.multinomial(npos, np.ones(npos) / npos, size=nboot).astype(np.float32)
    Wn = rng.multinomial(nneg, np.ones(nneg) / nneg, size=nboot).astype(np.float32)
    mets = ["recall", "fnr", "fpr", "precision", "f1"]
    boot = {m: np.zeros(nboot, dtype=np.float64) for m in mets}
    per_seed = {m: [] for m in mets}
    for a, b in zip(a_runs, b_runs):
        a = np.asarray(a, dtype=np.float32); b = np.asarray(b, dtype=np.float32)
        sm = calc_metrics(float(a.sum()), float(b.sum()), float(npos), float(nneg))
        for m in mets: per_seed[m].append(sm[m])
        tp = Wp @ a; fp = Wn @ b
        rec = tp / npos
        fpr = fp / nneg
        prec = np.divide(tp, tp + fp, out=np.zeros_like(tp), where=(tp + fp) > 0)
        f1 = np.divide(2 * prec * rec, prec + rec, out=np.zeros_like(prec), where=(prec + rec) > 0)
        boot["recall"] += rec / S
        boot["fnr"] += (1.0 - rec) / S
        boot["fpr"] += fpr / S
        boot["precision"] += prec / S
        boot["f1"] += f1 / S
    out = {}
    for m in mets:
        lo, hi = np.percentile(boot[m], [2.5, 97.5])
        out[m] = {
            "mean": round(float(np.mean(per_seed[m])), 4),
            "std": round(float(np.std(per_seed[m], ddof=1)), 4) if S > 1 else 0.0,
            "ci95": [round(float(lo), 4), round(float(hi), 4)],
        }
    return out, boot

def wilson(k, n):
    if n == 0: return [0.0, 0.0]
    z = 1.959963984540054; p = k / n; den = 1 + z*z/n
    c = (p + z*z/(2*n)) / den
    h = z * math.sqrt(p*(1-p)/n + z*z/(4*n*n)) / den
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]

def safe_auc(y, s):
    try:
        return round(float(roc_auc_score(y, s)), 4), round(float(average_precision_score(y, s)), 4)
    except Exception:
        return 0.5, 0.0

# ---------- Perturbation Helpers for Sessions ----------
def perturb_session(msgs, op, seed, domain, budget=1.0, path_only=False):
    if op in ("clean", "negative") or budget <= 0.0:
        return list(msgs)
    out = []
    for mi, m in enumerate(msgs):
        if path_only:
            # Realistic untrusted-path injection: only perturb tokens containing '/' or ':'
            toks = m.split(" ")
            has_path = any("/" in t or ":" in t for t in toks)
            if not has_path:
                out.append(m); continue
        out.append(perturb_text(m, op, seed * 97 + mi, domain, budget))
    return out

def norm_session(msgs, flags):
    if not any(flags.values()):
        return list(msgs)
    return [normalize(m, flags, sep="/") for m in msgs]

# ---------- Worker: Sysmon (1 seed) ----------
def run_sysmon_seed(seed):
    import torch
    torch.set_num_threads(1)
    torch.use_deterministic_algorithms(True)
    t0 = time.time()
    pos = [json.loads(l) for l in (WORK_DIR / "data/sysmon/sysmon_attacks.jsonl").open()]
    neg = [json.loads(l) for l in (WORK_DIR / "data/sysmon/sysmon_benign.jsonl").open()]
    rng = random.Random(seed)
    idx = list(range(len(neg))); rng.shuffle(idx)
    ntr = int(0.50 * len(neg)); nva = int(0.15 * len(neg))
    tr_rec = [neg[i] for i in idx[:ntr]]
    va_rec = [neg[i] for i in idx[ntr:ntr+nva]]
    te_rec = [neg[i] for i in idx[ntr+nva:]]

    sigs = load_sigma_baselines()
    res = {"main": {}, "multifield": {}, "budget": {}, "ablation": {}, "thresh": {}, "oov": {}, "auc": {}, "cost": {}, "per_tech": {}}

    # Pre-generate CommandLine-only perturbed sets
    pos_p, te_p = {}, {}
    for op in OPERATORS:
        pos_p[op] = [apply_sysmon(x, op, seed * 1000 + i, 1.0, multifield=False) for i, x in enumerate(pos)]
        te_p[op] = [apply_sysmon(x, op, seed * 1000 + 10000 + i, 1.0, multifield=False) for i, x in enumerate(te_rec)]

    # Pre-generate multi-field stress test (for main families only)
    pos_mf, te_mf = {}, {}
    for op in FAMILIES:
        pos_mf[op] = [apply_sysmon(x, op, seed * 1000 + i, 1.0, multifield=True) for i, x in enumerate(pos)]
        te_mf[op] = [apply_sysmon(x, op, seed * 1000 + 10000 + i, 1.0, multifield=True) for i, x in enumerate(te_rec)]

    # Main (raw & full) + Threshold sensitivity + Multi-field + Budget sweep + Per-technique
    for cfg in ("raw", "full"):
        flags = CONFIGS[cfg]
        tr_t = [sysmon_to_text(norm_sysmon(x, flags)) for x in tr_rec]
        va_t = [sysmon_to_text(norm_sysmon(x, flags)) for x in va_rec]
        suite = EventADSuite(tr_t, va_t, seed=seed, run_neural=True)
        for op in OPERATORS:
            na = [norm_sysmon(x, flags) for x in pos_p[op]]
            nb = [norm_sysmon(x, flags) for x in te_p[op]]
            for sname, sdet in sigs.items():
                pa = sdet.predict(na); pb = sdet.predict(nb)
                res["main"][f"{sname}|{cfg}|{op}"] = (pa.tolist(), pb.tolist())
                if seed == SEEDS[0] and op in ("clean", "caret_tick", "quote_case", "path", "switch_ws", "encoding"):
                    by_t = defaultdict(list)
                    for rec_i, hit in zip(pos, pa):
                        by_t[rec_i.get("_technique", "other")].append(int(hit))
                    res["per_tech"][f"{sname}|{cfg}|{op}"] = {k: [sum(v), len(v)] for k, v in by_t.items()}
            ta_t = [sysmon_to_text(x) for x in na]; tb_t = [sysmon_to_text(x) for x in nb]
            pa_d, sa_d = suite.predict(ta_t, 95)
            pb_d, sb_d = suite.predict(tb_t, 95)
            res["oov"][f"{cfg}|{op}"] = round(float(sb_d["_oov_rate"].mean()), 4)
            y_bin = np.concatenate([np.zeros(len(tb_t)), np.ones(len(ta_t))])
            for dname in AD_NAMES:
                res["main"][f"{dname}|{cfg}|{op}"] = (pa_d[dname].tolist(), pb_d[dname].tolist())
                roc, pr = safe_auc(y_bin, np.concatenate([sb_d[dname], sa_d[dname]]))
                res["auc"][f"{dname}|{cfg}|{op}"] = [roc, pr]
                if op in ("clean", "caret_tick", "encoding"):
                    for pct in (90, 95, 98, 99):
                        p_a = (sa_d[dname] > suite.thresholds[dname][pct]).astype(np.uint8)
                        p_b = (sb_d[dname] > suite.thresholds[dname][pct]).astype(np.uint8)
                        res["thresh"][f"{dname}|{cfg}|{op}|{pct}"] = [round(float(p_a.mean()), 4), round(float(p_b.mean()), 4)]

        # Multi-field stress test comparison
        for op in FAMILIES:
            na = [norm_sysmon(x, flags) for x in pos_mf[op]]
            nb = [norm_sysmon(x, flags) for x in te_mf[op]]
            for sname, sdet in sigs.items():
                res["multifield"][f"{sname}|{cfg}|{op}"] = (sdet.predict(na).tolist(), sdet.predict(nb).tolist())
            pa_d, _ = suite.predict([sysmon_to_text(x) for x in na], 95)
            pb_d, _ = suite.predict([sysmon_to_text(x) for x in nb], 95)
            for dname in AD_NAMES:
                res["multifield"][f"{dname}|{cfg}|{op}"] = (pa_d[dname].tolist(), pb_d[dname].tolist())

        # Budget sweep
        for op in FAMILIES:
            for b in BUDGETS:
                na = [norm_sysmon(apply_sysmon(x, op, seed * 1000 + i, b, False), flags) for i, x in enumerate(pos)]
                nb = [norm_sysmon(apply_sysmon(x, op, seed * 1000 + 10000 + i, b, False), flags) for i, x in enumerate(te_rec)]
                res["budget"][f"SigmaDefault|{cfg}|{op}|{b}"] = [round(float(sigs["SigmaDefault"].predict(na).mean()), 4), 0.0]
                res["budget"][f"SigmaCommunity|{cfg}|{op}|{b}"] = [round(float(sigs["SigmaCommunity"].predict(na).mean()), 4), 0.0]
                pa_d, _ = suite.predict([sysmon_to_text(x) for x in na], 95)
                pb_d, _ = suite.predict([sysmon_to_text(x) for x in nb], 95)
                for dname in AD_NAMES:
                    res["budget"][f"{dname}|{cfg}|{op}|{b}"] = [round(float(pa_d[dname].mean()), 4), round(float(pb_d[dname].mean()), 4)]

    # 14-config Ablation (only_* and without_*)
    for cfg in CONFIGS:
        if cfg in ("raw", "full"):
            continue
        flags = CONFIGS[cfg]
        tr_t = [sysmon_to_text(norm_sysmon(x, flags)) for x in tr_rec]
        va_t = [sysmon_to_text(norm_sysmon(x, flags)) for x in va_rec]
        suite = EventADSuite(tr_t, va_t, seed=seed, run_neural=True)
        for op in ["clean"] + FAMILIES:
            na = [norm_sysmon(x, flags) for x in pos_p[op]]
            nb = [norm_sysmon(x, flags) for x in te_p[op]]
            for sname in ("SigmaDefault", "SigmaCommunity"):
                res["ablation"][f"{sname}|{cfg}|{op}"] = [round(float(sigs[sname].predict(na).mean()), 4), round(float(sigs[sname].predict(nb).mean()), 4)]
            pa_d, _ = suite.predict([sysmon_to_text(x) for x in na], 95)
            pb_d, _ = suite.predict([sysmon_to_text(x) for x in nb], 95)
            for dname in AD_NAMES:
                res["ablation"][f"{dname}|{cfg}|{op}"] = [round(float(pa_d[dname].mean()), 4), round(float(pb_d[dname].mean()), 4)]

    # Non-circular Obfuscation-as-Signal Side-Effect Study
    half = len(te_rec) // 2
    c_ben_raw = [sysmon_to_text(x) for x in te_rec[:half]]
    c_ben_mix = [benign_format_text(t) if i % 2 else t for i, t in enumerate(c_ben_raw)]
    c_atk_base = [sysmon_to_text(x) for x in te_rec[half:]]
    # Calibrate structural_delta_score strictly on VALIDATION benign (+ 50% benign format variation)!
    va_raw_t = [sysmon_to_text(x) for x in va_rec]
    va_mix_t = [benign_format_text(t) if i % 2 else t for i, t in enumerate(va_raw_t)]
    va_deltas = np.asarray([structural_delta_score(t, sep="\\") for t in va_mix_t], dtype=np.float32)
    tau_95 = float(np.quantile(va_deltas, 0.95))
    tau_99 = float(np.quantile(va_deltas, 0.99))

    suite_raw = EventADSuite([sysmon_to_text(x) for x in tr_rec], va_raw_t, seed=seed, run_neural=True)
    suite_full = EventADSuite([sysmon_to_text(norm_sysmon(x, FULL)) for x in tr_rec],
                              [sysmon_to_text(norm_sysmon(x, FULL)) for x in va_rec], seed=seed, run_neural=True)
    ben_deltas = np.asarray([structural_delta_score(t, sep="\\") for t in c_ben_mix], dtype=np.float32)
    ben_any = np.asarray([int(normalize(t, FULL, sep="\\") != t) for t in c_ben_mix], dtype=np.uint8)
    for kind in COST_KINDS:
        c_atk = [obfuscation_only_text(t, kind, "sysmon") for t in c_atk_base]
        atk_deltas = np.asarray([structural_delta_score(t, sep="\\") for t in c_atk], dtype=np.float32)
        atk_any = np.asarray([int(normalize(t, FULL, sep="\\") != t) for t in c_atk], dtype=np.uint8)
        y_c = np.concatenate([np.zeros(len(c_ben_mix)), np.ones(len(c_atk))])
        roc_d, pr_d = safe_auc(y_c, np.concatenate([ben_deltas, atk_deltas]))
        res["cost"][f"DeltaStruct95|{kind}"] = [round(float((atk_deltas > tau_95).mean()), 4), round(float((ben_deltas > tau_95).mean()), 4), roc_d, pr_d]
        res["cost"][f"DeltaStruct99|{kind}"] = [round(float((atk_deltas > tau_99).mean()), 4), round(float((ben_deltas > tau_99).mean()), 4), roc_d, pr_d]
        res["cost"][f"NaiveAnyChange|{kind}"] = [round(float(atk_any.mean()), 4), round(float(ben_any.mean()), 4), 0.0, 0.0]
        # Raw AD vs Normalized AD on obfuscation-only events
        p_raw_a, _ = suite_raw.predict(c_atk, 95); p_raw_b, _ = suite_raw.predict(c_ben_mix, 95)
        p_ful_a, _ = suite_full.predict([normalize(t, FULL, "\\") for t in c_atk], 95)
        p_ful_b, _ = suite_full.predict([normalize(t, FULL, "\\") for t in c_ben_mix], 95)
        for dname in AD_NAMES:
            res["cost"][f"{dname}_raw|{kind}"] = [round(float(p_raw_a[dname].mean()), 4), round(float(p_raw_b[dname].mean()), 4), 0.0, 0.0]
            res["cost"][f"{dname}_full|{kind}"] = [round(float(p_ful_a[dname].mean()), 4), round(float(p_ful_b[dname].mean()), 4), 0.0, 0.0]

    print(f"done sysmon seed={seed} ({time.time()-t0:.1f}s)", flush=True)
    return ("sysmon", seed, res)

# ---------- Worker: Session Domains (BGL / HDFS, 1 seed) ----------
def run_session_seed(args):
    domain, seed = args
    import torch
    torch.set_num_threads(1)
    torch.use_deterministic_algorithms(True)
    t0 = time.time()
    pdir = WORK_DIR / "data/processed"
    if domain == "bgl":
        early = [json.loads(l)["messages"] for l in (pdir / "bgl_train.jsonl").open()] +                 [json.loads(l)["messages"] for l in (pdir / "bgl_val.jsonl").open()]
        rng = random.Random(seed); rng.shuffle(early)
        cut = int(0.80 * len(early))
        tr_s, va_s = early[:cut], early[cut:]
        tn_s = [json.loads(l)["messages"] for l in (pdir / "bgl_test_norm.jsonl").open()]
        ta_s = [json.loads(l)["messages"] for l in (pdir / "bgl_test_anom.jsonl").open()]
    else:
        tr_s = [json.loads(l)["messages"] for l in (pdir / "hdfs_train.jsonl").open()]
        va_s = [json.loads(l)["messages"] for l in (pdir / "hdfs_val.jsonl").open()]
        tn_s = [json.loads(l)["messages"] for l in (pdir / "hdfs_test_norm.jsonl").open()]
        ta_s = [json.loads(l)["messages"] for l in (pdir / "hdfs_test_anom.jsonl").open()]
        # Shuffle train/val pool across seeds to measure split stability while keeping test fixed & unseen
        pool = tr_s + va_s
        rng = random.Random(seed); rng.shuffle(pool)
        tr_s, va_s = pool[:len(tr_s)], pool[len(tr_s):]

    res = {"main": {}, "path_only": {}, "budget": {}, "ablation": {}, "thresh": {}, "oov": {}, "auc": {}, "cost": {}}

    # For HDFS (24,268 test_norm), perturbing all 24k x 10 ops takes ~15s; totally feasible!
    ta_p, tn_p = {}, {}
    for op in OPERATORS:
        ta_p[op] = [perturb_session(s, op, seed * 1000 + i, domain, 1.0) for i, s in enumerate(ta_s)]
        tn_p[op] = [perturb_session(s, op, seed * 1000 + 50000 + i, domain, 1.0) for i, s in enumerate(tn_s)]

    for cfg in ("raw", "full"):
        flags = CONFIGS[cfg]
        tr_n = [norm_session(s, flags) for s in tr_s]
        va_n = [norm_session(s, flags) for s in va_s]
        suite = SessionADSuite(tr_n, va_n, seed=seed, run_neural=True)
        for op in OPERATORS:
            na = [norm_session(s, flags) for s in ta_p[op]]
            nb = [norm_session(s, flags) for s in tn_p[op]]
            pa_d, sa_d = suite.predict(na, 95)
            pb_d, sb_d = suite.predict(nb, 95)
            res["oov"][f"{cfg}|{op}"] = round(float(sb_d["_oov_rate"].mean()), 4)
            y_bin = np.concatenate([np.zeros(len(nb)), np.ones(len(na))])
            for dname in AD_NAMES:
                res["main"][f"{dname}|{cfg}|{op}"] = (pa_d[dname].tolist(), pb_d[dname].tolist())
                roc, pr = safe_auc(y_bin, np.concatenate([sb_d[dname], sa_d[dname]]))
                res["auc"][f"{dname}|{cfg}|{op}"] = [roc, pr]
                if op in ("clean", "encoding", "caret_tick"):
                    for pct in (90, 95, 98, 99):
                        p_a = (sa_d[dname] > suite.thresholds[dname][pct]).astype(np.uint8)
                        p_b = (sb_d[dname] > suite.thresholds[dname][pct]).astype(np.uint8)
                        res["thresh"][f"{dname}|{cfg}|{op}|{pct}"] = [round(float(p_a.mean()), 4), round(float(p_b.mean()), 4)]

        # Path/argument-only injection mode (realistic untrusted-field injection comparison, on 2,000 test_norm + all test_anom)
        tn_sub = tn_s[:min(2000, len(tn_s))]
        for op in ("encoding", "path", "unicode"):
            na = [norm_session(perturb_session(s, op, seed * 1000 + i, domain, 1.0, path_only=True), flags) for i, s in enumerate(ta_s)]
            nb = [norm_session(perturb_session(s, op, seed * 1000 + 50000 + i, domain, 1.0, path_only=True), flags) for i, s in enumerate(tn_sub)]
            pa_d, _ = suite.predict(na, 95); pb_d, _ = suite.predict(nb, 95)
            for dname in AD_NAMES:
                res["path_only"][f"{dname}|{cfg}|{op}"] = [round(float(pa_d[dname].mean()), 4), round(float(pb_d[dname].mean()), 4)]

        # Budget sweep (on 2,000 test_norm + all test_anom for fast CPU execution)
        for op in FAMILIES:
            for b in BUDGETS:
                na = [norm_session(perturb_session(s, op, seed * 1000 + i, domain, b), flags) for i, s in enumerate(ta_s)]
                nb = [norm_session(perturb_session(s, op, seed * 1000 + 50000 + i, domain, b), flags) for i, s in enumerate(tn_sub)]
                pa_d, _ = suite.predict(na, 95); pb_d, _ = suite.predict(nb, 95)
                for dname in AD_NAMES:
                    res["budget"][f"{dname}|{cfg}|{op}|{b}"] = [round(float(pa_d[dname].mean()), 4), round(float(pb_d[dname].mean()), 4)]

    # 14-config Ablation (subsampled train/test for HDFS to keep 12 configs x 5 seeds within ~90s; full for BGL)
    ab_tr = tr_s[:6000] if domain == "hdfs" else tr_s
    ab_va = va_s[:1500] if domain == "hdfs" else va_s
    ab_tn_idx = list(range(min(2500, len(tn_s))))
    for cfg in CONFIGS:
        if cfg in ("raw", "full"):
            continue
        flags = CONFIGS[cfg]
        suite = SessionADSuite([norm_session(s, flags) for s in ab_tr],
                               [norm_session(s, flags) for s in ab_va], seed=seed, run_neural=True)
        for op in ["clean"] + FAMILIES:
            na = [norm_session(s, flags) for s in ta_p[op]]
            nb = [norm_session(tn_p[op][i], flags) for i in ab_tn_idx]
            pa_d, _ = suite.predict(na, 95); pb_d, _ = suite.predict(nb, 95)
            for dname in AD_NAMES:
                res["ablation"][f"{dname}|{cfg}|{op}"] = [round(float(pa_d[dname].mean()), 4), round(float(pb_d[dname].mean()), 4)]

    # Non-circular Obfuscation-as-Signal Side-Effect Study
    # Use 600 benign + 600 obfuscation-only sessions from held-out test_norm
    n_c = min(600, len(tn_s) // 2)
    c_ben_raw = tn_s[:n_c]
    c_ben_mix = [[benign_format_text(m) for m in s] if i % 2 else list(s) for i, s in enumerate(c_ben_raw)]
    c_atk_base = tn_s[n_c:2*n_c]
    va_mix = [[benign_format_text(m) for m in s] if i % 2 else list(s) for i, s in enumerate(va_s[:600])]
    va_deltas = np.asarray([float(np.mean([structural_delta_score(m, "/") for m in s])) for s in va_mix], dtype=np.float32)
    tau_95 = float(np.quantile(va_deltas, 0.95))
    tau_99 = float(np.quantile(va_deltas, 0.99))

    suite_raw = SessionADSuite(ab_tr, ab_va, seed=seed, run_neural=True)
    suite_full = SessionADSuite([norm_session(s, FULL) for s in ab_tr],
                                [norm_session(s, FULL) for s in ab_va], seed=seed, run_neural=True)
    ben_deltas = np.asarray([float(np.mean([structural_delta_score(m, "/") for m in s])) for s in c_ben_mix], dtype=np.float32)
    ben_any = np.asarray([int(any(normalize(m, FULL, "/") != m for m in s)) for s in c_ben_mix], dtype=np.uint8)
    for kind in COST_KINDS:
        c_atk = [[obfuscation_only_text(m, kind, domain) for m in s] for s in c_atk_base]
        atk_deltas = np.asarray([float(np.mean([structural_delta_score(m, "/") for m in s])) for s in c_atk], dtype=np.float32)
        atk_any = np.asarray([int(any(normalize(m, FULL, "/") != m for m in s)) for s in c_atk], dtype=np.uint8)
        y_c = np.concatenate([np.zeros(len(c_ben_mix)), np.ones(len(c_atk))])
        roc_d, pr_d = safe_auc(y_c, np.concatenate([ben_deltas, atk_deltas]))
        res["cost"][f"DeltaStruct95|{kind}"] = [round(float((atk_deltas > tau_95).mean()), 4), round(float((ben_deltas > tau_95).mean()), 4), roc_d, pr_d]
        res["cost"][f"DeltaStruct99|{kind}"] = [round(float((atk_deltas > tau_99).mean()), 4), round(float((ben_deltas > tau_99).mean()), 4), roc_d, pr_d]
        res["cost"][f"NaiveAnyChange|{kind}"] = [round(float(atk_any.mean()), 4), round(float(ben_any.mean()), 4), 0.0, 0.0]
        p_raw_a, _ = suite_raw.predict(c_atk, 95); p_raw_b, _ = suite_raw.predict(c_ben_mix, 95)
        p_ful_a, _ = suite_full.predict([norm_session(s, FULL) for s in c_atk], 95)
        p_ful_b, _ = suite_full.predict([norm_session(s, FULL) for s in c_ben_mix], 95)
        for dname in AD_NAMES:
            res["cost"][f"{dname}_raw|{kind}"] = [round(float(p_raw_a[dname].mean()), 4), round(float(p_raw_b[dname].mean()), 4), 0.0, 0.0]
            res["cost"][f"{dname}_full|{kind}"] = [round(float(p_ful_a[dname].mean()), 4), round(float(p_ful_b[dname].mean()), 4), 0.0, 0.0]

    print(f"done {domain} seed={seed} ({time.time()-t0:.1f}s)", flush=True)
    return (domain, seed, res)

def run_throughput_benchmark():
    """Single-core normalization throughput (events/sec, us/event) per step and full pipeline."""
    sysmon_t = [sysmon_to_text(json.loads(l)) for l in (WORK_DIR / "data/sysmon/sysmon_benign.jsonl").open()]
    bgl_t = [m for l in (WORK_DIR / "data/processed/bgl_test_norm.jsonl").open() for m in json.loads(l)["messages"]][:10000]
    hdfs_t = [m for l in (WORK_DIR / "data/processed/hdfs_test_norm.jsonl").open() for m in json.loads(l)["messages"]][:10000]
    out = {}
    for dname, texts, sep in [("sysmon", sysmon_t * 4, "\\"), ("bgl", bgl_t, "/"), ("hdfs", hdfs_t, "/")]:
        out[dname] = {}
        for cname in ["full"] + ["only_" + s for s in STEPS]:
            flags = CONFIGS[cname]
            t0 = time.perf_counter()
            for t in texts:
                normalize(t, flags, sep=sep)
            dt = time.perf_counter() - t0
            eps = len(texts) / dt
            us = (dt / len(texts)) * 1e6
            out[dname][cname] = {"events": len(texts), "seconds": round(dt, 4), "events_per_sec": round(eps, 1), "us_per_event": round(us, 2)}
    return out

def holm_bonferroni(pvals):
    """Apply Holm-Bonferroni correction to a dict of key -> raw p-value."""
    items = sorted(pvals.items(), key=lambda kv: kv[1])
    m = len(items)
    adj = {}
    prev = 0.0
    for i, (k, p) in enumerate(items):
        val = min(1.0, max(prev, p * (m - i)))
        adj[k] = round(val, 5)
        prev = val
    return adj

def aggregate_domain(domain, seed_runs):
    seed_runs = sorted(seed_runs, key=lambda x: x[1])
    agg = {"main": {}, "multifield": {}, "path_only": {}, "budget": {}, "ablation": {}, "thresh": {}, "oov": {}, "auc": {}, "cost": {}, "holm_p": {}}
    # Main with B=1000 bootstrap + Holm-Bonferroni paired bootstrap tests (raw vs full)
    main_keys = list(seed_runs[0][2]["main"].keys())
    boots = {}
    for k in main_keys:
        a_runs = [r[2]["main"][k][0] for r in seed_runs]
        b_runs = [r[2]["main"][k][1] for r in seed_runs]
        entry, bdict = bootstrap_ci_and_diff(a_runs, b_runs, nboot=1000)
        # Add Wilson on first seed
        a0, b0 = np.asarray(a_runs[0]), np.asarray(b_runs[0])
        entry["wilson_seed101"] = {"recall": wilson(int(a0.sum()), len(a0)), "fpr": wilson(int(b0.sum()), len(b0))}
        agg["main"][k] = entry
        boots[k] = bdict

    # Paired bootstrap p-values for raw vs full on all 6 families
    raw_p = {}
    for op in FAMILIES:
        for det in (["SigmaDefault", "SigmaCommunity", "SigmaHardened"] + AD_NAMES if domain == "sysmon" else AD_NAMES):
            kr, kf = f"{det}|raw|{op}", f"{det}|full|{op}"
            if kr in boots and kf in boots:
                metric = "recall" if det.startswith("Sigma") else "fpr"
                diff = boots[kf][metric] - boots[kr][metric]
                # Two-sided bootstrap p-value
                p = 2.0 * min(float(np.mean(diff >= 0)), float(np.mean(diff <= 0)))
                raw_p[f"{det}|{op}|{metric}"] = max(p, 1.0 / 1001.0)
    agg["holm_p"] = holm_bonferroni(raw_p)

    # Simple mean/std aggregation for dict-of-lists sections
    for sec in ("budget", "ablation", "thresh", "auc", "cost", "path_only"):
        if sec not in seed_runs[0][2] or not seed_runs[0][2][sec]:
            continue
        for k in seed_runs[0][2][sec]:
            arr = np.asarray([r[2][sec][k] for r in seed_runs], dtype=float)
            agg[sec][k] = {
                "mean": [round(float(x), 4) for x in arr.mean(axis=0)],
                "std": [round(float(x), 4) for x in arr.std(axis=0, ddof=1)] if len(seed_runs) > 1 else [0.0] * arr.shape[1],
            }
    for k in seed_runs[0][2]["oov"]:
        vals = [r[2]["oov"][k] for r in seed_runs]
        agg["oov"][k] = round(float(np.mean(vals)), 4)

    if domain == "sysmon":
        for k in seed_runs[0][2]["multifield"]:
            a_runs = [r[2]["multifield"][k][0] for r in seed_runs]
            b_runs = [r[2]["multifield"][k][1] for r in seed_runs]
            entry, _ = bootstrap_ci_and_diff(a_runs, b_runs, nboot=1000)
            agg["multifield"][k] = entry
        agg["per_tech"] = seed_runs[0][2]["per_tech"]
    return agg

def main():
    t0 = time.time()
    import torch, sklearn
    print("Starting full v3 5-seed benchmark on 8 cores...", flush=True)
    with get_context("spawn").Pool(min(8, os.cpu_count() or 1)) as pool:
        sys_futs = [pool.apply_async(run_sysmon_seed, (s,)) for s in SEEDS]
        bgl_futs = [pool.apply_async(run_session_seed, (("bgl", s),)) for s in SEEDS]
        hdfs_futs = [pool.apply_async(run_session_seed, (("hdfs", s),)) for s in SEEDS]
        sys_runs = [f.get() for f in sys_futs]
        bgl_runs = [f.get() for f in bgl_futs]
        hdfs_runs = [f.get() for f in hdfs_futs]

    print("Running single-core throughput benchmark...", flush=True)
    tp = run_throughput_benchmark()

    out = {
        "meta": {
            "seeds": SEEDS,
            "bootstrap_resamples": 1000,
            "python": platform.python_version(),
            "torch": torch.__version__,
            "sklearn": sklearn.__version__,
            "numpy": np.__version__,
            "cpu_count": os.cpu_count(),
            "elapsed_seconds": round(time.time() - t0, 2),
        },
        "throughput": tp,
        "datasets": {
            "sysmon": aggregate_domain("sysmon", sys_runs),
            "bgl": aggregate_domain("bgl", bgl_runs),
            "hdfs": aggregate_domain("hdfs", hdfs_runs),
        },
    }
    out_dir = WORK_DIR / "results"
    out_dir.mkdir(exist_ok=True)
    (out_dir / "v3_results.json").write_text(json.dumps(out, separators=(",", ":")))
    print(f"ALL DONE in {out['meta']['elapsed_seconds']}s -> {out_dir / 'v3_results.json'}", flush=True)

if __name__ == "__main__":
    main()
