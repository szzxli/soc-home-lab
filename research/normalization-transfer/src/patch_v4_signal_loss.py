#!/usr/bin/env python3
import os
os.environ.setdefault("OMP_NUM_THREADS", "1")
import json, random, re, sys, time, warnings
from pathlib import Path
import numpy as np
warnings.filterwarnings("ignore")

CODE_DIR = Path("/workspace/paper-v3-work/code")
WORK_DIR = Path("/workspace/paper-v3-work")
REPO_DIR = Path("/workspace/paper-audit-clone")
for p in (str(CODE_DIR), str(REPO_DIR / "02-python-ioc-analyzer"), str(REPO_DIR / "research/normalization-transfer")):
    if p not in sys.path: sys.path.insert(0, p)

from v3_transforms import obfuscation_only_text, structural_delta_score, sysmon_to_text
from v3_detectors import EventADSuite, SessionADSuite
from run_v4_sysmon_tasks import normalize_tiered, norm_sysmon_tiered, load_all_sigma, wilson

S_PATH = WORK_DIR / "results/v4_sysmon_tasks.json"
S = json.loads(S_PATH.read_text())

pos = [json.loads(l) for l in (WORK_DIR / "data/sysmon/sysmon_attacks.jsonl").open()]
neg = [json.loads(l) for l in (WORK_DIR / "data/sysmon/sysmon_benign.jsonl").open()]
sigs = load_all_sigma()

# 1. Add adapt_depth5_pct (5-pass %25252525XX, exceeding Strict's max_depth=4 DoS cap!)
def apply_depth5(rec):
    out = dict(rec)
    cmd = out.get("CommandLine") or ""
    if not cmd: return out
    new_t = []
    for t in cmd.split(" "):
        m = re.search(r"[A-Za-z]{4,}", t)
        if m:
            j = m.start(); hx = f"{ord(t[j]):02x}"
            t = t[:j] + f"%25252525{hx}" + t[j+1:]
        new_t.append(t)
    out["CommandLine"] = " ".join(new_t)
    return out

pos_d5 = [apply_depth5(x) for x in pos]
row_d5 = {"category": "Multi-layer encoding", "description": "5-pass percent encoding (%25252525XX) exceeding max_depth=4 cap", "tiers": {}}
for tier in ("raw", "light", "medium", "strict"):
    na = [norm_sysmon_tiered(x, tier) for x in pos_d5]
    row_d5["tiers"][tier] = {sn: {"recall": round(float(sd.predict(na).mean()), 4), "wilson95": wilson(int(sd.predict(na).sum()), len(na))} for sn, sd in sigs.items()}
row_d5["verdict"] = "Bypasses" if row_d5["tiers"]["strict"]["SigmaDefault"]["recall"] < 0.60 * S["task_a_adaptive"]["clean"]["strict"]["SigmaDefault"] else "Suppressed"
S["task_a_adaptive"]["adaptive"]["adapt_depth5_pct"] = row_d5
print("adapt_depth5_pct:", {t: row_d5["tiers"][t]["SigmaDefault"]["recall"] for t in ("raw","light","medium","strict")}, row_d5["verdict"], flush=True)

# 2. Exact per-tier Signal Loss (Obfuscation-ONLY attacks where the ONLY difference from clean benign is encoding/path/unicode/caret_quote)
KINDS = ["encoding", "double_encoding", "path", "unicode", "caret_quote"]
pdir = WORK_DIR / "data/processed"
b_tr = [json.loads(l)["messages"] for l in (pdir / "bgl_train.jsonl").open()]
b_va = [json.loads(l)["messages"] for l in (pdir / "bgl_val.jsonl").open()]
b_tn = [json.loads(l)["messages"] for l in (pdir / "bgl_test_norm.jsonl").open()][:600]

sl_bgl = {}
for tier in ("raw", "light", "medium", "strict"):
    tr_n = [[normalize_tiered(m, tier, "/")[0] for m in s] for s in b_tr]
    va_n = [[normalize_tiered(m, tier, "/")[0] for m in s] for s in b_va]
    suite = SessionADSuite(tr_n, va_n, seed=101, run_neural=True)
    if tier == "strict":
        va_d = [float(np.mean([structural_delta_score(m, normalize_tiered(m, "strict", "/")[0]) for m in s])) for s in b_va]
        d_thr = float(np.percentile(va_d, 95))
    per_kind = {}
    for ck in KINDS:
        atk_raw = [[obfuscation_only_text(m, ck, "bgl") for m in s] for s in b_tn]
        atk_n = [[normalize_tiered(m, tier, "/")[0] for m in s] for s in atk_raw]
        pa, _ = suite.predict(atk_n, 95)
        entry = {dn: round(float(pa[dn].mean()), 4) for dn in ("XuPCA", "IsolationForest", "LogCluster", "DeepLog", "LogAnomaly")}
        if tier == "strict":
            atk_d = np.array([float(np.mean([structural_delta_score(m, mn) for m, mn in zip(sr, sn)])) for sr, sn in zip(atk_raw, atk_n)])
            entry["DeepLog_plus_delta"] = round(float(((pa["DeepLog"] == 1) | (atk_d > d_thr)).mean()), 4)
            entry["LogAnomaly_plus_delta"] = round(float(((pa["LogAnomaly"] == 1) | (atk_d > d_thr)).mean()), 4)
        per_kind[ck] = entry
    sl_bgl[tier] = {
        "mean": {k: round(float(np.mean([per_kind[ck][k] for ck in KINDS])), 4) for k in per_kind[KINDS[0]]},
        "per_kind": per_kind,
    }
    print(f"BGL Signal-Loss tier={tier:6s}:", sl_bgl[tier]["mean"], flush=True)

# 2b. Sysmon Signal Loss (pure obfuscation-only: inject encoding/path/unicode/caret_quote into clean benign test strings)
rng = random.Random(101); idx = list(range(len(neg))); rng.shuffle(idx)
ntr = int(0.50 * len(neg)); nva = int(0.15 * len(neg))
tr_rec = [neg[i] for i in idx[:ntr]]; va_rec = [neg[i] for i in idx[ntr:ntr+nva]]; te_rec = [neg[i] for i in idx[ntr+nva:]]
sl_sys = {}
for tier in ("raw", "light", "medium", "strict"):
    tr_t = [normalize_tiered(sysmon_to_text(x), tier, "\\")[0] for x in tr_rec]
    va_t = [normalize_tiered(sysmon_to_text(x), tier, "\\")[0] for x in va_rec]
    suite = EventADSuite(tr_t, va_t, seed=101, run_neural=True)
    if tier == "strict":
        va_d = [structural_delta_score(sysmon_to_text(x), normalize_tiered(sysmon_to_text(x), "strict", "\\")[0]) for x in va_rec]
        d_thr = float(np.percentile(va_d, 95))
    per_kind = {}
    for ck in KINDS:
        atk_raw = [obfuscation_only_text(sysmon_to_text(x), ck, "sysmon") for x in te_rec]
        atk_n = [normalize_tiered(t, tier, "\\")[0] for t in atk_raw]
        pa, _ = suite.predict(atk_n, 95)
        entry = {dn: round(float(pa[dn].mean()), 4) for dn in ("XuPCA", "IsolationForest", "LogCluster", "DeepLog", "LogAnomaly")}
        if tier == "strict":
            atk_d = np.array([structural_delta_score(tr, tn) for tr, tn in zip(atk_raw, atk_n)])
            entry["XuPCA_plus_delta"] = round(float(((pa["XuPCA"] == 1) | (atk_d > d_thr)).mean()), 4)
            entry["DeepLog_plus_delta"] = round(float(((pa["DeepLog"] == 1) | (atk_d > d_thr)).mean()), 4)
        per_kind[ck] = entry
    sl_sys[tier] = {
        "mean": {k: round(float(np.mean([per_kind[ck][k] for ck in KINDS])), 4) for k in per_kind[KINDS[0]]},
        "per_kind": per_kind,
    }
    print(f"Sysmon Signal-Loss tier={tier:6s}:", sl_sys[tier]["mean"], flush=True)

S["task_c_tiers"]["signal_loss_bgl"] = sl_bgl
S["task_c_tiers"]["signal_loss_sysmon_detail"] = sl_sys
S_PATH.write_text(json.dumps(S, indent=2))
print("PATCH DONE!", flush=True)
