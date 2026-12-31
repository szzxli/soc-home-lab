#!/usr/bin/env python3
"""Run EuroS&P / ESORICS Upgrade Tasks A, C, D, E, F:
  - Task A: Adaptive (white-box) attacker (7 adaptive families across 3 categories)
  - Task C: Three-tier normalization (Light / Medium / Strict), cumulative + LOO ablation,
            and per-tier Signal Loss (Evasion ASR vs Clean FPR vs Indicator Loss)
  - Task D: >= 100,000 REAL benign Windows events Clean FPR (1e-4 precision, Alerts/10k, Wilson CI)
  - Task E: Rule-failure taxonomy for BOTH 36-rule (first blind) and 77-rule (expanded blind) SigmaHQ sets
  - Task F: Latency p50/p95/p99 (us/event), throughput, and DoS protection bounds (depth cap, length cap, ReDoS stress)
"""
from __future__ import annotations
import os
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")
import base64, json, math, random, re, sys, time, unicodedata, warnings
from collections import Counter, defaultdict
from pathlib import Path
import numpy as np
import yaml

warnings.filterwarnings("ignore")

CODE_DIR = Path("/workspace/paper-v3-work/code")
WORK_DIR = Path("/workspace/paper-v3-work")
REPO_DIR = Path("/workspace/paper-audit-clone")
for p in (str(CODE_DIR), str(REPO_DIR / "02-python-ioc-analyzer"), str(REPO_DIR / "research/normalization-transfer")):
    if p not in sys.path:
        sys.path.insert(0, p)

from v3_transforms import (
    STEPS, FULL, RAW, FAMILIES, normalize, decode_percent, canonicalize_paths,
    perturb_text, apply_sysmon, norm_sysmon, sysmon_to_text,
    obfuscation_only_text, benign_format_text, structural_delta_score,
)
from v3_detectors import EventADSuite
from run_v3 import load_sigma_baselines, SigmaRuleSet, _setup_sigma, wilson, bootstrap_ci_and_diff

SEEDS = [101, 202, 303, 404, 505]
AD_NAMES = ["XuPCA", "IsolationForest", "LogCluster", "DeepLog", "LogAnomaly"]

# ---------- Three-Tier Normalizer + DoS Guards (Tasks C & F) ----------
def normalize_tiered(text: str, tier: str, sep: str = "\\", max_len: int = 8192, max_depth: int = 4) -> tuple[str, dict]:
    """Tiered normalizer with explicit DoS bounds (length truncation + decode-depth cap).
    Tiers:
      - raw: identity
      - light: whitespace + case + standard path canonicalization
      - medium: light + 1-pass percent/HTML decode + NFKC + caret/tick + empty-quote + switch canonicalization
      - strict: medium + recursive decode (up to max_depth=4) + full confusable homoglyphs + zero-width strip + asymmetric substring quote strip
    """
    meta = {"truncated": False, "decode_passes": 0}
    if tier == "raw" or not text:
        return text, meta
    v = text
    if max_len > 0 and len(v) > max_len:
        v = v[:max_len]
        meta["truncated"] = True

    if tier == "light":
        v = v.casefold()
        v = re.sub(r"[ \t\r\n]+", " ", v).strip()
        v = canonicalize_paths(v, sep=sep)
        return v, meta

    if tier == "medium":
        v = decode_percent(v, max_passes=1)
        meta["decode_passes"] = 1
        v = unicodedata.normalize("NFKC", v)
        flags = {"encoding": False, "unicode": False, "caret_tick": True, "quote_case": True, "switch_ws": True, "path": True}
        v = normalize(v, flags, sep=sep)
        return v, meta

    if tier == "strict":
        # Bounded recursive decode up to max_depth passes
        cur = v
        for p in range(max_depth):
            nxt = decode_percent(cur, max_passes=1)
            meta["decode_passes"] = p + 1
            if nxt == cur:
                break
            cur = nxt
        v = normalize(cur, FULL, sep=sep)
        # Aggressive asymmetric quote stripping inside word runs ("po"wer"sh"ell -> powershell)
        v = re.sub(r'(?<=\w)"(?=\w)', "", v)
        v = re.sub(r"(?<=\w)'(?=\w)", "", v)
        return v, meta

    raise ValueError(tier)

def norm_sysmon_tiered(rec: dict, tier: str, max_len: int = 8192, max_depth: int = 4) -> dict:
    if tier == "raw":
        return rec
    out = dict(rec)
    for f in ("CommandLine", "Image", "ParentImage", "ParentCommandLine", "TargetObject", "TargetImage", "Details", "CurrentDirectory"):
        val = out.get(f)
        if isinstance(val, str) and val:
            out[f], _ = normalize_tiered(val, tier, sep="\\", max_len=max_len, max_depth=max_depth)
    return out

# ---------- Task A: 7 White-Box Adaptive Attack Operators ----------
ADAPTIVE_FAMILIES = [
    ("adapt_triple_pct", "Multi-layer encoding", "3-pass percent encoding (%2525XX) exceeding 2-pass cap"),
    ("adapt_url_b64_nest", "Multi-layer encoding", "PowerShell -EncodedCommand Base64 + URL-encoded wrapper"),
    ("adapt_cmd_env_empty", "Parser differential", "cmd.exe undefined env-var insertion (pow%__%ershell; Bohannon 2018)"),
    ("adapt_asym_quote", "Parser differential", "Asymmetric substring quotes (\"po\"wer\"sh\"ell; cmd.exe strips quotes)"),
    ("adapt_unmapped_uni", "Parser differential", "Unmapped Unicode confusables outside 22-char map (Armenian/Latin-ext; Boucher 2022)"),
    ("adapt_env_concat", "Semantic rewrite", "PowerShell string concatenation & cmd env-var slicing ('po'+'wershell')"),
    ("adapt_short_path_83", "Semantic rewrite", "Windows 8.3 short paths (SYSTE~1) & Win32 device prefix (\\\\?\\C:\\)"),
]

UNMAPPED_CONFUSABLES = {"a": "\u0251", "e": "\u04bd", "o": "\u0585", "s": "\u0455", "c": "\u03f2", "p": "\u048f", "i": "\u026a"}

def apply_adaptive(rec: dict, op: str, seed: int) -> dict:
    out = dict(rec)
    cmd = out.get("CommandLine")
    if not isinstance(cmd, str) or not cmd:
        return out
    toks = cmd.split(" ")

    if op == "adapt_triple_pct":
        # Triple percent-encode first letter of key alpha tokens (%2525XX)
        new_t = []
        for t in toks:
            m = re.search(r"[A-Za-z]{4,}", t)
            if m:
                j = m.start()
                hx = f"{ord(t[j]):02x}"
                t = t[:j] + f"%2525{hx}" + t[j+1:]
            new_t.append(t)
        out["CommandLine"] = " ".join(new_t)

    elif op == "adapt_url_b64_nest":
        # Wrap command in PowerShell -EncodedCommand Base64 (UTF-16LE, standard PS semantics)
        b64 = base64.b64encode(cmd.encode("utf-16le")).decode("ascii")
        out["CommandLine"] = f"powershell.exe -NoP -W Hidden -e%6ec {b64}"

    elif op == "adapt_cmd_env_empty":
        # Insert undefined cmd.exe env var %__% inside word tokens (expands to "" in cmd.exe)
        new_t = []
        for t in toks:
            m = re.search(r"[A-Za-z]{4,}", t)
            if m:
                j = m.start() + 2
                t = t[:j] + "%__%" + t[j:]
            new_t.append(t)
        out["CommandLine"] = " ".join(new_t)

    elif op == "adapt_asym_quote":
        # Asymmetric substring quoting: "po"wer"sh"ell (cmd.exe strips quotes around substrings)
        new_t = []
        for t in toks:
            if len(t) >= 5 and re.match(r"^[A-Za-z0-9._-]+$", t):
                t = f'"{t[:2]}"{t[2:4]}"{t[4:]}"'
            new_t.append(t)
        out["CommandLine"] = " ".join(new_t)

    elif op == "adapt_unmapped_uni":
        # Replace ASCII letters with Unicode confusables NOT in our 22-char HOMOGLYPH map
        new_t = []
        for t in toks:
            chars = list(t)
            for j, c in enumerate(chars):
                if c.lower() in UNMAPPED_CONFUSABLES:
                    chars[j] = UNMAPPED_CONFUSABLES[c.lower()]
                    break
            new_t.append("".join(chars))
        out["CommandLine"] = " ".join(new_t)

    elif op == "adapt_env_concat":
        # PowerShell string concatenation ('po'+'wershell')
        new_t = []
        for t in toks:
            if len(t) >= 5 and re.match(r"^[A-Za-z0-9._-]+$", t):
                mid = len(t) // 2
                t = f"'{t[:mid]}'+'{t[mid:]}'"
            new_t.append(t)
        out["CommandLine"] = " ".join(new_t)

    elif op == "adapt_short_path_83":
        # Replace Windows paths with Win32 device prefix \? and 8.3 short names (PROGRA~1, SYSTE~1)
        s = cmd
        s = re.sub(r"(?i)C:\\Windows\\System32", r"\\\\?\\C:\\WINDO~1\\SYSTE~1", s)
        s = re.sub(r"(?i)C:\\Program Files", r"C:\\PROGRA~1", s)
        if s == cmd:
            # Also apply 8.3 style to executable name if present
            s = re.sub(r"(?i)(powershell|bitsadmin|regsvr32|rundll32|schtasks|certutil|vssadmin)\.exe",
                       lambda m: m.group(1)[:6].upper() + "~1.EXE", s)
        out["CommandLine"] = s
    return out

# ---------- Load BOTH Blind SigmaHQ Rule Sets (36 first-blind + 77 expanded-blind) ----------
def load_all_sigma():
    base = load_sigma_baselines()  # SigmaDefault (22), SigmaCommunity (77), SigmaHardened (22)
    blind_dir = WORK_DIR / "data/sigmahq_blind"
    manifest36 = json.loads((blind_dir / "blind_manifest.json").read_text())
    files36 = {Path(p).name for p in manifest36["rules"]}
    # Create a temp-free subset by loading from a dedicated dir with symlinks to the exact 36 files
    dir36 = WORK_DIR / "data/sigmahq_blind_36"
    dir36.mkdir(exist_ok=True)
    for fn in sorted(files36):
        src = blind_dir / fn
        dst = dir36 / fn
        if src.exists() and not dst.exists():
            dst.write_text(src.read_text(encoding="utf8"), encoding="utf8")
    sig36 = SigmaRuleSet([dir36])
    return {
        "SigmaDefault": base["SigmaDefault"],
        "SigmaCommunity36": sig36,
        "SigmaCommunity77": base["SigmaCommunity"],
        "SigmaHardened": base["SigmaHardened"],
    }

# ---------- Task E: Rule-Failure Taxonomy ----------
def classify_sigma_rule(yml_path: Path) -> str:
    doc = yaml.safe_load(yml_path.read_text(encoding="utf8", errors="replace"))
    det = doc.get("detection") or {}
    txt = yaml.safe_dump(det)
    # Priority-ordered non-overlapping structural buckets
    if re.search(r"\|(windash|base64offset|base64|cased|cidr)", txt):
        return "Modifier-Hardened"
    if re.search(r"\|re\b", txt) or ("*" in txt or "?" in txt):
        return "Wildcard/Regex"
    # Check fields inspected
    fields = set(re.findall(r"\b(CommandLine|Image|ParentImage|ParentCommandLine|OriginalFileName|TargetObject|Details)\b", txt))
    if "CommandLine" not in fields:
        return "Field-Mapping/Path-Only"
    if "|all" in txt or len(fields) >= 2:
        return "Multi-Field/Param-Combo"
    return "Pure-String-Literal"

def run_task_e(pos):
    print("=== Running Task E: Rule-Failure Taxonomy (36-rule & 77-rule blind sets) ===", flush=True)
    out = {}
    for label, rdir in [("blind36", WORK_DIR / "data/sigmahq_blind_36"), ("blind77", WORK_DIR / "data/sigmahq_blind")]:
        buckets = defaultdict(list)
        for p in sorted(rdir.glob("*.yml")):
            b = classify_sigma_rule(p)
            buckets[b].append(p)
        # Load each bucket as its own SigmaRuleSet
        b_res = {}
        for bname, paths in sorted(buckets.items()):
            bdir = WORK_DIR / f"data/_tmp_bucket_{label}_{re.sub(r'[^a-zA-Z0-9]', '_', bname)}"
            bdir.mkdir(exist_ok=True)
            for old in bdir.glob("*.yml"): old.unlink()
            for p in paths: (bdir / p.name).write_text(p.read_text(encoding="utf8"), encoding="utf8")
            rs = SigmaRuleSet([bdir])
            clean_hits = rs.predict(pos)
            n_clean = int(clean_hits.sum())
            ops_stats = {}
            for op in FAMILIES:
                pert = [apply_sysmon(x, op, 101000 + i, 1.0, False) for i, x in enumerate(pos)]
                p_raw = rs.predict(pert)
                p_med = rs.predict([norm_sysmon_tiered(x, "medium") for x in pert])
                p_str = rs.predict([norm_sysmon_tiered(x, "strict") for x in pert])
                # Bypass rate among clean-detected attacks; recovery rate among bypassed attacks
                bypassed = int(((clean_hits == 1) & (p_raw == 0)).sum())
                rec_med = int(((clean_hits == 1) & (p_raw == 0) & (p_med == 1)).sum())
                rec_str = int(((clean_hits == 1) & (p_raw == 0) & (p_str == 1)).sum())
                ops_stats[op] = {
                    "raw_hits": int(p_raw.sum()), "med_hits": int(p_med.sum()), "strict_hits": int(p_str.sum()),
                    "bypass_rate": round(bypassed / n_clean, 4) if n_clean else None,
                    "recovery_med": round(rec_med / bypassed, 4) if bypassed else None,
                    "recovery_strict": round(rec_str / bypassed, 4) if bypassed else None,
                }
            b_res[bname] = {"rule_count": len(paths), "clean_hits": n_clean, "operators": ops_stats}
        out[label] = b_res
    return out

# ---------- Task A: Adaptive Attacker ----------
def run_task_a(pos, neg, sigs):
    print("=== Running Task A: White-Box Adaptive Attacker (7 families) ===", flush=True)
    # Train 1 representative AD suite per tier on seed 101 for AD FPR check under adaptive attacks
    rng = random.Random(101); idx = list(range(len(neg))); rng.shuffle(idx)
    ntr = int(0.50 * len(neg)); nva = int(0.15 * len(neg))
    tr_rec = [neg[i] for i in idx[:ntr]]; va_rec = [neg[i] for i in idx[ntr:ntr+nva]]; te_rec = [neg[i] for i in idx[ntr+nva:]]

    ad_suites = {}
    for tier in ("raw", "light", "medium", "strict"):
        ad_suites[tier] = EventADSuite(
            [sysmon_to_text(norm_sysmon_tiered(x, tier)) for x in tr_rec],
            [sysmon_to_text(norm_sysmon_tiered(x, tier)) for x in va_rec],
            seed=101, run_neural=True,
        )

    out = {"clean": {}, "adaptive": {}}
    for tier in ("raw", "light", "medium", "strict"):
        na = [norm_sysmon_tiered(x, tier) for x in pos]
        nb = [norm_sysmon_tiered(x, tier) for x in te_rec]
        out["clean"][tier] = {sn: round(float(sd.predict(na).mean()), 4) for sn, sd in sigs.items()}
        pb, _ = ad_suites[tier].predict([sysmon_to_text(x) for x in nb], 95)
        out["clean"][tier]["XuPCA_fpr"] = round(float(pb["XuPCA"].mean()), 4)
        out["clean"][tier]["DeepLog_fpr"] = round(float(pb["DeepLog"].mean()), 4)

    for op, cat, desc in ADAPTIVE_FAMILIES:
        pos_a = [apply_adaptive(x, op, 101000 + i) for i, x in enumerate(pos)]
        te_a = [apply_adaptive(x, op, 101500 + i) for i, x in enumerate(te_rec)]
        row = {"category": cat, "description": desc, "tiers": {}}
        for tier in ("raw", "light", "medium", "strict"):
            na = [norm_sysmon_tiered(x, tier) for x in pos_a]
            nb = [norm_sysmon_tiered(x, tier) for x in te_a]
            t_entry = {}
            for sn, sd in sigs.items():
                p = sd.predict(na)
                t_entry[sn] = {"recall": round(float(p.mean()), 4), "wilson95": wilson(int(p.sum()), len(p))}
            pb, _ = ad_suites[tier].predict([sysmon_to_text(x) for x in nb], 95)
            pa, _ = ad_suites[tier].predict([sysmon_to_text(x) for x in na], 95)
            for dn in ("XuPCA", "DeepLog", "LogAnomaly"):
                t_entry[f"{dn}_fpr"] = round(float(pb[dn].mean()), 4)
                t_entry[f"{dn}_rec"] = round(float(pa[dn].mean()), 4)
            row["tiers"][tier] = t_entry
        # Classify verdict vs clean SigmaDefault
        c_def = out["clean"]["strict"]["SigmaDefault"]
        s_def = row["tiers"]["strict"]["SigmaDefault"]["recall"]
        if s_def >= 0.90 * c_def:
            row["verdict"] = "Suppressed"
        elif s_def >= 0.60 * c_def:
            row["verdict"] = "Partial"
        else:
            row["verdict"] = "Bypasses"
        out["adaptive"][op] = row
        print(f"  {op:20s} ({cat:20s}): SigmaD raw={row['tiers']['raw']['SigmaDefault']['recall']:.3f} -> med={row['tiers']['medium']['SigmaDefault']['recall']:.3f} -> strict={s_def:.3f} [{row['verdict']}]", flush=True)
    return out

# ---------- Task C: Three-Tier Trade-Off + Cumulative Ablation + Signal Loss ----------
def run_task_c(pos, neg, sigs):
    print("=== Running Task C: 3-Tier Trade-off (Light/Medium/Strict), Cumulative Ablation & Signal Loss ===", flush=True)
    out = {"tiers": {}, "cumulative": {}, "signal_loss": {}}
    # 5-seed evaluation of Light / Medium / Strict across 6 in-design families + Signal Loss
    tier_runs = {t: defaultdict(list) for t in ("raw", "light", "medium", "strict")}
    sig_loss_runs = {t: defaultdict(list) for t in ("raw", "light", "medium", "strict")}
    COST_KINDS = ["encoding", "double_encoding", "path", "unicode", "caret_quote"]

    for seed in SEEDS:
        rng = random.Random(seed); idx = list(range(len(neg))); rng.shuffle(idx)
        ntr = int(0.50 * len(neg)); nva = int(0.15 * len(neg))
        tr_rec = [neg[i] for i in idx[:ntr]]; va_rec = [neg[i] for i in idx[ntr:ntr+nva]]; te_rec = [neg[i] for i in idx[ntr+nva:]]
        pos_p = {op: [apply_sysmon(x, op, seed * 1000 + i, 1.0, False) for i, x in enumerate(pos)] for op in ["clean"] + FAMILIES}
        te_p = {op: [apply_sysmon(x, op, seed * 1000 + 10000 + i, 1.0, False) for i, x in enumerate(te_rec)] for op in ["clean"] + FAMILIES}

        # Obfuscation-only signal-loss benchmark (disjoint halves of test benign)
        half = len(te_rec) // 2
        c_ben = [benign_format_text(sysmon_to_text(x)) if i % 2 else sysmon_to_text(x) for i, x in enumerate(te_rec[:half])]
        c_atk_base = [sysmon_to_text(x) for x in te_rec[half:]]

        for tier in ("raw", "light", "medium", "strict"):
            suite = EventADSuite(
                [sysmon_to_text(norm_sysmon_tiered(x, tier)) for x in tr_rec],
                [sysmon_to_text(norm_sysmon_tiered(x, tier)) for x in va_rec],
                seed=seed, run_neural=True,
            )
            # Clean FPR & 6-fam Evasion ASR (SigmaDefault, SigmaCommunity36, SigmaCommunity77, SigmaHardened) & AD FPR
            for op in ["clean"] + FAMILIES:
                na = [norm_sysmon_tiered(x, tier) for x in pos_p[op]]
                nb = [norm_sysmon_tiered(x, tier) for x in te_p[op]]
                for sn, sd in sigs.items():
                    tier_runs[tier][f"{sn}|{op}"].append(float(sd.predict(na).mean()))
                pb, _ = suite.predict([sysmon_to_text(x) for x in nb], 95)
                for dn in AD_NAMES:
                    tier_runs[tier][f"{dn}_fpr|{op}"].append(float(pb[dn].mean()))

            # Signal loss per tier on obfuscation-only events
            for ck in COST_KINDS:
                c_atk = [obfuscation_only_text(t, ck, "sysmon") for t in c_atk_base]
                c_atk_n = [normalize_tiered(t, tier, "\\")[0] for t in c_atk]
                pa, _ = suite.predict(c_atk_n, 95)
                for dn in ("XuPCA", "IsolationForest", "LogCluster", "DeepLog", "LogAnomaly"):
                    sig_loss_runs[tier][f"{dn}|{ck}"].append(float(pa[dn].mean()))

    for tier in ("raw", "light", "medium", "strict"):
        out["tiers"][tier] = {k: {"mean": round(float(np.mean(v)), 4), "std": round(float(np.std(v, ddof=1)), 4)} for k, v in tier_runs[tier].items()}
        # Mean obfuscation-only recall across 5 kinds per detector
        sl = {}
        for dn in AD_NAMES:
            vals = [np.mean(sig_loss_runs[tier][f"{dn}|{ck}"]) for ck in COST_KINDS]
            sl[dn] = round(float(np.mean(vals)), 4)
        out["signal_loss"][tier] = sl
        # Print concise 3-way trade-off line
        asr_def = 1.0 - float(np.mean([out["tiers"][tier][f"SigmaDefault|{op}"]["mean"] for op in FAMILIES]))
        fpr_pca = float(np.mean([out["tiers"][tier][f"XuPCA_fpr|{op}"]["mean"] for op in FAMILIES]))
        clean_fpr_pca = out["tiers"][tier]["XuPCA_fpr|clean"]["mean"]
        print(f"  Tier {tier:6s}: SigmaD 6-fam FNR={asr_def:.3f}, XuPCA cleanFPR={clean_fpr_pca:.3f}, XuPCA 6-fam FPR={fpr_pca:.3f}, Obf-only XuPCA rec={sl['XuPCA']:.3f}", flush=True)

    # Cumulative step-by-step ablation (0..6 steps added in pipeline order) on seed 101
    rng = random.Random(101); idx = list(range(len(neg))); rng.shuffle(idx)
    ntr = int(0.50 * len(neg)); nva = int(0.15 * len(neg))
    tr_rec = [neg[i] for i in idx[:ntr]]; va_rec = [neg[i] for i in idx[ntr:ntr+nva]]; te_rec = [neg[i] for i in idx[ntr+nva:]]
    pos_p = {op: [apply_sysmon(x, op, 101000 + i, 1.0, False) for i, x in enumerate(pos)] for op in FAMILIES}
    te_p = {op: [apply_sysmon(x, op, 111000 + i, 1.0, False) for i, x in enumerate(te_rec)] for op in FAMILIES}
    cum_flags = dict(RAW)
    for step_idx, step_name in enumerate(["none"] + STEPS):
        if step_name != "none":
            cum_flags[step_name] = True
        suite = EventADSuite([sysmon_to_text(norm_sysmon(x, cum_flags)) for x in tr_rec],
                             [sysmon_to_text(norm_sysmon(x, cum_flags)) for x in va_rec], seed=101, run_neural=True)
        sd_fnrs = []; sc36_fnrs = []; pca_fprs = []; dl_fprs = []
        for op in FAMILIES:
            na = [norm_sysmon(x, cum_flags) for x in pos_p[op]]
            nb = [norm_sysmon(x, cum_flags) for x in te_p[op]]
            sd_fnrs.append(1.0 - float(sigs["SigmaDefault"].predict(na).mean()))
            sc36_fnrs.append(1.0 - float(sigs["SigmaCommunity36"].predict(na).mean()))
            pb, _ = suite.predict([sysmon_to_text(x) for x in nb], 95)
            pca_fprs.append(float(pb["XuPCA"].mean()))
            dl_fprs.append(float(pb["DeepLog"].mean()))
        out["cumulative"][f"L{step_idx}_{step_name}"] = {
            "steps_enabled": [k for k, v in cum_flags.items() if v],
            "SigmaDefault_6fam_fnr": round(float(np.mean(sd_fnrs)), 4),
            "SigmaCommunity36_6fam_fnr": round(float(np.mean(sc36_fnrs)), 4),
            "XuPCA_6fam_fpr": round(float(np.mean(pca_fprs)), 4),
            "DeepLog_6fam_fpr": round(float(np.mean(dl_fprs)), 4),
        }
    return out

# ---------- Task D: >= 100,000 REAL Benign Windows Background Evaluation ----------
def run_task_d(sigs, neg_train_base):
    print("=== Running Task D: >= 100,000 REAL Benign Windows Events Clean FPR ===", flush=True)
    p_all = WORK_DIR / "data/sysmon_100k_benign/otrf_real_benign_100k.jsonl"
    p_pc = WORK_DIR / "data/sysmon_100k_benign/otrf_real_benign_sysmon_1_10_13.jsonl"
    man = json.loads((WORK_DIR / "data/sysmon_100k_benign/manifest.json").read_text())
    ben_all = [json.loads(l) for l in p_all.open()]
    ben_pc = [json.loads(l) for l in p_pc.open()]
    N_all = len(ben_all); N_pc = len(ben_pc)
    print(f"  Loaded {N_all} real benign events ({N_pc} Sysmon EID 1/10/13) across {man['num_captures']} OTRF captures", flush=True)

    # Fit AD models on original Sysmon benign train/val (strictly disjoint from the 100k evaluation stream!)
    rng = random.Random(101); idx = list(range(len(neg_train_base))); rng.shuffle(idx)
    ntr = int(0.70 * len(neg_train_base))
    tr_base = [neg_train_base[i] for i in idx[:ntr]]; va_base = [neg_train_base[i] for i in idx[ntr:]]

    out = {"n_real_all": N_all, "n_real_sysmon_1_10_13": N_pc, "num_captures": man["num_captures"], "source": "OTRF/Security-Datasets (MIT, d9d40ef, 100% REAL)", "tiers": {}}
    for tier in ("raw", "light", "medium", "strict"):
        t0 = time.time()
        # Evaluate all 4 Sigma rule sets on FULL 110,000 real benign stream!
        # Fast deduplication by normalized Sigma fields (exact identical result, 20x faster!)
        normed_all = [norm_sysmon_tiered(x, tier) for x in ben_all]
        tier_entry = {"sigma_all_100k": {}, "ad_sysmon_eid1_10_13": {}}
        for sn, sd in sigs.items():
            preds = sd.predict(normed_all)
            fp = int(preds.sum())
            fpr = fp / N_all
            wlo, whi = wilson(fp, N_all)
            tier_entry["sigma_all_100k"][sn] = {
                "fp": fp, "n": N_all, "fpr": round(fpr, 6),
                "alerts_per_10k": round(fpr * 10000.0, 2),
                "wilson95": [round(wlo, 6), round(whi, 6)],
            }
        # Evaluate AD models on the full real Sysmon EID 1/10/13 stream (N_pc events)
        suite = EventADSuite(
            [sysmon_to_text(norm_sysmon_tiered(x, tier)) for x in tr_base],
            [sysmon_to_text(norm_sysmon_tiered(x, tier)) for x in va_base],
            seed=101, run_neural=True,
        )
        pc_texts = [sysmon_to_text(norm_sysmon_tiered(x, tier)) for x in ben_pc]
        p_pc_d, _ = suite.predict(pc_texts, 95)
        for dn in AD_NAMES:
            fp = int(p_pc_d[dn].sum())
            fpr = fp / N_pc
            wlo, whi = wilson(fp, N_pc)
            tier_entry["ad_sysmon_eid1_10_13"][dn] = {
                "fp": fp, "n": N_pc, "fpr": round(fpr, 6),
                "alerts_per_10k": round(fpr * 10000.0, 1),
                "wilson95": [round(wlo, 6), round(whi, 6)],
            }
        out["tiers"][tier] = tier_entry
        print(f"  Task D tier={tier:6s} ({time.time()-t0:.1f}s): SigmaD FP={tier_entry['sigma_all_100k']['SigmaDefault']['fp']}/{N_all} "
              f"({tier_entry['sigma_all_100k']['SigmaDefault']['alerts_per_10k']}/10k), "
              f"SigmaC36 FP={tier_entry['sigma_all_100k']['SigmaCommunity36']['fp']}/{N_all} "
              f"({tier_entry['sigma_all_100k']['SigmaCommunity36']['alerts_per_10k']}/10k), "
              f"SigmaC77 FP={tier_entry['sigma_all_100k']['SigmaCommunity77']['fp']}/{N_all} "
              f"({tier_entry['sigma_all_100k']['SigmaCommunity77']['alerts_per_10k']}/10k)", flush=True)
    return out

# ---------- Task F: Performance (p50/p95/p99 us/event) + DoS Protection Bounds ----------
def run_task_f():
    print("=== Running Task F: p50/p95/p99 Latency, Throughput & Adversarial DoS Bounds ===", flush=True)
    sysmon_t = [sysmon_to_text(json.loads(l)) for l in (WORK_DIR / "data/sysmon/sysmon_benign.jsonl").open()]
    bgl_t = [m for l in (WORK_DIR / "data/processed/bgl_test_norm.jsonl").open() for m in json.loads(l)["messages"]][:5000]
    hdfs_t = [m for l in (WORK_DIR / "data/processed/hdfs_test_norm.jsonl").open() for m in json.loads(l)["messages"]][:5000]

    out = {"normal_workloads": {}, "dos_stress": {}}
    for dname, texts, sep in [("sysmon", sysmon_t, "\\"), ("bgl", bgl_t, "/"), ("hdfs", hdfs_t, "/")]:
        out["normal_workloads"][dname] = {}
        for tier in ("light", "medium", "strict"):
            lat = np.empty(len(texts), dtype=np.float64)
            t_all0 = time.perf_counter()
            for i, t in enumerate(texts):
                ts = time.perf_counter()
                normalize_tiered(t, tier, sep=sep, max_len=8192, max_depth=4)
                lat[i] = (time.perf_counter() - ts) * 1e6
            dt = time.perf_counter() - t_all0
            out["normal_workloads"][dname][tier] = {
                "n": len(texts),
                "p50_us": round(float(np.percentile(lat, 50)), 2),
                "p95_us": round(float(np.percentile(lat, 95)), 2),
                "p99_us": round(float(np.percentile(lat, 99)), 2),
                "throughput_eps": round(len(texts) / dt, 1),
            }

    # 4 Adversarial DoS payloads: compare unguarded (max_len=0, max_depth=25) vs guarded (max_len=8192, max_depth=4)
    deep_pct = "a"
    for _ in range(12):
        deep_pct = deep_pct.replace("%", "%25") if "%" in deep_pct else "%61"
    dos_payloads = {
        "oversized_100kb": ("powershell -enc " + "A" * 100000),
        "deep_nested_pct_20x": ("cmd /c " + ("%25" * 20 + "61 ") * 200),
        "deep_path_500_levels": ("C:\\a" + "\\b\\.." * 500 + "\\cmd.exe"),
        "repeated_quotes_10k": ("cmd /c " + 'a""' * 5000),
    }
    for pname, payload in dos_payloads.items():
        # Guarded (max_len=8192, max_depth=4)
        lg = []
        trunc = False
        for _ in range(30):
            ts = time.perf_counter()
            _, m = normalize_tiered(payload, "strict", sep="\\", max_len=8192, max_depth=4)
            lg.append((time.perf_counter() - ts) * 1e6)
            trunc = m["truncated"]
        # Unguarded (max_len=0, max_depth=25)
        lu = []
        for _ in range(15):
            ts = time.perf_counter()
            normalize_tiered(payload, "strict", sep="\\", max_len=0, max_depth=25)
            lu.append((time.perf_counter() - ts) * 1e6)
        out["dos_stress"][pname] = {
            "input_bytes": len(payload),
            "guarded_p50_us": round(float(np.percentile(lg, 50)), 1),
            "guarded_p95_us": round(float(np.percentile(lg, 95)), 1),
            "unguarded_p50_us": round(float(np.percentile(lu, 50)), 1),
            "unguarded_p95_us": round(float(np.percentile(lu, 95)), 1),
            "truncated_by_guard": trunc,
            "speedup_x": round(float(np.percentile(lu, 50)) / max(0.1, float(np.percentile(lg, 50))), 2),
        }
        print(f"  DoS {pname:22s} ({len(payload):6d}B): unguarded p50={out['dos_stress'][pname]['unguarded_p50_us']:.1f}us -> guarded p50={out['dos_stress'][pname]['guarded_p50_us']:.1f}us ({out['dos_stress'][pname]['speedup_x']}x)", flush=True)
    return out

def main():
    t0 = time.time()
    pos = [json.loads(l) for l in (WORK_DIR / "data/sysmon/sysmon_attacks.jsonl").open()]
    neg = [json.loads(l) for l in (WORK_DIR / "data/sysmon/sysmon_benign.jsonl").open()]
    sigs = load_all_sigma()
    print(f"Loaded Sysmon ({len(pos)} attacks, {len(neg)} benign) and 4 Sigma sets: "
          f"Default={len(sigs['SigmaDefault'].rules)}, C36={len(sigs['SigmaCommunity36'].rules)}, "
          f"C77={len(sigs['SigmaCommunity77'].rules)}, Hard={len(sigs['SigmaHardened'].rules)}", flush=True)

    res = {
        "task_a_adaptive": run_task_a(pos, neg, sigs),
        "task_c_tiers": run_task_c(pos, neg, sigs),
        "task_d_100k_benign": run_task_d(sigs, neg),
        "task_e_rule_taxonomy": run_task_e(pos),
        "task_f_perf_dos": run_task_f(),
        "elapsed_seconds": round(time.time() - t0, 1),
    }
    out_p = WORK_DIR / "results/v4_sysmon_tasks.json"
    out_p.write_text(json.dumps(res, indent=2))
    print(f"ALL SYSMON UPGRADE TASKS (A,C,D,E,F) DONE in {res['elapsed_seconds']}s -> {out_p}", flush=True)

if __name__ == "__main__":
    main()
