#!/usr/bin/env python3
import json, math, re, sys
from pathlib import Path
import numpy as np
import openpyxl
from openpyxl.styles import Font, PatternFill
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

WORK = Path("/workspace/paper-v3-work")
RES = WORK / "results"
FIG = WORK / "figures_v4"
TAB = WORK / "tables_v4"
FIG.mkdir(exist_ok=True); TAB.mkdir(exist_ok=True)

sys.path.insert(0, str(WORK / "code"))
from v3_transforms import decode_percent, normalize, FULL, FAMILIES
from run_v4_sysmon_tasks import load_all_sigma, wilson

v3 = json.loads((RES / "v3_results.json").read_text())
vs = json.loads((RES / "v4_sysmon_tasks.json").read_text())
vb = json.loads((RES / "v4_task_b_attribution.json").read_text())

# 1. Re-evaluate adapt_depth5_pct with EXACT max_depth=4 bound (no extra 2 passes inside normalize(FULL)!)
def norm_strict_exact4(text: str, sep: str = "\\") -> str:
    cur = text[:8192]
    for _ in range(4):
        nxt = decode_percent(cur, max_passes=1)
        if nxt == cur: break
        cur = nxt
    flags = dict(FULL); flags["encoding"] = False
    v = normalize(cur, flags, sep=sep)
    v = re.sub(r'(?<=\w)"(?=\w)', "", v)
    v = re.sub(r"(?<=\w)'(?=\w)", "", v)
    return v

pos = [json.loads(l) for l in (WORK / "data/sysmon/sysmon_attacks.jsonl").open()]
sigs = load_all_sigma()
def apply_depth5(rec):
    out = dict(rec); cmd = out.get("CommandLine") or ""
    if not cmd: return out
    nt = []
    for t in cmd.split(" "):
        m = re.search(r"[A-Za-z]{4,}", t)
        if m:
            j = m.start(); t = t[:j] + f"%25252525{ord(t[j]):02x}" + t[j+1:]
        nt.append(t)
    out["CommandLine"] = " ".join(nt); return out

pos_d5 = [apply_depth5(x) for x in pos]
na_d5 = []
for x in pos_d5:
    y = dict(x)
    for f in ("CommandLine","Image","ParentImage","TargetObject","TargetImage","Details"):
        if isinstance(y.get(f), str) and y[f]: y[f] = norm_strict_exact4(y[f])
    na_d5.append(y)

d5_strict = {}
for sn, sd in sigs.items():
    p = sd.predict(na_d5)
    d5_strict[sn] = {"recall": round(float(p.mean()), 4), "wilson95": wilson(int(p.sum()), len(p))}
if (RES / "v4_community_applicable.json").exists():
    _community = json.loads((RES / "v4_community_applicable.json").read_text())
    d5_strict.update(_community["adaptive"]["adapt_depth5_pct"]["strict"])
vs["task_a_adaptive"]["adaptive"]["adapt_depth5_pct"]["tiers"]["strict"] = d5_strict
vs["task_a_adaptive"]["adaptive"]["adapt_depth5_pct"]["verdict"] = "Bypasses" if d5_strict["SigmaDefault"]["recall"] < 0.60 * vs["task_a_adaptive"]["clean"]["strict"]["SigmaDefault"] else "Suppressed"
print("EXACT max_depth=4 adapt_depth5_pct strict:", {k: v["recall"] for k, v in d5_strict.items()}, vs["task_a_adaptive"]["adaptive"]["adapt_depth5_pct"]["verdict"])
(RES / "v4_sysmon_tasks.json").write_text(json.dumps(vs, indent=2))

# 2. Save unified v4_results.json
v4_all = {
    "meta": {
        "version": "v4-esorics-eurosp",
        "venue_target": "ESORICS 2027 (Springer LNCS, <=16pp main / <=20pp total; Winter Jan 8, 2027 / Spring Apr 20, 2027)",
        "locked_baselines": {
            "hdfs_blocks": 50000, "bgl_windows": 12500, "sysmon_attacks": 162, "attack_techniques": 29,
            "sigma_blind_36": 36, "sigma_blind_77": 77, "real_benign_100k": vs["task_d_100k_benign"]["n_real_all"],
            "real_benign_sysmon_1_10_13": vs["task_d_100k_benign"]["n_real_sysmon_1_10_13"],
            "seeds": [101, 202, 303, 404, 505], "threshold_split": "validation-only (test locked)",
        },
    },
    "v3_locked_main": v3,
    "task_a_adaptive": vs["task_a_adaptive"],
    "task_b_attribution": vb,
    "task_c_tiers": vs["task_c_tiers"],
    "task_d_100k_benign": vs["task_d_100k_benign"],
    "task_e_rule_taxonomy": vs["task_e_rule_taxonomy"],
    "task_f_perf_dos": vs["task_f_perf_dos"],
}
(RES / "v4_results.json").write_text(json.dumps(v4_all, indent=2))

# 3. Build comprehensive CSV + multi-sheet Excel (v4_summary.csv, v4_summary.xlsx)
rows_csv = []
# Sheet A: Adaptive Attacker
wb = openpyxl.Workbook()
wsA = wb.active; wsA.title = "TaskA_Adaptive"
hdrA = ["Operator", "Category", "DataSource", "SigD_Raw", "SigD_Med", "SigD_Strict", "SigC36_Raw", "SigC36_Strict", "SigC77_Raw", "SigC77_Strict", "SigHard_Raw", "SigHard_Strict", "Verdict"]
wsA.append(hdrA)
for op, info in vs["task_a_adaptive"]["adaptive"].items():
    t = info["tiers"]
    r = [op, info["category"], "Real Sysmon attacks + synthetic adaptive op",
         t["raw"]["SigmaDefault"]["recall"], t["medium"]["SigmaDefault"]["recall"], t["strict"]["SigmaDefault"]["recall"],
         t["raw"]["SigmaCommunity36"]["recall"], t["strict"]["SigmaCommunity36"]["recall"],
         t["raw"]["SigmaCommunity77"]["recall"], t["strict"]["SigmaCommunity77"]["recall"],
         t["raw"]["SigmaHardened"]["recall"], t["strict"]["SigmaHardened"]["recall"], info["verdict"]]
    wsA.append(r)
    rows_csv.append({"task": "A_adaptive", "item": op, "source": "real+synth_op", "metric": "SigmaDefault_strict_rec", "value": t["strict"]["SigmaDefault"]["recall"], "note": info["verdict"]})

# Sheet B: Parser vs Model Attribution + Retrain Contrast
wsB = wb.create_sheet("TaskB_ParserRetrain")
wsB.append(["Dataset", "Operator", "DataSource", "NewTpl_Raw_2k", "NewTpl_Norm_2k", "OOV_Raw", "OOV_InferOnly", "OOV_RetrainNorm", "DeepLog_RawFPR", "DeepLog_InferOnlyFPR", "DeepLog_RetrainFPR", "LogAnom_RawFPR", "LogAnom_InferOnlyFPR", "LogAnom_RetrainFPR", "XuPCA_RawFPR", "XuPCA_InferOnlyFPR", "XuPCA_RetrainFPR"])
for dom in ("hdfs", "bgl"):
    src = "Real Loghub HDFS 50k + synth op" if dom == "hdfs" else "Real Loghub BGL 12.5k + synth op"
    for op, pd in vb[dom]["parser_dynamics"].items():
        rv = vb[dom]["retrain_vs_infer_only"][op]
        wsB.append([dom.upper(), op, src, pd["new_templates_raw_2k"], pd["new_templates_norm_2k"],
                    pd["oov_raw"], pd["oov_infer_only"], pd["oov_retrain_norm"],
                    rv["DeepLog"]["raw_fpr"], rv["DeepLog"]["infer_only_fpr"], rv["DeepLog"]["retrain_norm_fpr"],
                    rv["LogAnomaly"]["raw_fpr"], rv["LogAnomaly"]["infer_only_fpr"], rv["LogAnomaly"]["retrain_norm_fpr"],
                    rv["XuPCA"]["raw_fpr"], rv["XuPCA"]["infer_only_fpr"], rv["XuPCA"]["retrain_norm_fpr"]])
        rows_csv.append({"task": "B_retrain", "item": f"{dom}_{op}", "source": src, "metric": "DeepLog_infOnly_vs_retrain_FPR", "value": rv["DeepLog"]["infer_only_fpr"], "note": f"retrain={rv['DeepLog']['retrain_norm_fpr']}"})

# Sheet C: 3-Tier Trade-off + Signal Loss + Cumulative Ablation
wsC = wb.create_sheet("TaskC_TiersSignalLoss")
wsC.append(["Tier", "SigD_6fam_FNR", "SigC36_6fam_FNR", "SigC77_6fam_FNR", "XuPCA_CleanFPR", "XuPCA_6fam_FPR", "DeepLog_6fam_FPR", "Sysmon_ObfOnly_XuPCA_Rec", "Sysmon_ObfOnly_IF_Rec", "Sysmon_ObfOnly_LogCluster_Rec", "Sysmon_ObfOnly_LogAnom_Rec"])
for tier in ("raw", "light", "medium", "strict"):
    td = vs["task_c_tiers"]["tiers"][tier]
    sl = vs["task_c_tiers"]["signal_loss_sysmon_detail"][tier]["mean"]
    sd_fnr = round(1.0 - float(np.mean([td[f"SigmaDefault|{op}"]["mean"] for op in FAMILIES])), 4)
    c36_fnr = round(1.0 - float(np.mean([td[f"SigmaCommunity36|{op}"]["mean"] for op in FAMILIES])), 4)
    c77_fnr = round(1.0 - float(np.mean([td[f"SigmaCommunity77|{op}"]["mean"] for op in FAMILIES])), 4)
    pca_cfpr = td["XuPCA_fpr|clean"]["mean"]
    pca_pfpr = round(float(np.mean([td[f"XuPCA_fpr|{op}"]["mean"] for op in FAMILIES])), 4)
    dl_pfpr = round(float(np.mean([td[f"DeepLog_fpr|{op}"]["mean"] for op in FAMILIES])), 4)
    wsC.append([tier, sd_fnr, c36_fnr, c77_fnr, pca_cfpr, pca_pfpr, dl_pfpr, sl["XuPCA"], sl["IsolationForest"], sl["LogCluster"], sl["LogAnomaly"]])
    rows_csv.append({"task": "C_tiers", "item": tier, "source": "real_sysmon+synth_op", "metric": "SigD_FNR|XuPCA_6famFPR|ObfRec", "value": sd_fnr, "note": f"fpr={pca_pfpr},obf={sl['XuPCA']}"})

# Sheet D: 110k REAL Benign Windows Background
wsD = wb.create_sheet("TaskD_110kRealBenign")
wsD.append(["Tier", "Detector", "Stream", "DataSource", "FP", "N", "CleanFPR", "Alerts_per_10k", "Wilson95_Lo", "Wilson95_Hi"])
for tier in ("raw", "light", "medium", "strict"):
    for sn, d in vs["task_d_100k_benign"]["tiers"][tier]["sigma_all_100k"].items():
        wsD.append([tier, sn, "All Windows Events", "100% REAL OTRF (14 captures)", d["fp"], d["n"], d["fpr"], d["alerts_per_10k"], d["wilson95"][0], d["wilson95"][1]])
    for dn, d in vs["task_d_100k_benign"]["tiers"][tier]["ad_sysmon_eid1_10_13"].items():
        wsD.append([tier, dn, "Sysmon EID 1/10/13", "100% REAL OTRF (14 captures)", d["fp"], d["n"], d["fpr"], d["alerts_per_10k"], d["wilson95"][0], d["wilson95"][1]])

# Sheet E: Rule Taxonomy (36-rule & 77-rule)
wsE = wb.create_sheet("TaskE_RuleTaxonomy")
wsE.append(["RuleSet", "Bucket", "RuleCount", "CleanHits", "MeanBypassRate_6fam", "MeanRecoveryRate_Strict"])
for rs_name in ("blind36", "blind77"):
    for bname, info in vs["task_e_rule_taxonomy"][rs_name].items():
        bps = [o["bypass_rate"] for o in info["operators"].values() if o["bypass_rate"] is not None]
        recs = [o["recovery_strict"] for o in info["operators"].values() if o["recovery_strict"] is not None]
        mbp = round(float(np.mean(bps)), 4) if bps else None
        mrec = round(float(np.mean(recs)), 4) if recs else None
        wsE.append([rs_name, bname, info["rule_count"], info["clean_hits"], mbp, mrec])

# Sheet F: Performance & DoS Bounds
wsF = wb.create_sheet("TaskF_PerfDoS")
wsF.append(["Workload", "Tier_or_Guard", "N_or_Bytes", "p50_us", "p95_us", "p99_us", "Throughput_eps_or_Speedup"])
for wl, tiers in vs["task_f_perf_dos"]["normal_workloads"].items():
    for t, d in tiers.items():
        wsF.append([wl, t, d["n"], d["p50_us"], d["p95_us"], d["p99_us"], d["throughput_eps"]])
for pn, d in vs["task_f_perf_dos"]["dos_stress"].items():
    wsF.append([f"DoS:{pn}", "guarded(8KB,d=4)", d["input_bytes"], d["guarded_p50_us"], d["guarded_p95_us"], "", f"{d['speedup_x']}x vs unguarded ({d['unguarded_p50_us']}us)"])

wb.save(RES / "v4_summary.xlsx")
import csv
with (RES / "v4_summary.csv").open("w", newline="", encoding="utf8") as f:
    w = csv.DictWriter(f, fieldnames=["task", "item", "source", "metric", "value", "note"])
    w.writeheader(); w.writerows(rows_csv)

# 4. Generate 4 crisp vector PDF/PNG figures for the ESORICS 2027 LNCS paper!
plt.rcParams.update({"font.size": 9, "axes.spines.top": False, "axes.spines.right": False, "figure.dpi": 200})

# Fig 1: 3-Tier Trade-Off Curve (Evasion ASR/FNR vs AD Perturbed FPR vs Obfuscation-Only Signal Loss)
tiers = ["raw", "light", "medium", "strict"]
tlabels = ["Raw", "Light", "Medium", "Strict"]
x = np.arange(len(tiers))
sigd_fnr = [1.0 - float(np.mean([vs["task_c_tiers"]["tiers"][t][f"SigmaDefault|{op}"]["mean"] for op in FAMILIES])) for t in tiers]
pca_fpr = [float(np.mean([vs["task_c_tiers"]["tiers"][t][f"XuPCA_fpr|{op}"]["mean"] for op in FAMILIES])) for t in tiers]
obf_rec = [vs["task_c_tiers"]["signal_loss_sysmon_detail"][t]["mean"]["XuPCA"] for t in tiers]
dl_fpr = [float(np.mean([vs["task_c_tiers"]["tiers"][t][f"DeepLog_fpr|{op}"]["mean"] for op in FAMILIES])) for t in tiers]

fig, ax1 = plt.subplots(figsize=(6.2, 3.0))
ax1.plot(x, [v*100 for v in sigd_fnr], "o-", color="#c0392b", lw=2, label="SigmaDefault 6-fam FNR (%) [lower better]")
ax1.plot(x, [v*100 for v in obf_rec], "s--", color="#2980b9", lw=2, label="Obfuscation-only XuPCA Recall (%) [signal preserved]")
ax1.set_ylabel("Sigma FNR / Obf.-only Recall (%)")
ax1.set_xticks(x); ax1.set_xticklabels(tlabels)
ax1.set_ylim(0, 90); ax1.grid(axis="y", alpha=0.3)
ax2 = ax1.twinx()
ax2.spines["top"].set_visible(False)
ax2.plot(x, [v*100 for v in pca_fpr], "^-", color="#27ae60", lw=2, label="XuPCA 6-fam FPR (%) [right axis]")
ax2.plot(x, [v*100 for v in dl_fpr], "d:", color="#8e44ad", lw=1.8, label="DeepLog 6-fam FPR (%) [right axis]")
ax2.set_ylabel("Perturbed AD FPR (%)")
ax2.set_ylim(0, 15)
h1, l1 = ax1.get_legend_handles_labels(); h2, l2 = ax2.get_legend_handles_labels()
ax1.legend(h1+h2, l1+l2, loc="upper center", bbox_to_anchor=(0.5, 1.24), ncol=2, frameon=False, fontsize=7.5)
plt.tight_layout()
fig.savefig(FIG / "fig_v4_tier_tradeoff.pdf", bbox_inches="tight")
fig.savefig(FIG / "fig_v4_tier_tradeoff.png", bbox_inches="tight")
plt.close(fig)

# Fig 2: Parser vs. Model Attribution — Inference-Only vs. Retrain-with-Normalization (HDFS 50k & BGL 12.5k)
fig, axes = plt.subplots(1, 2, figsize=(6.4, 2.8), sharey=True, gridspec_kw={"wspace": 0.12})
ops_b = ["clean", "caret_tick", "quote_case", "encoding", "unicode", "heldout_concat"]
olabels = ["Clean", "Caret", "Quote", "Enc.", "Uni.", "Heldout"]
xb = np.arange(len(ops_b)); w = 0.26
for ax, dom, title in [(axes[0], "hdfs", "HDFS (50,000 blocks)"), (axes[1], "bgl", "BGL (12,500 windows)")]:
    r_fpr = [vb[dom]["retrain_vs_infer_only"][o]["DeepLog"]["raw_fpr"]*100 for o in ops_b]
    i_fpr = [vb[dom]["retrain_vs_infer_only"][o]["DeepLog"]["infer_only_fpr"]*100 for o in ops_b]
    n_fpr = [vb[dom]["retrain_vs_infer_only"][o]["DeepLog"]["retrain_norm_fpr"]*100 for o in ops_b]
    ax.bar(xb - w, r_fpr, w, color="#c0392b", label="Raw (no norm)")
    ax.bar(xb,     i_fpr, w, color="#e67e22", label="Inference-only norm")
    ax.bar(xb + w, n_fpr, w, color="#27ae60", label="Retrain + norm")
    ax.set_title(title, fontsize=9)
    ax.set_xticks(xb); ax.set_xticklabels(olabels, rotation=24, ha="right", fontsize=7.5)
    ax.grid(axis="y", alpha=0.3); ax.set_ylim(0, 108)
axes[0].set_ylabel("DeepLog Benign FPR (%)")
fig.legend(["Raw (no norm)", "Inference-only norm", "Retrain + norm"], loc="upper center", bbox_to_anchor=(0.52, 1.03), ncol=3, frameon=False, fontsize=8)
plt.tight_layout()
fig.savefig(FIG / "fig_v4_parser_retrain.pdf", bbox_inches="tight")
fig.savefig(FIG / "fig_v4_parser_retrain.png", bbox_inches="tight")
plt.close(fig)

# Fig 3: Adaptive Defense Boundary (8 white-box adaptive operators across Raw / Medium / Strict)
ad_ops = list(vs["task_a_adaptive"]["adaptive"].keys())
ad_short = ["3x-Pct", "URL+B64", "Cmd%__%", "AsymQuot", "UnmapUni", "EnvConcat", "8.3Path", "5x-Pct(>d4)"]
xa = np.arange(len(ad_ops)); wa = 0.27
fig, ax = plt.subplots(figsize=(6.4, 2.8))
r_rec = [vs["task_a_adaptive"]["adaptive"][o]["tiers"]["raw"]["SigmaDefault"]["recall"]*100 for o in ad_ops]
m_rec = [vs["task_a_adaptive"]["adaptive"][o]["tiers"]["medium"]["SigmaDefault"]["recall"]*100 for o in ad_ops]
s_rec = [vs["task_a_adaptive"]["adaptive"][o]["tiers"]["strict"]["SigmaDefault"]["recall"]*100 for o in ad_ops]
clean_s = vs["task_a_adaptive"]["clean"]["strict"]["SigmaDefault"]*100
ax.axhline(clean_s, color="#34495e", ls="--", lw=1.2, label=f"Clean baseline ({clean_s:.1f}%)")
ax.bar(xa - wa, r_rec, wa, color="#c0392b", label="Raw")
ax.bar(xa,      m_rec, wa, color="#f39c12", label="Medium (d=1)")
ax.bar(xa + wa, s_rec, wa, color="#2980b9", label="Strict (d=4)")
ax.set_ylabel("SigmaDefault Recall (%)")
ax.set_xticks(xa); ax.set_xticklabels(ad_short, rotation=18, ha="right", fontsize=7.5)
ax.set_ylim(0, 56); ax.grid(axis="y", alpha=0.3)
ax.legend(loc="upper center", bbox_to_anchor=(0.5, 1.20), ncol=4, frameon=False, fontsize=7.8)
plt.tight_layout()
fig.savefig(FIG / "fig_v4_adaptive_boundary.pdf", bbox_inches="tight")
fig.savefig(FIG / "fig_v4_adaptive_boundary.png", bbox_inches="tight")
plt.close(fig)

# Fig 4: Cumulative Pipeline Ablation (Sigma FNR vs AD FPR move together step by step!)
c_keys = list(vs["task_c_tiers"]["cumulative"].keys())
c_lbls = ["Raw", "+Enc", "+Uni", "+Caret", "+Quote", "+Sw/WS", "+Path"]
xc = np.arange(len(c_keys))
fig, ax1 = plt.subplots(figsize=(6.2, 2.7))
ax1.plot(xc, [vs["task_c_tiers"]["cumulative"][k]["SigmaDefault_6fam_fnr"]*100 for k in c_keys], "o-", color="#c0392b", lw=2, label="SigmaDefault 6-fam FNR (%)")
ax1.plot(xc, [vs["task_c_tiers"]["cumulative"][k]["SigmaCommunity36_6fam_fnr"]*100 for k in c_keys], "s--", color="#d35400", lw=1.6, label="SigmaCommunity-36 6-fam FNR (%)")
ax1.set_ylabel("Sigma 6-fam FNR (%)"); ax1.set_xticks(xc); ax1.set_xticklabels(c_lbls, fontsize=8); ax1.grid(axis="y", alpha=0.3)
ax2 = ax1.twinx(); ax2.spines["top"].set_visible(False)
ax2.plot(xc, [vs["task_c_tiers"]["cumulative"][k]["XuPCA_6fam_fpr"]*100 for k in c_keys], "^-", color="#27ae60", lw=2, label="XuPCA 6-fam FPR (%) [right]")
ax2.plot(xc, [vs["task_c_tiers"]["cumulative"][k]["DeepLog_6fam_fpr"]*100 for k in c_keys], "d:", color="#8e44ad", lw=1.8, label="DeepLog 6-fam FPR (%) [right]")
ax2.set_ylabel("AD 6-fam FPR (%)")
h1, l1 = ax1.get_legend_handles_labels(); h2, l2 = ax2.get_legend_handles_labels()
ax1.legend(h1+h2, l1+l2, loc="upper center", bbox_to_anchor=(0.5, 1.24), ncol=2, frameon=False, fontsize=7.5)
plt.tight_layout()
fig.savefig(FIG / "fig_v4_cumulative_ablation.pdf", bbox_inches="tight")
fig.savefig(FIG / "fig_v4_cumulative_ablation.png", bbox_inches="tight")
plt.close(fig)

print("Generated v4_results.json, v4_summary.csv, v4_summary.xlsx, and 4 vector PDF/PNG figures in", FIG)
