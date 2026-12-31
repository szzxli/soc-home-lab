#!/usr/bin/env python3
"""Generate publication-quality vector PDF figures and complete summary tables
(results/summary.csv, results/summary.xlsx with 7 sheets, results/summary.md)."""
from __future__ import annotations
import csv, json
from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment

WORK = Path("/workspace/paper-v3-work")
RES = json.loads((WORK / "results/v3_results.json").read_text())
FIG_DIR = WORK / "figures"
FIG_DIR.mkdir(exist_ok=True)
OUT_DIR = WORK / "results"

plt.rcParams.update({
    "font.family": "serif", "font.size": 9, "axes.titlesize": 9.5,
    "axes.labelsize": 8.5, "xtick.labelsize": 7.8, "ytick.labelsize": 7.8,
    "legend.fontsize": 7.3, "figure.dpi": 300,
    "axes.spines.top": False, "axes.spines.right": False,
})

C_RAW, C_FULL, C_CLEAN, C_WARN, C_GRAY = "#D55E00", "#0072B2", "#009E73", "#E69F00", "#666666"
FAMILIES = ["caret_tick", "quote_case", "path", "switch_ws", "encoding", "unicode"]
STEPS = ["encoding", "unicode", "caret_tick", "quote_case", "switch_ws", "path"]
STEP_LABELS = ["Encoding", "Unicode", "Caret/Tick", "Quote/Case", "Switch/WS", "Path"]
AD_NAMES = ["XuPCA", "IsolationForest", "LogCluster", "DeepLog", "LogAnomaly"]
BUDGETS = [0.0, 0.1, 0.25, 0.5, 0.75, 1.0]
COST_KINDS = ["encoding", "double_encoding", "path", "unicode", "caret_quote"]

N_MAP = {
    "sysmon": {"pos": 162, "neg": 494, "seeds": len(RES["meta"].get("sysmon_seeds", RES["meta"]["seeds"]))},
    "bgl": {"pos": 1389, "neg": 3611, "seeds": 5},
    "hdfs": {"pos": 732, "neg": 24268, "seeds": 5},
}

# Fig 1: Dual failure & recovery
fig, axes = plt.subplots(1, 3, figsize=(11.0, 3.2))
ops_plot = ["clean"] + FAMILIES + ["heldout_concat"]
xlabels = ["Clean", "Caret", "Quote", "Path", "Sw/WS", "Enc", "Uni", "Held-out"]
x = np.arange(len(ops_plot)); w = 0.36
sm = RES["datasets"]["sysmon"]["main"]
ax = axes[0]
r_raw = [sm[f"SigmaDefault|raw|{op}"]["recall"]["mean"] for op in ops_plot]
r_full = [sm[f"SigmaDefault|full|{op}"]["recall"]["mean"] for op in ops_plot]
e_raw = [[r_raw[i] - sm[f"SigmaDefault|raw|{op}"]["recall"]["ci95"][0] for i, op in enumerate(ops_plot)],
         [sm[f"SigmaDefault|raw|{op}"]["recall"]["ci95"][1] - r_raw[i] for i, op in enumerate(ops_plot)]]
e_full = [[r_full[i] - sm[f"SigmaDefault|full|{op}"]["recall"]["ci95"][0] for i, op in enumerate(ops_plot)],
          [sm[f"SigmaDefault|full|{op}"]["recall"]["ci95"][1] - r_full[i] for i, op in enumerate(ops_plot)]]
ax.bar(x - w/2, r_raw, w, yerr=e_raw, capsize=2, color=C_RAW, alpha=0.88, label="Raw (Sigma-D)")
ax.bar(x + w/2, r_full, w, yerr=e_full, capsize=2, color=C_FULL, alpha=0.88, label="Norm (Sigma-D)")
ax.axvline(6.5, color=C_GRAY, ls="--", lw=0.8)
ax.set_xticks(x); ax.set_xticklabels(xlabels, rotation=32, ha="right")
ax.set_ylim(0, 0.65); ax.set_ylabel("Attack Recall (95% CI)")
ax.set_title("(a) Sysmon Signatures (CmdLine)")
ax.legend(frameon=False, loc="upper right")

ax = axes[1]
ax.bar(x - w/2, [sm[f"XuPCA|raw|{op}"]["fpr"]["mean"] for op in ops_plot], w, color=C_RAW, alpha=0.85, label="XuPCA Raw")
ax.bar(x + w/2, [sm[f"XuPCA|full|{op}"]["fpr"]["mean"] for op in ops_plot], w, color=C_FULL, alpha=0.85, label="XuPCA Norm")
ax.plot(x - w/2, [sm[f"LogAnomaly|raw|{op}"]["fpr"]["mean"] for op in ops_plot], "o-", color="#8B0000", ms=3.5, lw=1.1, label="LogAnom Raw")
ax.plot(x + w/2, [sm[f"LogAnomaly|full|{op}"]["fpr"]["mean"] for op in ops_plot], "s--", color="#004C6D", ms=3.5, lw=1.1, label="LogAnom Norm")
ax.axvline(6.5, color=C_GRAY, ls="--", lw=0.8)
ax.set_xticks(x); ax.set_xticklabels(xlabels, rotation=32, ha="right")
ax.set_ylim(0, 0.24); ax.set_ylabel("Benign FPR")
ax.set_title("(b) Sysmon Unsupervised AD")
ax.legend(frameon=False, loc="upper right")

ax = axes[2]
hm = RES["datasets"]["hdfs"]["main"]; bm = RES["datasets"]["bgl"]["main"]
ax.bar(x - w/2, [hm[f"DeepLog|raw|{op}"]["fpr"]["mean"] for op in ops_plot], w, color=C_RAW, alpha=0.85, label="HDFS DeepLog Raw")
ax.bar(x + w/2, [hm[f"DeepLog|full|{op}"]["fpr"]["mean"] for op in ops_plot], w, color=C_FULL, alpha=0.85, label="HDFS DeepLog Norm")
ax.plot(x - w/2, [bm[f"DeepLog|raw|{op}"]["fpr"]["mean"] for op in ops_plot], "o-", color=C_WARN, ms=3.5, lw=1.2, label="BGL DeepLog Raw")
ax.plot(x + w/2, [bm[f"DeepLog|full|{op}"]["fpr"]["mean"] for op in ops_plot], "s--", color=C_CLEAN, ms=3.5, lw=1.2, label="BGL DeepLog Norm")
ax.axvline(6.5, color=C_GRAY, ls="--", lw=0.8)
ax.set_xticks(x); ax.set_xticklabels(xlabels, rotation=32, ha="right")
ax.set_ylim(0, 1.12); ax.set_ylabel("Benign FPR")
ax.set_title("(c) HDFS (50k) & BGL (12.5k) DeepLog")
ax.legend(frameon=False, loc="center right")
fig.tight_layout()
fig.savefig(FIG_DIR / "fig1_dual_failure.pdf", bbox_inches="tight")
fig.savefig(FIG_DIR / "fig1_dual_failure.png", bbox_inches="tight")
plt.close(fig)

# Fig 2: Budget curves
fig, axes = plt.subplots(1, 3, figsize=(11.0, 3.0))
sb = RES["datasets"]["sysmon"]["budget"]; hb = RES["datasets"]["hdfs"]["budget"]
fcols = ["#D55E00", "#0072B2", "#009E73", "#CC79A7", "#E69F00"]
ax = axes[0]
for fi, (op, lbl) in enumerate(zip(["caret_tick", "quote_case", "switch_ws", "encoding", "unicode"],
                                   ["Caret/Tick", "Quote/Case", "Switch/WS", "Encoding", "Unicode"])):
    ax.plot(BUDGETS, [sb[f"SigmaDefault|raw|{op}|{b}"]["mean"][0] for b in BUDGETS], "o-", color=fcols[fi], lw=1.4, ms=3.5, label=lbl)
ax.plot(BUDGETS, [sb[f"SigmaDefault|full|caret_tick|{b}"]["mean"][0] for b in BUDGETS], "k--", lw=1.4, label="Normalized")
ax.set_xlabel("Perturbation Budget $b$"); ax.set_ylabel("Sigma-Default Recall")
ax.set_title("(a) Sysmon Signature Degradation"); ax.set_ylim(0.05, 0.54); ax.legend(frameon=False, ncol=2, loc="lower left")

ax = axes[1]
for fi, (op, lbl) in enumerate(zip(["caret_tick", "quote_case", "encoding", "unicode", "path"],
                                   ["Caret/Tick", "Quote/Case", "Encoding", "Unicode", "Path"])):
    ax.plot(BUDGETS, [sb[f"XuPCA|raw|{op}|{b}"]["mean"][1] for b in BUDGETS], "o-", color=fcols[fi], lw=1.4, ms=3.5, label=lbl)
ax.plot(BUDGETS, [sb[f"XuPCA|full|encoding|{b}"]["mean"][1] for b in BUDGETS], "k--", lw=1.4, label="Normalized")
ax.set_xlabel("Perturbation Budget $b$"); ax.set_ylabel("XuPCA Benign FPR")
ax.set_title("(b) Sysmon AD FP Growth"); ax.set_ylim(0.0, 0.21); ax.legend(frameon=False, ncol=2, loc="upper left")

ax = axes[2]
for det, mk, col in [("XuPCA", "o", C_RAW), ("DeepLog", "s", C_FULL), ("LogAnomaly", "^", C_CLEAN)]:
    ax.plot(BUDGETS, [hb[f"{det}|raw|encoding|{b}"]["mean"][1] for b in BUDGETS], f"{mk}-", color=col, lw=1.4, ms=4, label=f"{det} Raw")
    ax.plot(BUDGETS, [hb[f"{det}|full|encoding|{b}"]["mean"][1] for b in BUDGETS], f"{mk}--", color=col, lw=1.1, ms=3, alpha=0.7, label=f"{det} Norm")
ax.set_xlabel("Perturbation Budget $b$ (Encoding)"); ax.set_ylabel("HDFS Benign FPR")
ax.set_title("(c) HDFS (50k) Rapid Saturation"); ax.set_ylim(-0.02, 1.08); ax.legend(frameon=False, ncol=2, loc="center right")
fig.tight_layout()
fig.savefig(FIG_DIR / "fig2_budget_curves.pdf", bbox_inches="tight")
fig.savefig(FIG_DIR / "fig2_budget_curves.png", bbox_inches="tight")
plt.close(fig)

# Fig 3: Ablation heatmap
fig, axes = plt.subplots(1, 3, figsize=(11.0, 3.8))
cfgs_heat = ["raw", "full"] + ["only_" + s for s in STEPS] + ["without_" + s for s in STEPS]
cfg_labels = ["Raw", "Full"] + ["Only " + l for l in STEP_LABELS] + ["w/o " + l for l in STEP_LABELS]
def get_ab_mat(dom, det, idx):
    mat = np.zeros((len(cfgs_heat), len(FAMILIES)))
    for ri, cfg in enumerate(cfgs_heat):
        for ci, op in enumerate(FAMILIES):
            if cfg in ("raw", "full"):
                m = "fnr" if (det.startswith("Sigma") and idx == 0) else "fpr"
                mat[ri, ci] = RES["datasets"][dom]["main"][f"{det}|{cfg}|{op}"][m]["mean"]
            else:
                v = RES["datasets"][dom]["ablation"][f"{det}|{cfg}|{op}"]["mean"][idx]
                mat[ri, ci] = (1.0 - v) if (det.startswith("Sigma") and idx == 0) else v
    return mat

for ax, (dom, det, idx, title, vmax) in zip(axes, [
    ("sysmon", "SigmaDefault", 0, "(a) Sysmon Sigma-D FNR", 1.0),
    ("sysmon", "XuPCA", 1, "(b) Sysmon XuPCA FPR", 0.20),
    ("hdfs", "DeepLog", 1, "(c) HDFS DeepLog FPR", 1.0),
]):
    mat = get_ab_mat(dom, det, idx)
    im = ax.imshow(mat, aspect="auto", cmap="YlOrRd", vmin=0.0, vmax=vmax)
    ax.set_xticks(range(len(FAMILIES))); ax.set_xticklabels(["Caret", "Quote", "Path", "Sw/WS", "Enc", "Uni"], rotation=35, ha="right")
    ax.set_yticks(range(len(cfgs_heat))); ax.set_yticklabels(cfg_labels if ax is axes[0] else [])
    ax.set_title(title)
    for ri in range(mat.shape[0]):
        for ci in range(mat.shape[1]):
            val = mat[ri, ci]
            ax.text(ci, ri, f"{val:.2f}", ha="center", va="center", fontsize=6.3, color="white" if val > 0.55 * vmax else "black")
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.03)
fig.tight_layout()
fig.savefig(FIG_DIR / "fig3_ablation_heatmap.pdf", bbox_inches="tight")
fig.savefig(FIG_DIR / "fig3_ablation_heatmap.png", bbox_inches="tight")
plt.close(fig)

# Fig 4: Threshold sensitivity + Side-effect trade-off
fig, axes = plt.subplots(1, 2, figsize=(10.0, 3.2))
pcts = [90, 95, 98, 99]
st = RES["datasets"]["sysmon"]["thresh"]; ht = RES["datasets"]["hdfs"]["thresh"]
ax = axes[0]
ax.plot(pcts, [st[f"XuPCA|raw|encoding|{p}"]["mean"][1] for p in pcts], "o-", color=C_RAW, lw=1.5, label="Sysmon XuPCA Raw (Enc)")
ax.plot(pcts, [st[f"XuPCA|full|encoding|{p}"]["mean"][1] for p in pcts], "o--", color=C_FULL, lw=1.5, label="Sysmon XuPCA Norm (Enc)")
ax.plot(pcts, [ht[f"DeepLog|raw|encoding|{p}"]["mean"][1] for p in pcts], "s-", color=C_WARN, lw=1.5, label="HDFS DeepLog Raw (Enc)")
ax.plot(pcts, [ht[f"DeepLog|full|encoding|{p}"]["mean"][1] for p in pcts], "s--", color=C_CLEAN, lw=1.5, label="HDFS DeepLog Norm (Enc)")
ax.set_xticks(pcts); ax.set_xticklabels([f"P{p}" for p in pcts])
ax.set_xlabel("Validation Threshold Percentile"); ax.set_ylabel("Benign FPR")
ax.set_title("(a) Threshold Sensitivity Under Encoding"); ax.set_ylim(-0.02, 1.08); ax.legend(frameon=False, loc="center left")

ax = axes[1]
methods = [("DeepLog_raw", "AD Raw"), ("DeepLog_full", "AD Norm"), ("NaiveAnyChange", "Naive Flag"),
           ("DeltaStruct95", r"$\delta_{\mathrm{struct}}$ P95"), ("DeltaStruct99", r"$\delta_{\mathrm{struct}}$ P99")]
x2 = np.arange(len(methods)); w2 = 0.25
for di, (dom, dlbl, col) in enumerate([("sysmon", "Sysmon", C_FULL), ("bgl", "BGL", C_CLEAN), ("hdfs", "HDFS", C_RAW)]):
    dc = RES["datasets"][dom]["cost"]
    recs = [np.mean([dc[f"{mk}|{ck}"]["mean"][0] for ck in COST_KINDS]) for mk, _ in methods]
    fprs = [np.mean([dc[f"{mk}|{ck}"]["mean"][1] for ck in COST_KINDS]) for mk, _ in methods]
    ax.bar(x2 + (di - 1) * w2, recs, w2, color=col, alpha=0.85, label=f"{dlbl} Recall")
    ax.plot(x2 + (di - 1) * w2, fprs, "ko", ms=3.8, label="Benign FPR" if di == 0 else None)
ax.set_xticks(x2); ax.set_xticklabels([lbl for _, lbl in methods], rotation=20, ha="right")
ax.set_ylim(0, 1.12); ax.set_ylabel("Recall (bars) / Benign FPR (dots)")
ax.set_title("(b) Obfuscation-Only Signal Loss & Recovery"); ax.legend(frameon=False, ncol=2, loc="upper left")
fig.tight_layout()
fig.savefig(FIG_DIR / "fig4_threshold_sideeffect.pdf", bbox_inches="tight")
fig.savefig(FIG_DIR / "fig4_threshold_sideeffect.png", bbox_inches="tight")
plt.close(fig)

# Fig 5: Drain OOV + Per-ATT&CK technique
fig, axes = plt.subplots(1, 2, figsize=(10.2, 3.2))
ops_oov = ["clean", "caret_tick", "quote_case", "encoding", "unicode", "heldout_concat"]
xo = np.arange(len(ops_oov)); wo = 0.26
ax = axes[0]
for di, (dom, dlbl, col) in enumerate([("sysmon", "Sysmon", C_FULL), ("bgl", "BGL", C_CLEAN), ("hdfs", "HDFS", C_RAW)]):
    oo = RES["datasets"][dom]["oov"]
    ax.bar(xo + (di - 1) * wo, [oo[f"raw|{op}"] for op in ops_oov], wo, color=col, alpha=0.85, label=f"{dlbl} Raw")
    ax.plot(xo + (di - 1) * wo, [oo[f"full|{op}"] for op in ops_oov], "k^", ms=4.2, label="Norm" if di == 0 else None)
ax.set_xticks(xo); ax.set_xticklabels(["Clean", "Caret", "Quote", "Enc", "Uni", "Held-out"])
ax.set_ylim(0, 1.12); ax.set_ylabel("Drain OOV Key / Token Rate")
ax.set_title("(a) Template Fragmentation (Raw vs. Norm)"); ax.legend(frameon=False, ncol=2, loc="upper left")

ax = axes[1]
pt = RES["datasets"]["sysmon"]["per_tech"]
tech_cl = pt["SigmaDefault|raw|clean"]
top_techs = sorted([t for t, v in tech_cl.items() if v[1] >= 4], key=lambda t: (-tech_cl[t][1], t))[:10]
xt = np.arange(len(top_techs)); wt = 0.26
ax.bar(xt - wt, [pt["SigmaDefault|raw|clean"][t][0] / tech_cl[t][1] for t in top_techs], wt, color=C_CLEAN, alpha=0.85, label="Clean Raw")
ax.bar(xt, [pt["SigmaDefault|raw|caret_tick"][t][0] / tech_cl[t][1] for t in top_techs], wt, color=C_RAW, alpha=0.85, label="Caret Raw")
ax.bar(xt + wt, [pt["SigmaDefault|full|caret_tick"][t][0] / tech_cl[t][1] for t in top_techs], wt, color=C_FULL, alpha=0.85, label="Caret Norm")
ax.set_xticks(xt); ax.set_xticklabels([f"{t}\n(n={tech_cl[t][1]})" for t in top_techs], rotation=35, ha="right", fontsize=6.8)
ax.set_ylim(0, 1.12); ax.set_ylabel("Sigma-Default Recall")
ax.set_title("(b) Per-ATT&CK-Technique Recall (Sysmon)"); ax.legend(frameon=False, loc="upper right")
fig.tight_layout()
fig.savefig(FIG_DIR / "fig5_oov_and_techniques.pdf", bbox_inches="tight")
fig.savefig(FIG_DIR / "fig5_oov_and_techniques.png", bbox_inches="tight")
plt.close(fig)

# Summary CSV, XLSX (7 sheets), MD
COLS = ["dataset", "detector", "condition", "metric", "mean", "std", "ci95_lo", "ci95_hi", "n"]
sheets = {k: [] for k in ["Main_Results", "Budget_Sweep", "Ablation", "Side_Effect", "Held_Out_Controls", "Per_Technique", "Runtime_Throughput"]}

for dom in ("sysmon", "bgl", "hdfs"):
    dd = RES["datasets"][dom]; np_, nn_ = N_MAP[dom]["pos"], N_MAP[dom]["neg"]
    for k, entry in sorted(dd["main"].items()):
        det, cfg, op = k.split("|", 2)
        target = "Held_Out_Controls" if op in ("heldout_concat", "padding", "negative") else "Main_Results"
        for m in ("recall", "fnr", "fpr", "precision", "f1"):
            d = entry[m]
            n_val = np_ if m in ("recall", "fnr") else (nn_ if m == "fpr" else np_ + nn_)
            sheets[target].append([dom, det, f"{cfg}|{op}", m, d["mean"], d["std"], d["ci95"][0], d["ci95"][1], n_val])
        if k in dd["auc"]:
            roc, pr = dd["auc"][k]["mean"]; rocs, prs = dd["auc"][k]["std"]
            sheets[target].append([dom, det, f"{cfg}|{op}", "roc_auc", roc, rocs, "", "", np_ + nn_])
            sheets[target].append([dom, det, f"{cfg}|{op}", "pr_auc", pr, prs, "", "", np_ + nn_])
    for k, entry in sorted(dd["budget"].items()):
        det, cfg, op, b = k.split("|", 3)
        sheets["Budget_Sweep"].append([dom, det, f"{cfg}|{op}|b={b}", "recall", entry["mean"][0], entry["std"][0], "", "", np_])
        sheets["Budget_Sweep"].append([dom, det, f"{cfg}|{op}|b={b}", "fpr", entry["mean"][1], entry["std"][1], "", "", nn_])
    for k, entry in sorted(dd["ablation"].items()):
        det, cfg, op = k.split("|", 2)
        sheets["Ablation"].append([dom, det, f"{cfg}|{op}", "recall", entry["mean"][0], entry["std"][0], "", "", np_])
        sheets["Ablation"].append([dom, det, f"{cfg}|{op}", "fpr", entry["mean"][1], entry["std"][1], "", "", nn_])
    for k, entry in sorted(dd["cost"].items()):
        det, kind = k.split("|", 1)
        nc = nn_ // 2 if dom == "sysmon" else min(600, nn_ // 2)
        sheets["Side_Effect"].append([dom, det, f"obf_only|{kind}", "recall", entry["mean"][0], entry["std"][0], "", "", nc])
        sheets["Side_Effect"].append([dom, det, f"obf_only|{kind}", "fpr", entry["mean"][1], entry["std"][1], "", "", nc])
        if entry["mean"][2] > 0:
            sheets["Side_Effect"].append([dom, det, f"obf_only|{kind}", "roc_auc", entry["mean"][2], entry["std"][2], "", "", 2 * nc])

for k, tdict in sorted(RES["datasets"]["sysmon"]["per_tech"].items()):
    det, cfg, op = k.split("|", 2)
    for tech, (hits, tot) in sorted(tdict.items()):
        sheets["Per_Technique"].append(["sysmon", det, f"{cfg}|{op}|{tech}", "recall", round(hits / tot, 4) if tot else 0.0, 0.0, "", "", tot])

for dom, tdict in sorted(RES["throughput"].items()):
    for step, vals in sorted(tdict.items()):
        sheets["Runtime_Throughput"].append([dom, "Normalizer", step, "events_per_sec", vals["events_per_sec"], 0.0, "", "", vals["events"]])
        sheets["Runtime_Throughput"].append([dom, "Normalizer", step, "us_per_event", vals["us_per_event"], 0.0, "", "", vals["events"]])

total_rows = 0
with (OUT_DIR / "summary.csv").open("w", newline="", encoding="utf8") as f:
    w = csv.writer(f); w.writerow(["experiment"] + COLS)
    for sname, rows in sheets.items():
        for r in rows:
            w.writerow([sname] + r); total_rows += 1

wb = openpyxl.Workbook(); wb.remove(wb.active)
hdr_font = Font(bold=True, color="FFFFFF"); hdr_fill = PatternFill("solid", fgColor="1F4E78")
for sname, rows in sheets.items():
    ws = wb.create_sheet(title=sname); ws.append(COLS)
    for cell in ws[1]:
        cell.font = hdr_font; cell.fill = hdr_fill; cell.alignment = Alignment(horizontal="center")
    for r in rows: ws.append(r)
    ws.freeze_panes = "A2"
    for col in ws.columns:
        mx = max(len(str(c.value or "")) for c in col[:200])
        ws.column_dimensions[col[0].column_letter].width = min(38, max(10, mx + 2))
wb.save(OUT_DIR / "summary.xlsx")

md_lines = [
    "# Experiment Summary",
    "",
    f"- **Sysmon:** 162 attacks (29 ATT&CK techniques), 1,410 benign events, {N_MAP['sysmon']['seeds']} seeds, 1,000 bootstrap resamples.",
    f"- **BGL:** 250,000 contiguous lines -> 12,500 chronological 20-line windows (5,588 train, 1,396 val, 3,611 test normal, 1,389 test anomalous), 5 seeds.",
    f"- **HDFS v1:** 50,000 complete blocks (20,000 train, 5,000 val, 24,268 test normal, 732 test anomalous = 2.93%), 5 seeds.",
    f"- **Exported rows:** {total_rows} across 7 sheets in summary.xlsx and summary.csv.",
    "",
    "| Dataset | Detector | Metric | Clean (Raw/Norm) | 6-Fam Raw | 6-Fam Norm | Held-out (Raw/Norm) |",
    "|---|---|---|---:|---:|---:|---:|",
]
for dom, dets in [("sysmon", ["SigmaDefault", "SigmaCommunity", "SigmaHardened"] + AD_NAMES), ("bgl", AD_NAMES), ("hdfs", AD_NAMES)]:
    mm = RES["datasets"][dom]["main"]
    for det in dets:
        m = "recall" if det.startswith("Sigma") else "fpr"
        cr, cf = mm[f"{det}|raw|clean"][m]["mean"], mm[f"{det}|full|clean"][m]["mean"]
        pr = np.mean([mm[f"{det}|raw|{op}"][m]["mean"] for op in FAMILIES])
        pf = np.mean([mm[f"{det}|full|{op}"][m]["mean"] for op in FAMILIES])
        hr, hf = mm[f"{det}|raw|heldout_concat"][m]["mean"], mm[f"{det}|full|heldout_concat"][m]["mean"]
        md_lines.append(f"| {dom} | {det} | {m} | {cr:.3f}/{cf:.3f} | {pr:.3f} | {pf:.3f} | {hr:.3f}/{hf:.3f} |")
(OUT_DIR / "summary.md").write_text("\n".join(md_lines) + "\n", encoding="utf8")
print(f"DONE: 5 figures + summary.csv ({total_rows} rows) + summary.xlsx (7 sheets) + summary.md")
