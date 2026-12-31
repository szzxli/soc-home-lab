#!/usr/bin/env python3
"""Regenerate only the cumulative-ablation figure from corrected results."""
import json
from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
WORK=Path("/workspace/paper-v3-work")
FIG=WORK/"figures_v4"
vs=json.loads((WORK/"results/v4_sysmon_tasks.json").read_text())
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

