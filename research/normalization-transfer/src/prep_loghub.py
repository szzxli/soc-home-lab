#!/usr/bin/env python3
"""Prepare scaled Loghub HDFS v1 (50,000 blocks from full 575,061-block HDFS.log)
and BGL (200,000 lines -> 10,000 20-line windows from full BGL.log)."""
import csv, json, random, re
from collections import defaultdict
from pathlib import Path

RAW = Path("/workspace/paper-v3-work/data/loghub")
OUT = Path("/workspace/paper-v3-work/data/processed")
OUT.mkdir(parents=True, exist_ok=True)

# 1. Full HDFS v1 -> 50,000 complete blocks (preserving real 2.93% anomaly prevalence)
labels = {}
with (RAW / "preprocessed/anomaly_label.csv").open() as f:
    for row in csv.DictReader(f):
        labels[row["BlockId"]] = 1 if row["Label"] == "Anomaly" else 0

all_norm = sorted(b for b, y in labels.items() if y == 0)
all_anom = sorted(b for b, y in labels.items() if y == 1)
rng = random.Random(20261231)
rng.shuffle(all_norm)
rng.shuffle(all_anom)

# Target: 20,000 normal train + 5,000 normal val + 25,000 test (732 anomalies + 24,268 normal = 2.93%)
n_train, n_val, n_test_anom, n_test_norm = 20000, 5000, 732, 24268
sel_train = set(all_norm[:n_train])
sel_val = set(all_norm[n_train:n_train+n_val])
sel_test_norm = set(all_norm[n_train+n_val:n_train+n_val+n_test_norm])
sel_test_anom = set(all_anom[:n_test_anom])
selected = sel_train | sel_val | sel_test_norm | sel_test_anom

blk_re = re.compile(r"blk_-?\d+")
blocks = defaultdict(list)
with (RAW / "HDFS.log").open(encoding="utf8", errors="replace") as f:
    for line in f:
        m = blk_re.search(line)
        if not m:
            continue
        b = m.group(0)
        if b in selected:
            # Strip leading date/time/pid/level/component: "081109 203615 148 INFO dfs.DataNode$PacketResponder: ..."
            parts = line.rstrip("\n").split(None, 5)
            msg = parts[5] if len(parts) > 5 else line.strip()
            blocks[b].append(msg)

def dump_hdfs(path, bset, label):
    cnt = 0
    with path.open("w", encoding="utf8") as out:
        for b in sorted(bset):
            msgs = blocks.get(b)
            if not msgs:
                continue
            out.write(json.dumps({"block_id": b, "label": label, "messages": msgs}) + "\n")
            cnt += 1
    return cnt

c_tr = dump_hdfs(OUT / "hdfs_train.jsonl", sel_train, 0)
c_va = dump_hdfs(OUT / "hdfs_val.jsonl", sel_val, 0)
c_tn = dump_hdfs(OUT / "hdfs_test_norm.jsonl", sel_test_norm, 0)
c_ta = dump_hdfs(OUT / "hdfs_test_anom.jsonl", sel_test_anom, 1)
print(f"HDFS prepared: train={c_tr}, val={c_va}, test_norm={c_tn}, test_anom={c_ta} (total={c_tr+c_va+c_tn+c_ta})")

# 2. Full BGL -> contiguous 250,000 lines = 12,500 fixed 20-line chronological windows
# Lines 0..250,000 contain both normal periods and real anomaly bursts (2,769+ alerts)
WIN = 20
MAX_LINES = 250000
windows = []
cur_msgs = []
cur_anom = 0
with (RAW / "BGL.log").open(encoding="utf8", errors="replace") as f:
    for i, line in enumerate(f):
        if i >= MAX_LINES:
            break
        line = line.rstrip("\n")
        if not line:
            continue
        p = line.split(None, 9)
        is_anom = 1 if p[0] != "-" else 0
        msg = p[9] if len(p) > 9 else line
        cur_msgs.append(msg)
        cur_anom = max(cur_anom, is_anom)
        if len(cur_msgs) == WIN:
            windows.append({"win_id": len(windows), "label": cur_anom, "messages": cur_msgs})
            cur_msgs = []
            cur_anom = 0

# Chronological split: first 60% normal windows -> train (80%) / val (20%);
# remaining 40% chronological windows (normal + anomalous) -> test.
# Wait: also check how many anomalous windows are in first 60% vs last 40%!
n_tot = len(windows)
cut = int(0.60 * n_tot)
early = windows[:cut]
late = windows[cut:]
print(f"BGL windows total={n_tot}: early_anom={sum(w['label'] for w in early)}, late_anom={sum(w['label'] for w in late)}")

# Train/val strictly on normal windows from early chronological period (zero anomaly contamination!)
early_norm = [w for w in early if w["label"] == 0]
n_b_val = int(0.20 * len(early_norm))
b_train = early_norm[:-n_b_val]
b_val = early_norm[-n_b_val:]
b_test_norm = [w for w in late if w["label"] == 0]
b_test_anom = [w for w in late if w["label"] == 1]

def dump_bgl(path, items):
    with path.open("w", encoding="utf8") as out:
        for w in items:
            out.write(json.dumps(w) + "\n")
    return len(items)

print(f"BGL prepared: train={dump_bgl(OUT/'bgl_train.jsonl', b_train)}, "
      f"val={dump_bgl(OUT/'bgl_val.jsonl', b_val)}, "
      f"test_norm={dump_bgl(OUT/'bgl_test_norm.jsonl', b_test_norm)}, "
      f"test_anom={dump_bgl(OUT/'bgl_test_anom.jsonl', b_test_anom)}")
