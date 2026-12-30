#!/usr/bin/env python3
"""Evaluate Sigma-style Zeek rules vs unsupervised IsolationForest on Zeek JSON logs."""
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import yaml
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

LAB_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = LAB_DIR / "data"
ZEEK_DIR = DATA_DIR / "zeek_logs"
RULES_PATH = LAB_DIR / "detections" / "zeek_sigma_rules.yml"
RESULTS_PATH = LAB_DIR / "results" / "comparison_results.json"
WINDOW_SEC = 5.0


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def compute_cv(timestamps: list[float]) -> float:
    if len(timestamps) < 3:
        return 1.0
    ts_sorted = sorted(timestamps)
    deltas = [ts_sorted[i + 1] - ts_sorted[i] for i in range(len(ts_sorted) - 1)]
    mean_d = sum(deltas) / len(deltas)
    if mean_d <= 1e-6:
        return 1.0
    var_d = sum((d - mean_d) ** 2 for d in deltas) / len(deltas)
    return math.sqrt(var_d) / mean_d


def build_windows(conn_logs, dns_logs, http_logs, ground_truth):
    all_ts = [r["ts"] for r in conn_logs + dns_logs + http_logs if "ts" in r]
    if not all_ts:
        raise RuntimeError("No Zeek log entries found")
    t_min = min(all_ts)

    buckets = defaultdict(lambda: {"conn": [], "dns": [], "http": []})
    for log_type, rows in (("conn", conn_logs), ("dns", dns_logs), ("http", http_logs)):
        for r in rows:
            src = r.get("id.orig_h")
            ts = r.get("ts")
            if not src or ts is None:
                continue
            w = int((ts - t_min) // WINDOW_SEC)
            buckets[(src, w)][log_type].append(r)

    phases = ground_truth["phases"]
    windows = []
    for (src, w), logs in sorted(buckets.items()):
        w_start = t_min + w * WINDOW_SEC
        w_end = w_start + WINDOW_SEC

        # Ground-truth label by overlap with labeled attack phases for this src_ip
        label = "benign"
        for ph in phases:
            if src == ph["src_ip"] and not (w_end < ph["start_ts"] or w_start > ph["end_ts"]):
                # Confirm at least one event inside the phase window
                ev_ts = [r["ts"] for k in ("conn", "dns", "http") for r in logs[k]]
                if any(ph["start_ts"] - 0.1 <= t <= ph["end_ts"] + 0.1 for t in ev_ts):
                    label = ph["label"]
                    break

        conns = logs["conn"]
        dnss = logs["dns"]
        https = logs["http"]

        conn_count = len(conns)
        unique_dst_ports = len({r.get("id.resp_p") for r in conns})
        failed_states = {"S0", "REJ", "RSTO", "RSTR"}
        failed_conn_count = sum(1 for r in conns if r.get("conn_state") in failed_states)
        failed_conn_ratio = failed_conn_count / conn_count if conn_count else 0.0

        http_count = len(https)
        http_401_count = sum(
            1 for r in https
            if r.get("status_code") == 401 and str(r.get("uri", "")).startswith("/login")
        )
        http_unique_uris = len({r.get("uri", "") for r in https})
        http_unique_uri_ratio = http_unique_uris / http_count if http_count else 0.0
        http_cv = compute_cv([r["ts"] for r in https])
        resp_lens = [float(r.get("response_body_len", 0)) for r in https]
        http_resp_len_std = float(np.std(resp_lens)) if len(resp_lens) >= 2 else 999.0

        dns_count = len(dnss)
        queries = [str(r.get("query", "")) for r in dnss]
        dns_avg_qlen = sum(len(q) for q in queries) / dns_count if dns_count else 0.0
        dns_max_qlen = max((len(q) for q in queries), default=0)
        sub_labels = [q.split(".")[0] for q in queries if q]
        dns_max_entropy = max((shannon_entropy(s) for s in sub_labels), default=0.0)

        all_ev_ts = [r["ts"] for r in conns + dnss + https]
        overall_cv = compute_cv(all_ev_ts)

        windows.append({
            "src_ip": src,
            "window_id": w,
            "w_start": round(w_start, 3),
            "w_end": round(w_end, 3),
            "label": label,
            "features": {
                "conn_count": conn_count,
                "unique_dst_ports": unique_dst_ports,
                "failed_conn_count": failed_conn_count,
                "failed_conn_ratio": round(failed_conn_ratio, 4),
                "http_count": http_count,
                "http_401_count": http_401_count,
                "http_unique_uri_ratio": round(http_unique_uri_ratio, 4),
                "http_inter_arrival_cv": round(http_cv, 4),
                "http_resp_len_std": round(http_resp_len_std, 4),
                "dns_count": dns_count,
                "dns_avg_qlen": round(dns_avg_qlen, 2),
                "dns_max_qlen": dns_max_qlen,
                "dns_max_entropy": round(dns_max_entropy, 4),
                "overall_inter_arrival_cv": round(overall_cv, 4),
            },
        })
    return windows


def eval_sigma(windows: list[dict], rules_doc: dict) -> list[dict]:
    preds = []
    for w in windows:
        f = w["features"]
        matched_classes = []
        for rule in rules_doc["rules"]:
            cond = rule["detection"]["condition"]
            ok = True
            for k, thresh in cond.items():
                if k.endswith("_gte"):
                    feat = k[:-4]
                    if f[feat] < thresh:
                        ok = False
                        break
                elif k.endswith("_lte"):
                    feat = k[:-4]
                    if f[feat] > thresh:
                        ok = False
                        break
            if ok:
                matched_classes.append(rule["attack_class"])
        preds.append({
            "is_alert": len(matched_classes) > 0,
            "matched_classes": matched_classes,
        })
    return preds


def eval_isolation_forest(windows: list[dict]) -> list[bool]:
    feat_names = [
        "conn_count",
        "unique_dst_ports",
        "failed_conn_ratio",
        "http_count",
        "http_401_count",
        "http_unique_uri_ratio",
        "dns_count",
        "dns_avg_qlen",
        "dns_max_entropy",
        "overall_inter_arrival_cv",
    ]
    X = np.array([[w["features"][k] for k in feat_names] for w in windows], dtype=float)
    X_scaled = StandardScaler().fit_transform(X)
    model = IsolationForest(n_estimators=200, contamination="auto", random_state=42)
    raw_preds = model.fit_predict(X_scaled)  # -1 = anomaly, 1 = normal
    return [bool(p == -1) for p in raw_preds]


def binary_metrics(y_true_attack: list[bool], y_pred_attack: list[bool]) -> dict:
    tp = sum(1 for t, p in zip(y_true_attack, y_pred_attack) if t and p)
    fp = sum(1 for t, p in zip(y_true_attack, y_pred_attack) if (not t) and p)
    fn = sum(1 for t, p in zip(y_true_attack, y_pred_attack) if t and (not p))
    tn = sum(1 for t, p in zip(y_true_attack, y_pred_attack) if (not t) and (not p))
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
    }


def main():
    conn_logs = load_jsonl(ZEEK_DIR / "conn.log")
    dns_logs = load_jsonl(ZEEK_DIR / "dns.log")
    http_logs = load_jsonl(ZEEK_DIR / "http.log")
    gt = json.loads((DATA_DIR / "ground_truth.json").read_text(encoding="utf-8"))
    rules_doc = yaml.safe_load(RULES_PATH.read_text(encoding="utf-8"))

    windows = build_windows(conn_logs, dns_logs, http_logs, gt)
    sigma_preds = eval_sigma(windows, rules_doc)
    iforest_preds = eval_isolation_forest(windows)

    y_true_bin = [w["label"] != "benign" for w in windows]
    sigma_bin = [p["is_alert"] for p in sigma_preds]

    attack_classes = ["port_scan", "brute_force", "dns_exfil", "c2_beacon"]
    sigma_per_class = {}
    iforest_per_class = {}
    class_counts = Counter(w["label"] for w in windows)

    for cls in attack_classes:
        # Sigma per-class: exact rule-class TP/FP/FN
        y_t = [w["label"] == cls for w in windows]
        y_p_sigma = [cls in p["matched_classes"] for p in sigma_preds]
        sigma_per_class[cls] = binary_metrics(y_t, y_p_sigma)

        # IsolationForest is unsupervised binary: report recall on this class's windows
        # plus overall benign FP count for transparency.
        cls_indices = [i for i, w in enumerate(windows) if w["label"] == cls]
        cls_tp = sum(1 for i in cls_indices if iforest_preds[i])
        cls_fn = len(cls_indices) - cls_tp
        benign_fp = sum(1 for i, w in enumerate(windows) if w["label"] == "benign" and iforest_preds[i])
        cls_rec = cls_tp / len(cls_indices) if cls_indices else 0.0
        # Precision against (this class + benign) windows
        cls_prec = cls_tp / (cls_tp + benign_fp) if (cls_tp + benign_fp) else 0.0
        cls_f1 = (2 * cls_prec * cls_rec / (cls_prec + cls_rec)) if (cls_prec + cls_rec) else 0.0
        iforest_per_class[cls] = {
            "tp": cls_tp,
            "fn": cls_fn,
            "benign_fp": benign_fp,
            "precision_vs_benign": round(cls_prec, 4),
            "recall": round(cls_rec, 4),
            "f1_vs_benign": round(cls_f1, 4),
        }

    out = {
        "seed": gt["seed"],
        "window_sec": WINDOW_SEC,
        "zeek_log_counts": {
            "conn": len(conn_logs),
            "dns": len(dns_logs),
            "http": len(http_logs),
        },
        "total_windows": len(windows),
        "window_counts_by_label": dict(class_counts),
        "sigma_rules": {
            "overall": binary_metrics(y_true_bin, sigma_bin),
            "per_class": sigma_per_class,
        },
        "isolation_forest": {
            "model": "sklearn.ensemble.IsolationForest(n_estimators=200, contamination='auto', random_state=42)",
            "overall": binary_metrics(y_true_bin, iforest_preds),
            "per_class": iforest_per_class,
        },
    }
    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
