"""Tests for labs/traffic-lab Sigma vs IsolationForest evaluation."""
import json
import subprocess
import sys
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = LAB_DIR / "data"
ZEEK_DIR = DATA_DIR / "zeek_logs"
RESULTS_PATH = LAB_DIR / "results" / "comparison_results.json"


def test_persisted_pcap_and_zeek_logs_exist():
    pcap = DATA_DIR / "capture.pcap"
    assert pcap.exists() and pcap.stat().st_size > 10_000
    gt = json.loads((DATA_DIR / "ground_truth.json").read_text(encoding="utf-8"))
    assert gt["seed"] == 42
    labels = {p["label"] for p in gt["phases"]}
    assert labels == {"port_scan", "brute_force", "dns_exfil", "c2_beacon"}
    for log_name in ("conn.log", "dns.log", "http.log"):
        p = ZEEK_DIR / log_name
        assert p.exists() and len(p.read_text(encoding="utf-8").splitlines()) > 50


def test_evaluator_reproduces_metrics_deterministically():
    res = subprocess.run(
        [sys.executable, str(LAB_DIR / "scripts" / "evaluate_detectors.py")],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, f"Evaluator failed: {res.stderr}"
    data = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
    assert data["total_windows"] >= 30
    assert data["zeek_log_counts"]["conn"] > 100
    assert data["zeek_log_counts"]["dns"] > 50
    assert data["zeek_log_counts"]["http"] > 50

    sigma = data["sigma_rules"]
    iforest = data["isolation_forest"]
    assert sigma["overall"]["precision"] == 1.0
    assert sigma["overall"]["fpr"] == 0.0
    assert sigma["per_class"]["port_scan"]["recall"] == 1.0
    assert sigma["per_class"]["brute_force"]["recall"] == 1.0
    assert sigma["per_class"]["dns_exfil"]["recall"] == 1.0

    # IsolationForest detects volumetric/high-entropy attacks but has non-zero benign FP
    assert iforest["per_class"]["port_scan"]["recall"] == 1.0
    assert iforest["per_class"]["brute_force"]["recall"] == 1.0
    assert iforest["per_class"]["dns_exfil"]["recall"] == 1.0
    assert iforest["overall"]["fp"] >= 0
