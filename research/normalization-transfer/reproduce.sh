#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PY=python3
if [ -n "$PYTHON" ]; then PY="$PYTHON"; fi
echo "[1/3] Running unit tests..."
"$PY" -m pytest -q tests/
echo "[2/3] Running revised 10-seed benchmark on Sysmon, BGL, and HDFS..."
"$PY" src/run_v2.py "$@"
echo "[3/3] Generating paper and complete metrics CSV..."
"$PY" src/build_v2_paper.py
echo "Done. Results: results/v2_results.json and results/v2_metrics.csv."
