#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
echo "[1/2] Running unit tests..."
python3 -m pytest -q tests/
echo "[2/2] Running full 10-seed normalization-transfer benchmark..."
PYTHONPATH=. python3 src/run_experiments.py
echo "Done. Results in results/experiment_results.json and figures/."
