#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PY="${PYTHON:-python3}"
echo "[1/3] Running unit tests..."
"$PY" -m pytest -q tests/
echo "[2/3] Running benchmark..."
"$PY" src/run_v2.py "$@"
echo "[3/3] Generating metrics CSV..."
"$PY" src/build_v2_paper.py
echo "Done."
