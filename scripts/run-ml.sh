#!/usr/bin/env bash
# Runs the Python ML service on 127.0.0.1:8001.
# Usage: scripts/run-ml.sh
set -euo pipefail

cd "$(dirname "$0")/../ml-service"
if [ ! -x .venv/bin/python ]; then
  python3 -m venv .venv
  .venv/bin/pip install -r requirements.txt
fi
if [ ! -f data/training_findings.csv ]; then
  .venv/bin/python scripts/generate_dataset.py
fi
exec .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8001
