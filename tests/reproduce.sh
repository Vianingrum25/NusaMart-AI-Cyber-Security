#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."
export PYTHONPATH=.
python3 tests/run_lab.py collect
python3 nusamart/train.py
python3 tests/run_lab.py baseline
python3 tests/run_lab.py redteam
python3 tests/run_lab.py tuned
python3 tests/evaluate.py
python3 tests/test_controls.py
python3 tests/extra_analysis.py
