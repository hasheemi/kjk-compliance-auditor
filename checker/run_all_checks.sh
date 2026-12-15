#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "== checker files =="
find checker -maxdepth 3 -type f | sort

echo
echo "== test cases =="
./checker/run_test_cases.sh

echo
echo "== syntax check =="
python3 -m py_compile checker/compliance_checker.py checker/checks/*.py
echo "OK"

echo
echo "== pytest =="
python3 -m pytest -q checker/tests/test_checks.py
