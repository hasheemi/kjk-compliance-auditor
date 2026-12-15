#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECKER="$ROOT/checker/compliance_checker.py"
BASELINE="$ROOT/policy/baseline.json"
TEST_CASES="$ROOT/policy/test_cases.json"
OUT_DIR="${OUT_DIR:-/tmp/kjk-tc}"
PYTHON_BIN="${PYTHON_BIN:-python3}"

mkdir -p "$OUT_DIR"

"$PYTHON_BIN" - "$TEST_CASES" "$OUT_DIR" <<'PY'
import json
import pathlib
import sys

test_cases = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
cases = json.loads(test_cases.read_text(encoding="utf-8"))["cases"]
for case in cases:
    (out_dir / f"{case['case_id']}.json").write_text(
        json.dumps(case["facts"], indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
print(f"fixture: {len(cases)} case di {out_dir}")
PY

failed=0
for case in TC-01 TC-02 TC-03 TC-04 TC-05 TC-06 TC-07 TC-08; do
  echo "=== $case ==="
  set +e
  "$PYTHON_BIN" "$CHECKER" \
    --baseline "$BASELINE" \
    --facts "$OUT_DIR/${case}.json" \
    --no-ssh \
    --out "$OUT_DIR/${case}-result.json" >/dev/null 2>"$OUT_DIR/${case}.err"
  rc=$?
  set -e
  if [[ $rc -ne 0 && $rc -ne 1 ]]; then
    echo "FAIL $case checker exit $rc: $(tr '\n' ' ' < "$OUT_DIR/${case}.err")"
    failed=1
    continue
  fi

  "$PYTHON_BIN" - "$TEST_CASES" "$OUT_DIR" "$case" <<'PY' || failed=1
import json
import pathlib
import sys

test_cases = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
case_id = sys.argv[3]
case = next(c for c in json.loads(test_cases.read_text(encoding="utf-8"))["cases"] if c["case_id"] == case_id)
result = json.loads((out_dir / f"{case_id}-result.json").read_text(encoding="utf-8"))
actual = {r["rule_id"]: r["status"] for r in result["results"]}
ok = actual == case["expected_status"]
print(("OK   " if ok else "FAIL ") + case_id + " " + json.dumps(actual))
raise SystemExit(0 if ok else 1)
PY
done

exit "$failed"
