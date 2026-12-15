"""Stand-in for integration/run_audit.py (Viko) used in monitoring tests and local demos.

Each run takes the next case from $FAKE_AUDIT_QUEUE (a JSON file holding a list
of case IDs such as ["TC-01", "TC-05"]), builds its compliance_results.json with
build_fixtures.py, writes it to data/servers/<id>/latest/, and runs the
monitoring step exactly like the real pipeline should (PRD 12.2 steps 3d-3h).

Local demo:
    export COMPLIANCE_DATA_DIR=/tmp/demo/data COMPLIANCE_LOG_DIR=/tmp/demo/logs
    echo '["TC-01","TC-05","TC-05","TC-01"]' > /tmp/demo/queue.json
    FAKE_AUDIT_QUEUE=/tmp/demo/queue.json COMPLIANCE_PIPELINE=$PWD/tests/fixtures/monitoring/fake_run_audit.py \
        python monitoring/scheduler.py run-once        # repeat 4x
"""
from __future__ import annotations

import json
import os
import sys
from datetime import timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[2]))

import build_fixtures  # noqa: E402
from monitoring.common import atomic_write_json, data_dir, server_dir  # noqa: E402
from monitoring.monitor import process_audit  # noqa: E402


def main() -> int:
    if os.environ.get("COMPLIANCE_PIPELINE_LOCK_HELD") != "1":
        print("warning: not started by scheduler.py run-once (no lock held)", file=sys.stderr)
    queue_path = Path(os.environ["FAKE_AUDIT_QUEUE"])
    queue = json.loads(queue_path.read_text())
    if not queue:
        print("queue empty", file=sys.stderr)
        return 2
    case_id, rest = queue[0], queue[1:]
    done_path = queue_path.with_suffix(".done")
    done = json.loads(done_path.read_text()) if done_path.exists() else []
    # one simulated hour per audit, so every run gets a distinct audit_id
    started = build_fixtures.DEFAULT_START + timedelta(hours=len(done))
    results = build_fixtures.build_results(case_id, started)
    base = data_dir()
    atomic_write_json(server_dir(base, results["server_id"]) / "latest" / "compliance_results.json", results)
    summary = process_audit(results, base_dir=base, rebaseline="--rebaseline" in sys.argv[1:])

    done.append({"case": case_id, **summary})
    done_path.write_text(json.dumps(done, indent=2))
    queue_path.write_text(json.dumps(rest))
    return 1 if results["overall_status"] == "error" else 0


if __name__ == "__main__":
    sys.exit(main())
