"""End-to-end monitoring scenario on fixtures (PRD T-12..T-15, demo runbook 17.5 steps 2-6).

scheduler.py run-once  ->  fake_run_audit.py (stand-in for run_audit.py)  ->  monitor.process_audit
"""
import json

from monitoring import scheduler
from conftest import REPO_ROOT

PIPELINE = REPO_ROOT / "tests" / "fixtures" / "monitoring" / "fake_run_audit.py"


def test_compliant_regression_repeat_recovery_error_cycle(data_dir, tmp_path, monkeypatch, schema):
    queue = tmp_path / "queue.json"
    sequence = ["TC-01", "TC-05", "TC-05", "TC-01", "TC-07", "TC-01"]
    queue.write_text(json.dumps(sequence))
    monkeypatch.setenv("FAKE_AUDIT_QUEUE", str(queue))

    codes = [scheduler.run_once(pipeline=PIPELINE) for _ in sequence]
    assert codes == [0, 0, 0, 0, 1, 0]          # TC-07 has ERROR -> partial success (exit 1)

    done = json.loads(queue.with_suffix(".done").read_text())
    s = {i: d for i, d in enumerate(done)}
    assert s[0]["first_run"] and s[0]["new_alerts"] == 0                            # T-12
    assert s[1]["regressions"] == ["PORT-001"] and s[1]["new_alerts"] == 1          # T-13
    assert s[2]["new_alerts"] == 0 and s[2]["drift_events"] == 0                    # T-15
    assert s[3]["resolved_alerts"] == 1 and s[3]["new_alerts"] == 1                 # T-14 (recovery)
    assert s[4]["state_updated"] is False and "SSH-001" in s[4]["regressions"]      # audit error
    assert s[5]["open_alerts"] == 0                                                 # all closed again

    alerts = json.loads((data_dir / "alert_logs.json").read_text())
    schema("alert_logs").validate(alerts)
    port = [a for a in alerts["alerts"] if a["rule_id"] == "PORT-001" and a["type"] == "drift_regression"]
    assert port[0]["occurrences"] == 2 and port[0]["status"] == "resolved"
    assert [a["status"] for a in alerts["alerts"]].count("open") == 0
    assert {a["type"] for a in alerts["alerts"]} == {"drift_regression", "recovery", "audit_error"}

    hist = json.loads((data_dir / "audit_history.json").read_text())
    schema("audit_history").validate(hist)
    assert len(hist["runs"]) == 6
    for run in hist["runs"]:
        assert (data_dir / run["result_file"]).exists()

    drift = json.loads((data_dir / "servers/vm-kjk-01/latest/drift_events.json").read_text())
    schema("drift_events").validate(drift)
    # the last good reference is the final TC-01, not the ERROR audit
    state = json.loads((data_dir / "servers/vm-kjk-01/state/last_results.json").read_text())
    assert state["audit_id"] == hist["runs"][-1]["audit_id"]

    st = scheduler.status(cron_file=tmp_path / "none")
    assert st["last_audit"]["audit_id"] == state["audit_id"] and st["open_alerts"] == 0

    events = [json.loads(x)["event"] for x in (data_dir.parent / "logs/audit.log").read_text().splitlines()]
    assert events.count("run_started") == 6 and events.count("monitoring_finished") == 6
