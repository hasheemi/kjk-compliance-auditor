"""History index and monitor.process_audit tests (PRD FR-MON-04, FR-MON-09, Bagian 12.2)."""
import json

import pytest

from monitoring import history, monitor
from conftest import at


def scoring_for(res, score, cls):
    return {"audit_id": res["audit_id"], "weighted_score": score, "classification": cls}


def test_record_audit_writes_copy_and_entry(tmp_path, results, schema):
    res = results("TC-05")
    entry = history.record_audit(tmp_path, res, scoring_for(res, 79.41, "partially_compliant"),
                                 new_alerts=1, now=at())
    copy_path = tmp_path / entry["result_file"]
    assert entry["result_file"] == "servers/vm-kjk-01/history/audits/20261215T030000Z-vm-kjk-01.json"
    assert json.loads(copy_path.read_text()) == res
    assert entry["weighted_score"] == 79.41 and entry["classification"] == "partially_compliant"
    assert entry["summary"] == {"pass": 3, "fail": 1, "error": 0, "total": 4}
    schema("audit_history").validate(json.loads((tmp_path / "audit_history.json").read_text()))


def test_scoring_missing_or_mismatched_gives_null(tmp_path, results):
    res = results("TC-01")
    assert history.record_audit(tmp_path, res, None, now=at())["weighted_score"] is None
    other = scoring_for(results("TC-01", hours=1), 100.0, "compliant")
    assert history.record_audit(tmp_path, res, other, now=at())["classification"] is None


def test_same_audit_is_upserted_not_duplicated(tmp_path, results):
    res = results("TC-01")
    history.record_audit(tmp_path, res, now=at())
    history.record_audit(tmp_path, res, now=at(), new_alerts=3)
    runs = json.loads((tmp_path / "audit_history.json").read_text())["runs"]
    assert len(runs) == 1 and runs[0]["new_alerts"] == 3


def test_cap_and_retention_delete_old_copies(tmp_path, results):
    for h in range(5):
        history.record_audit(tmp_path, results("TC-01", hours=h), now=at(4), max_entries=3)
    runs = json.loads((tmp_path / "audit_history.json").read_text())["runs"]
    assert [r["audit_id"][:15] for r in runs] == ["20261215T050000", "20261215T060000", "20261215T070000"]
    files = sorted(p.name[:15] for p in (tmp_path / "servers/vm-kjk-01/history/audits").iterdir())
    assert files == ["20261215T050000", "20261215T060000", "20261215T070000"]
    # 90-day retention: cutoff = now - 90 days = 2026-12-15T11:00:00Z, so the runs that
    # finished 05:00-07:00 are dropped and the new 11:00 run is kept
    history.record_audit(tmp_path, results("TC-01", hours=8), now=at(hours=24 * 90 + 8))
    runs = json.loads((tmp_path / "audit_history.json").read_text())["runs"]
    assert [r["audit_id"][:15] for r in runs] == ["20261215T110000"]


def test_bad_audit_id_rejected(tmp_path, results):
    res = results("TC-01")
    res["audit_id"] = "../../etc/x"
    with pytest.raises(ValueError):
        history.record_audit(tmp_path, res, now=at())


def test_process_audit_first_run_and_regression(data_dir, results):
    s1 = monitor.process_audit(results("TC-01"), now=at())
    assert s1["first_run"] and s1["drift_events"] == 0 and s1["new_alerts"] == 0 and s1["state_updated"]
    s2 = monitor.process_audit(results("TC-05", hours=1), now=at(1))
    assert s2["regressions"] == ["PORT-001"] and s2["new_alerts"] == 1 and s2["open_alerts"] == 1
    drift = json.loads((data_dir / "servers/vm-kjk-01/latest/drift_events.json").read_text())
    assert drift["previous_audit_id"] == "20261215T030000Z-vm-kjk-01"
    state = json.loads((data_dir / "servers/vm-kjk-01/state/last_results.json").read_text())
    assert state["audit_id"] == "20261215T040000Z-vm-kjk-01"


def test_error_audit_keeps_previous_state(data_dir, results):
    monitor.process_audit(results("TC-05"), now=at())
    s = monitor.process_audit(results("TC-07", hours=1), now=at(1))
    assert s["state_updated"] is False
    state = json.loads((data_dir / "servers/vm-kjk-01/state/last_results.json").read_text())
    assert state["audit_id"] == "20261215T030000Z-vm-kjk-01"
    # next good audit compares against TC-05, not against the ERROR audit
    s = monitor.process_audit(results("TC-01", hours=2), now=at(2))
    assert s["regressions"] == [] and s["drift_events"] == 1   # PORT-001 FAIL -> PASS


def test_rebaseline_updates_state_without_drift_alert(data_dir, results):
    monitor.process_audit(results("TC-01"), now=at())
    s = monitor.process_audit(results("TC-05", hours=1, baseline_version="1.1.0"),
                              rebaseline=True, now=at(1))
    assert s["rebaseline"] and s["regressions"] == [] and s["drift_events"] == 0
    alerts = json.loads((data_dir / "alert_logs.json").read_text())["alerts"]
    assert [a["type"] for a in alerts] == ["compliance_failure"]


def test_log_lines_carry_audit_and_server_ids(data_dir, results):
    monitor.process_audit(results("TC-01"), now=at())
    monitor.process_audit(results("TC-07", hours=1), now=at(1))
    lines = [json.loads(x) for x in (data_dir.parent / "logs/audit.log").read_text().splitlines()]
    assert {x["event"] for x in lines} >= {"monitoring_finished", "drift_regression", "state_kept_previous"}
    assert all(x["server_id"] == "vm-kjk-01" and x["audit_id"].endswith("vm-kjk-01") for x in lines)


def test_cli_exit_codes(data_dir, tmp_path, results):
    good, bad = tmp_path / "good.json", tmp_path / "bad.json"
    good.write_text(json.dumps(results("TC-01")))
    bad.write_text(json.dumps(results("TC-07", hours=1)))
    assert monitor.main(["--results", str(good)]) == 0
    assert monitor.main(["--results", str(bad)]) == 1          # PRD FR-INT-04: partial success
    assert monitor.main(["--results", str(tmp_path / "missing.json")]) == 2
