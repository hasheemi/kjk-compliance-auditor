"""Drift detector tests (PRD FR-MON-05/06, Bagian 12.3, T-12)."""
import copy
import json

import pytest

from monitoring import drift_detector as dd
from conftest import at


def events_by_rule(doc):
    return {e["rule_id"]: e for e in doc["events"]}


def test_first_run_has_no_drift(results):  # T-12
    doc = dd.detect_drift(None, results("TC-01"), now=at())
    assert doc["events"] == [] and doc["previous_audit_id"] is None
    assert doc["first_run"] is True


def test_identical_audits_have_no_drift(results):
    doc = dd.detect_drift(results("TC-05"), results("TC-05", hours=1))
    assert doc["events"] == []
    assert doc["previous_audit_id"] == "20261215T030000Z-vm-kjk-01"
    assert doc["audit_id"] == "20261215T040000Z-vm-kjk-01"


def test_pass_to_fail_is_regression(results):  # T-13 drift part
    doc = dd.detect_drift(results("TC-01"), results("TC-05", hours=1))
    ev = events_by_rule(doc)
    assert list(ev) == ["PORT-001"]
    assert ev["PORT-001"] == {
        "rule_id": "PORT-001", "event_type": "status_changed", "direction": "regression",
        "previous_status": "PASS", "current_status": "FAIL",
        "previous_actual": [22], "current_actual": [22, 8080],
    }
    assert dd.regressions(doc) == {"PORT-001"}


def test_fail_to_pass_is_improvement(results):
    doc = dd.detect_drift(results("TC-08"), results("TC-01", hours=1))
    ev = events_by_rule(doc)
    assert {e["direction"] for e in ev.values()} == {"improvement"}
    assert set(ev) == {"SSH-001", "SSH-002"}
    assert dd.regressions(doc) == set()


def test_pass_to_error_is_regression_and_fail_to_error_is_info(results):
    doc = dd.detect_drift(results("TC-02"), results("TC-07", hours=1))
    ev = events_by_rule(doc)
    assert ev["SSH-001"]["direction"] == "info"          # FAIL -> ERROR
    assert ev["SSH-002"]["direction"] == "regression"    # PASS -> ERROR
    assert ev["SSH-002"]["current_actual"] is None


def test_actual_changed_with_same_status(results):
    prev = results("TC-05")
    cur = results("TC-05", hours=1)
    port = next(r for r in cur["results"] if r["rule_id"] == "PORT-001")
    port["actual"] = [22, 8080, 9000]
    ev = events_by_rule(dd.detect_drift(prev, cur))
    assert ev["PORT-001"]["event_type"] == "actual_changed"
    assert ev["PORT-001"]["direction"] == "info"


def test_key_order_does_not_cause_false_drift(results):  # PRD 12.3 canonical JSON
    prev = results("TC-03")
    cur = results("TC-03", hours=1)
    ssh2 = next(r for r in cur["results"] if r["rule_id"] == "SSH-002")
    ssh2["actual"] = dict(reversed(list(ssh2["actual"].items())))
    assert json.dumps(ssh2["actual"]) != json.dumps(
        next(r for r in prev["results"] if r["rule_id"] == "SSH-002")["actual"])
    assert dd.detect_drift(prev, cur)["events"] == []


def test_baseline_change_is_flagged_and_suppresses_regressions(results):
    doc = dd.detect_drift(results("TC-01"), results("TC-05", hours=1, baseline_version="1.1.0"))
    assert doc["baseline_changed"] is True
    assert events_by_rule(doc)["PORT-001"]["direction"] == "regression"
    assert dd.regressions(doc) == set()


def test_new_and_removed_rules(results):
    prev = results("TC-01")
    cur = copy.deepcopy(results("TC-01", hours=1))
    cur["results"] = [r for r in cur["results"] if r["rule_id"] != "PORT-001"]
    cur["results"].append({**cur["results"][0], "rule_id": "FW-001", "status": "FAIL"})
    ev = events_by_rule(dd.detect_drift(prev, cur))
    assert ev["FW-001"]["event_type"] == "new_rule"
    assert ev["PORT-001"]["event_type"] == "removed_rule"
    assert ev["PORT-001"]["current_status"] is None


def test_server_mismatch_is_an_error(results):
    with pytest.raises(ValueError, match="server_id mismatch"):
        dd.detect_drift(results("TC-01"), results("TC-01", hours=1, server_id="vm-other"))


def test_missing_fields_are_rejected(results):
    bad = results("TC-01")
    del bad["results"]
    with pytest.raises(ValueError, match="missing field"):
        dd.detect_drift(None, bad)


def test_rebaseline_doc_has_no_events(results):  # FR-MON-06
    doc = dd.rebaseline_doc(results("TC-05", hours=1), results("TC-01"))
    assert doc["events"] == [] and doc["rebaseline"] is True
    assert dd.regressions(doc) == set()


def test_outputs_match_schema(results, schema):
    v = schema("drift_events")
    for doc in (dd.detect_drift(None, results("TC-01")),
                dd.detect_drift(results("TC-01"), results("TC-08", hours=1)),
                dd.detect_drift(results("TC-02"), results("TC-07", hours=1)),
                dd.rebaseline_doc(results("TC-05"))):
        v.validate(doc)


def test_cli_detect_and_rebaseline(tmp_path, results):
    state, cur, out = tmp_path / "last.json", tmp_path / "cur.json", tmp_path / "drift.json"
    cur.write_text(json.dumps(results("TC-05", hours=1)))
    assert dd.main(["--previous", str(state), "--current", str(cur), "--out", str(out)]) == 0
    assert json.loads(out.read_text())["events"] == []          # first run, state missing
    assert not state.exists()                                   # detect never writes state
    assert dd.main(["--previous", str(state), "--current", str(cur), "--out", str(out),
                    "--rebaseline"]) == 0
    assert json.loads(state.read_text())["audit_id"] == "20261215T040000Z-vm-kjk-01"


def test_cli_missing_current_returns_2(tmp_path):
    assert dd.main(["--previous", str(tmp_path / "a"), "--current", str(tmp_path / "b"),
                    "--out", str(tmp_path / "c")]) == 2
