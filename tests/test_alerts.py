"""Alert system tests (PRD FR-MON-07/08, Bagian 12.4, T-13..T-15)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from monitoring import alert_system as al
from monitoring import drift_detector as dd
from conftest import at


def run(doc, prev, cur, hours):
    drift = dd.detect_drift(prev, cur, now=at(hours))
    return al.update_alerts(doc, cur, drift, now=at(hours))


def open_alerts(doc):
    return [a for a in doc["alerts"] if a["status"] == "open"]


def test_compliant_audit_creates_no_alert(results):
    doc, new, resolved = run(None, None, results("TC-01"), 0)
    assert doc == {"schema_version": "1.0", "alerts": []} and new == [] and resolved == []


def test_failure_on_first_run_is_compliance_failure(results):
    doc, new, _ = run(None, None, results("TC-05"), 0)
    assert [a["type"] for a in new] == ["compliance_failure"]
    a = new[0]
    assert a["alert_id"] == "alt-20261215T030000Z-PORT-001"
    assert a["severity"] == "high" and a["rule_id"] == "PORT-001" and a["status"] == "open"
    assert a["current_actual"] == [22, 8080] and a["previous_status"] is None
    assert "8080 (0.0.0.0, python3)" in a["description"]


def test_regression_creates_drift_regression(results):  # T-13
    doc, _, _ = run(None, None, results("TC-01"), 0)
    doc, new, _ = run(doc, results("TC-01"), results("TC-05", hours=1), 1)
    assert [(a["type"], a["rule_id"]) for a in new] == [("drift_regression", "PORT-001")]
    a = new[0]
    assert (a["previous_status"], a["current_status"]) == ("PASS", "FAIL")
    assert (a["previous_actual"], a["current_actual"]) == ([22], [22, 8080])


def test_repeated_failure_only_increments_occurrences(results):  # T-15
    doc, _, _ = run(None, None, results("TC-01"), 0)
    doc, _, _ = run(doc, results("TC-01"), results("TC-05", hours=1), 1)
    doc, new, resolved = run(doc, results("TC-05", hours=1), results("TC-05", hours=2), 2)
    assert new == [] and resolved == []
    [a] = open_alerts(doc)
    assert a["occurrences"] == 2 and a["last_seen_at"] == "2026-12-15T05:00:00Z"
    assert a["created_at"] == "2026-12-15T04:00:00Z"


def test_recovery_resolves_and_records(results):  # T-14
    doc, _, _ = run(None, None, results("TC-01"), 0)
    doc, _, _ = run(doc, results("TC-01"), results("TC-05", hours=1), 1)
    doc, new, resolved = run(doc, results("TC-05", hours=1), results("TC-01", hours=2), 2)
    assert [a["type"] for a in resolved] == ["drift_regression"]
    assert resolved[0]["resolved_at"] == "2026-12-15T05:00:00Z"
    assert [a["type"] for a in new] == ["recovery"]
    rec = new[0]
    assert rec["severity"] == "info" and rec["status"] == "resolved"
    assert (rec["previous_status"], rec["current_status"]) == ("FAIL", "PASS")
    assert open_alerts(doc) == []


def test_two_critical_failures_two_alerts(results):
    doc, new, _ = run(None, None, results("TC-08"), 0)
    assert sorted((a["rule_id"], a["severity"]) for a in new) == [("SSH-001", "critical"),
                                                                 ("SSH-002", "critical")]


def test_audit_error_one_per_server_then_closed(results):
    doc, new, _ = run(None, None, results("TC-01"), 0)
    doc, new, _ = run(doc, results("TC-01"), results("TC-07", hours=1), 1)
    errors = [a for a in new if a["type"] == "audit_error"]
    assert len(errors) == 1 and errors[0]["rule_id"] == "ALL" and errors[0]["severity"] == "high"
    assert "sshd -T failed" in errors[0]["description"]
    # PASS -> ERROR is also a drift regression for every rule (PRD 12.3)
    assert sorted(a["rule_id"] for a in new if a["type"] == "drift_regression") == [
        "PORT-001", "SSH-001", "SSH-002", "SUDO-001"]
    # second failing audit: no new audit_error, occurrences grows
    doc, new2, _ = run(doc, results("TC-01"), results("TC-07", hours=2), 2)
    assert [a for a in new2 if a["type"] == "audit_error"] == []
    assert errors[0]["occurrences"] == 2
    # good audit closes it
    doc, _, resolved = run(doc, results("TC-01"), results("TC-01", hours=3), 3)
    assert errors[0]["status"] == "resolved"
    assert errors[0] in resolved


def test_baseline_change_does_not_raise_drift_regression(results):
    doc, _, _ = run(None, None, results("TC-01"), 0)
    cur = results("TC-05", hours=1, baseline_version="1.1.0")
    doc, new, _ = run(doc, results("TC-01"), cur, 1)
    assert [a["type"] for a in new] == ["compliance_failure"]   # failure still reported


def test_rebaseline_does_not_raise_drift_regression(results):
    cur = results("TC-05", hours=1)
    doc, new, _ = al.update_alerts(None, cur, dd.rebaseline_doc(cur, results("TC-01")), now=at(1))
    assert [a["type"] for a in new] == ["compliance_failure"]


def test_removed_rule_resolves_its_alert(results):
    doc, _, _ = run(None, None, results("TC-05"), 0)
    cur = results("TC-01", hours=1)
    cur["results"] = [r for r in cur["results"] if r["rule_id"] != "PORT-001"]
    doc, new, resolved = run(doc, results("TC-05"), cur, 1)
    assert [a["rule_id"] for a in resolved] == ["PORT-001"] and new == []


def test_alert_ids_are_unique_in_same_second(results):
    doc, _, _ = run(None, None, results("TC-01"), 0)
    doc, _, _ = run(doc, results("TC-01"), results("TC-05", hours=1), 1)
    doc, _, _ = run(doc, results("TC-05", hours=1), results("TC-01", hours=1), 1)  # same timestamp
    ids = [a["alert_id"] for a in doc["alerts"]]
    assert len(ids) == len(set(ids)) == 2
    assert ids[1] == "alt-20261215T040000Z-PORT-001-2"


def test_retention_and_cap(results):
    doc = al.empty_log()
    for i in range(5):
        doc["alerts"].append({"alert_id": f"alt-old-{i}", "status": "resolved",
                              "last_seen_at": "2026-08-01T00:00:00Z"})
    for i in range(4):
        doc["alerts"].append({"alert_id": f"alt-new-{i}", "status": "resolved" if i else "open",
                              "last_seen_at": f"2026-12-1{i}T00:00:00Z"})
    removed = al.prune(doc, at(), max_alerts=2, retention_days=90)
    assert removed == 7
    assert [a["alert_id"] for a in doc["alerts"]] == ["alt-new-0", "alt-new-3"]  # open kept + newest


def test_server_mismatch_rejected(results):
    cur = results("TC-05")
    drift = dd.detect_drift(None, results("TC-05", server_id="other"))
    with pytest.raises(ValueError):
        al.update_alerts(None, cur, drift)


def test_outputs_match_schema(results, schema):
    v = schema("alert_logs")
    doc, _, _ = run(None, None, results("TC-02"), 0)          # first run already failing
    for i, (case_prev, case_cur) in enumerate([("TC-02", "TC-05"), ("TC-05", "TC-08"),
                                               ("TC-08", "TC-07"), ("TC-07", "TC-01")], start=1):
        doc, _, _ = run(doc, results(case_prev, hours=i - 1), results(case_cur, hours=i), i)
    v.validate(doc)
    assert {a["type"] for a in doc["alerts"]} == {"compliance_failure", "drift_regression",
                                                  "recovery", "audit_error"}


def test_webhook_failure_is_swallowed():
    assert al.notify_webhook([{"a": 1}], "http://127.0.0.1:9/none", timeout=0.5) is False
    assert al.notify_webhook([{"a": 1}], "file:///etc/passwd") is False
    assert al.notify_webhook([], "http://127.0.0.1:9/") is False


def test_webhook_posts_new_alerts():
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, format, *args):  # noqa: A002 - silence test server output
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=server.handle_request, daemon=True)
    t.start()
    ok = al.notify_webhook([{"alert_id": "x"}], f"http://127.0.0.1:{server.server_port}/hook")
    t.join(5)
    server.server_close()
    assert ok is True and received == [{"alerts": [{"alert_id": "x"}]}]


def test_cli_roundtrip(tmp_path, results, monkeypatch):
    monkeypatch.delenv("ALERT_WEBHOOK_URL", raising=False)
    cur, drift, alerts = tmp_path / "r.json", tmp_path / "d.json", tmp_path / "a.json"
    cur.write_text(json.dumps(results("TC-05")))
    args = ["--drift", str(drift), "--results", str(cur), "--alerts", str(alerts)]
    assert al.main(args) == 0
    assert al.main(args) == 0
    [a] = json.loads(alerts.read_text())["alerts"]
    assert a["occurrences"] == 2
