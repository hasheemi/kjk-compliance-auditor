"""Alert system (PRD FR-MON-07, FR-MON-08, Bagian 12.4, contract 10.12).

Turns one audit (compliance_results.json + drift_events.json) into alert
changes in alert_logs.json:

| Trigger                               | Type                 | Severity      |
|---------------------------------------|----------------------|---------------|
| FAIL with no open alert for the rule  | compliance_failure   | rule severity |
| PASS -> FAIL/ERROR (drift regression) | drift_regression     | rule severity |
| FAIL/ERROR -> PASS                    | recovery (closes the open alerts of that rule) | info |
| any ERROR in the audit                | audit_error (one per server, rule_id "ALL") | high |

Repeated failures do not create new alerts: the open alert's ``occurrences``
and ``last_seen_at`` are updated (dedupe per server_id, rule_id, type).

CLI (PRD Lampiran C):
    python monitoring/alert_system.py --drift <latest/drift_events.json> \
        --results <latest/compliance_results.json> --alerts <data/alert_logs.json>
Optional webhook: set ALERT_WEBHOOK_URL (off by default, never fails the pipeline).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from monitoring.common import (SCHEMA_VERSION, atomic_write_json, compact_ts, format_ts,  # noqa: E402
                               load_json, parse_ts, require_keys, utc_now)
from monitoring.drift_detector import regressions  # noqa: E402

MAX_ALERTS = 1000
RETENTION_DAYS = 90
FAILURE_TYPES = ("compliance_failure", "drift_regression")
ALL_RULES = "ALL"


def empty_log() -> dict:
    return {"schema_version": SCHEMA_VERSION, "alerts": []}


def _fmt(value: Any) -> str:
    if value is None:
        return "tidak tersedia"
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, separators=(", ", ": "))


class _AlertBook:
    """Index over the alert list for one update run."""

    def __init__(self, doc: dict, results: dict, now: datetime):
        self.doc = doc
        self.alerts: list[dict] = doc["alerts"]
        self.now = now
        self.now_ts = format_ts(now)
        self.server_id = results["server_id"]
        self.hostname = results.get("hostname")
        self.audit_id = results["audit_id"]
        self.ids = {a["alert_id"] for a in self.alerts}
        self.new: list[dict] = []
        self.resolved: list[dict] = []
        self.bumped: list[dict] = []

    def open_for(self, rule_id: str, types: tuple[str, ...]) -> list[dict]:
        return [a for a in self.alerts
                if a["status"] == "open" and a["server_id"] == self.server_id
                and a["rule_id"] == rule_id and a["type"] in types]

    def _new_id(self, rule_id: str) -> str:
        base = f"alt-{compact_ts(self.now)}-{rule_id}"
        alert_id, n = base, 2
        while alert_id in self.ids:
            alert_id, n = f"{base}-{n}", n + 1
        self.ids.add(alert_id)
        return alert_id

    def create(self, *, type_: str, severity: str, rule_id: str, title: str, description: str,
               previous_status=None, current_status=None, previous_actual=None,
               current_actual=None, resolved: bool = False) -> dict:
        alert = {
            "alert_id": self._new_id(rule_id),
            "type": type_,
            "severity": severity,
            "server_id": self.server_id,
            "hostname": self.hostname,
            "rule_id": rule_id,
            "title": title,
            "description": description,
            "previous_status": previous_status,
            "current_status": current_status,
            "previous_actual": previous_actual,
            "current_actual": current_actual,
            "audit_id": self.audit_id,
            "created_at": self.now_ts,
            "last_seen_at": self.now_ts,
            "occurrences": 1,
            "status": "resolved" if resolved else "open",
            "resolved_at": self.now_ts if resolved else None,
        }
        self.alerts.append(alert)
        self.new.append(alert)
        return alert

    def bump(self, alert: dict, result: dict | None = None) -> None:
        alert["occurrences"] += 1
        alert["last_seen_at"] = self.now_ts
        if result is not None:
            alert["current_status"] = result["status"]
            alert["current_actual"] = result.get("actual")
        self.bumped.append(alert)

    def resolve(self, alert: dict, result: dict | None = None) -> None:
        alert["status"] = "resolved"
        alert["resolved_at"] = self.now_ts
        alert["last_seen_at"] = self.now_ts
        if result is not None:
            alert["current_status"] = result["status"]
            alert["current_actual"] = result.get("actual")
        self.resolved.append(alert)


def _drift_events(drift: dict | None) -> dict[str, dict]:
    if not drift or drift.get("rebaseline"):
        return {}
    return {e["rule_id"]: e for e in drift.get("events", [])}


def update_alerts(alert_doc: dict | None, results: dict, drift: dict | None = None,
                  now: datetime | None = None, max_alerts: int = MAX_ALERTS,
                  retention_days: int = RETENTION_DAYS) -> tuple[dict, list[dict], list[dict]]:
    """Apply one audit to the alert log. Returns (alert_doc, new_alerts, resolved_alerts)."""
    require_keys(results, ("audit_id", "server_id", "results"), "compliance_results")
    if drift is not None and drift.get("server_id") not in (None, results["server_id"]):
        raise ValueError("drift_events.server_id does not match compliance_results.server_id")
    doc = alert_doc if alert_doc is not None else empty_log()
    doc.setdefault("schema_version", SCHEMA_VERSION)
    doc.setdefault("alerts", [])
    book = _AlertBook(doc, results, now or utc_now())
    regressed = regressions(drift)
    events = _drift_events(drift)

    for r in results["results"]:
        rid, status = r["rule_id"], r["status"]
        ev = events.get(rid, {})
        if rid in regressed:                                  # PASS -> FAIL/ERROR
            existing = book.open_for(rid, ("drift_regression",))
            if existing:
                for a in existing:
                    book.bump(a, r)
            else:
                book.create(
                    type_="drift_regression", severity=r.get("severity", "high"), rule_id=rid,
                    title=r.get("title", rid),
                    description=(f"Configuration drift terdeteksi pada {rid} ({r.get('title', rid)}): "
                                 f"status {ev.get('previous_status')} -> {status}, nilai "
                                 f"{_fmt(ev.get('previous_actual'))} -> {_fmt(r.get('actual'))}."),
                    previous_status=ev.get("previous_status"), current_status=status,
                    previous_actual=ev.get("previous_actual"), current_actual=r.get("actual"))
        elif status == "FAIL":
            existing = book.open_for(rid, FAILURE_TYPES)
            if existing:
                for a in existing:
                    book.bump(a, r)
            else:
                evidence = f" Bukti: {r['evidence']}." if r.get("evidence") else ""
                book.create(
                    type_="compliance_failure", severity=r.get("severity", "high"), rule_id=rid,
                    title=r.get("title", rid),
                    description=(f"Pelanggaran kebijakan {rid} ({r.get('title', rid)}): nilai aktual "
                                 f"{_fmt(r.get('actual'))}, seharusnya {_fmt(r.get('expected'))}."
                                 f"{evidence}"),
                    previous_status=ev.get("previous_status"), current_status=status,
                    previous_actual=ev.get("previous_actual"), current_actual=r.get("actual"))
        elif status == "PASS":
            closed = book.open_for(rid, FAILURE_TYPES)
            for a in closed:
                book.resolve(a, r)
            improved = ev.get("event_type") == "status_changed" and ev.get("direction") == "improvement"
            if closed or improved:
                prev_status = ev.get("previous_status") or (closed[0]["current_status"] if closed else None)
                prev_actual = ev.get("previous_actual") if ev else (closed[0]["current_actual"] if closed else None)
                book.create(
                    type_="recovery", severity="info", rule_id=rid, title=r.get("title", rid),
                    description=(f"{rid} ({r.get('title', rid)}) kembali PASS; "
                                 f"{len(closed)} alert terbuka ditutup."),
                    previous_status=prev_status, current_status="PASS",
                    previous_actual=prev_actual, current_actual=r.get("actual"), resolved=True)
        # ERROR without a regression: covered by the server-level audit_error alert below.

    errors = [r for r in results["results"] if r["status"] == "ERROR"]
    open_errors = book.open_for(ALL_RULES, ("audit_error",))
    if errors or results.get("overall_status") == "error":
        detail = "; ".join(f"{r['rule_id']}: {r.get('error') or 'tidak diketahui'}" for r in errors)
        if open_errors:
            for a in open_errors:
                book.bump(a)
                a["current_status"] = "ERROR"
                a["description"] = f"Audit tidak dapat mengevaluasi {len(errors)} rule: {detail}"
        else:
            book.create(type_="audit_error", severity="high", rule_id=ALL_RULES, title="Audit error",
                        description=f"Audit tidak dapat mengevaluasi {len(errors)} rule: {detail}",
                        current_status="ERROR",
                        current_actual=[r["rule_id"] for r in errors])
    else:
        for a in open_errors:
            book.resolve(a)
            a["current_status"] = results.get("overall_status")

    for rid, ev in events.items():                           # rules dropped from the baseline
        if ev["event_type"] == "removed_rule":
            for a in book.open_for(rid, FAILURE_TYPES):
                book.resolve(a)

    prune(doc, book.now, max_alerts, retention_days)
    return doc, book.new, book.resolved


def prune(doc: dict, now: datetime, max_alerts: int = MAX_ALERTS,
          retention_days: int = RETENTION_DAYS) -> int:
    """Drop alerts not seen for ``retention_days`` and cap the list (open alerts kept first)."""
    cutoff = now - timedelta(days=retention_days)
    alerts = [a for a in doc["alerts"] if parse_ts(a["last_seen_at"]) >= cutoff]
    if len(alerts) > max_alerts:
        newest_first = sorted(alerts, key=lambda a: a["last_seen_at"], reverse=True)
        keep = [a for a in newest_first if a["status"] == "open"][:max_alerts]
        keep += [a for a in newest_first if a["status"] != "open"][:max_alerts - len(keep)]
        kept_ids = {a["alert_id"] for a in keep}
        alerts = [a for a in alerts if a["alert_id"] in kept_ids]
    removed = len(doc["alerts"]) - len(alerts)
    doc["alerts"] = alerts
    return removed


def notify_webhook(alerts: list[dict], url: str | None, timeout: float = 5.0) -> bool:
    """POST new alerts as JSON to ``url`` (PRD 12.4 optional extension). Never raises."""
    if not url or not alerts or not url.startswith(("http://", "https://")):
        return False
    body = json.dumps({"alerts": alerts}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (scheme checked)
            return 200 <= resp.status < 300
    except Exception:  # noqa: BLE001 - a webhook failure must not fail the pipeline
        return False


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Create/update/resolve alerts from one audit.")
    ap.add_argument("--drift", required=True, help="latest/drift_events.json (may be missing)")
    ap.add_argument("--results", required=True, help="latest/compliance_results.json")
    ap.add_argument("--alerts", required=True, help="data/alert_logs.json")
    args = ap.parse_args(argv)
    try:
        results = load_json(args.results)
        if results is None:
            print(f"error: {args.results} not found", file=sys.stderr)
            return 2
        doc, new, resolved = update_alerts(load_json(args.alerts), results, load_json(args.drift))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    atomic_write_json(args.alerts, doc)
    sent = notify_webhook(new, os.environ.get("ALERT_WEBHOOK_URL"))
    print(json.dumps({"new_alerts": len(new), "resolved_alerts": len(resolved),
                      "open_alerts": sum(a["status"] == "open" for a in doc["alerts"]),
                      "webhook_sent": sent}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
