"""Monitoring step of the pipeline for one server (PRD Bagian 12.2, steps 3d-3h).

This is the single entry point Viko's integration/run_audit.py should call after
the checker (and scoring) have written latest/compliance_results.json:

    from monitoring.monitor import process_audit
    summary = process_audit(results, scoring=scoring, base_dir=data_dir)

It writes:
  data/servers/<id>/latest/drift_events.json
  data/alert_logs.json
  data/servers/<id>/history/audits/<audit_id>.json + data/audit_history.json
  data/servers/<id>/state/last_results.json   (only when the audit had no ERROR)
  logs/audit.log                               (JSON lines)

CLI:
    python monitoring/monitor.py --results <compliance_results.json> [--scoring <scoring_results.json>]
        [--data-dir <data>] [--rebaseline]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from monitoring import alert_system, drift_detector, history  # noqa: E402
from monitoring.common import (atomic_write_json, data_dir, load_json, log_event,  # noqa: E402
                               server_dir, utc_now)


def state_path(base: Path, server_id: str) -> Path:
    return server_dir(base, server_id) / "state" / "last_results.json"


def process_audit(results: dict, scoring: dict | None = None, *, base_dir: Path | str | None = None,
                  rebaseline: bool = False, now: datetime | None = None,
                  log_path: Path | str | None = None) -> dict:
    """Run drift detection, alerts, history and state update for one audit. Returns a summary."""
    base = Path(base_dir) if base_dir else data_dir()
    now = now or utc_now()
    server_id, audit_id = results["server_id"], results["audit_id"]
    sdir = server_dir(base, server_id)
    spath = state_path(base, server_id)
    previous = load_json(spath)

    if rebaseline:
        drift = drift_detector.rebaseline_doc(results, previous, now=now)
    else:
        drift = drift_detector.detect_drift(previous, results, now=now)
    atomic_write_json(sdir / "latest" / "drift_events.json", drift)
    regressed = sorted(drift_detector.regressions(drift))

    alerts_path = base / "alert_logs.json"
    alert_doc, new, resolved = alert_system.update_alerts(load_json(alerts_path), results, drift, now=now)
    atomic_write_json(alerts_path, alert_doc)

    history.record_audit(base, results, scoring, new_alerts=len(new),
                         resolved_alerts=len(resolved), now=now)

    # State is the last *good* audit: an audit with ERROR must not become the
    # reference, otherwise the next good audit would look like mass "improvement".
    had_error = results.get("overall_status") == "error" or any(
        r["status"] == "ERROR" for r in results["results"])
    state_updated = not had_error
    if state_updated:
        atomic_write_json(spath, results)

    webhook_sent = alert_system.notify_webhook(new, os.environ.get("ALERT_WEBHOOK_URL"))

    summary = {
        "audit_id": audit_id,
        "server_id": server_id,
        "first_run": previous is None,
        "rebaseline": rebaseline,
        "baseline_changed": drift["baseline_changed"],
        "drift_events": len(drift["events"]),
        "regressions": regressed,
        "new_alerts": len(new),
        "resolved_alerts": len(resolved),
        "open_alerts": sum(a["status"] == "open" for a in alert_doc["alerts"]),
        "state_updated": state_updated,
        "webhook_sent": webhook_sent,
    }
    for rid in regressed:
        log_event("warning", "monitoring", "drift_regression", audit_id=audit_id,
                  server_id=server_id, log_path=log_path, now=now, rule_id=rid)
    if not state_updated:
        log_event("warning", "monitoring", "state_kept_previous", audit_id=audit_id,
                  server_id=server_id, log_path=log_path, now=now,
                  reason="audit contains ERROR")
    log_event("info", "monitoring", "monitoring_finished", audit_id=audit_id, server_id=server_id,
              log_path=log_path, now=now,
              **{k: v for k, v in summary.items() if k not in ("audit_id", "server_id")})
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Drift + alerts + history + state for one audit.")
    ap.add_argument("--results", required=True, help="latest/compliance_results.json")
    ap.add_argument("--scoring", help="latest/scoring_results.json (optional)")
    ap.add_argument("--data-dir", help="data directory (default $COMPLIANCE_DATA_DIR or <app>/data)")
    ap.add_argument("--rebaseline", action="store_true",
                    help="accept the current audit as the new reference without drift alerts")
    args = ap.parse_args(argv)
    try:
        results = load_json(args.results)
        if results is None:
            print(f"error: {args.results} not found", file=sys.stderr)
            return 2
        scoring = load_json(args.scoring) if args.scoring else None
        summary = process_audit(results, scoring, base_dir=args.data_dir, rebaseline=args.rebaseline)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(summary))
    return 1 if not summary["state_updated"] else 0


if __name__ == "__main__":
    sys.exit(main())
