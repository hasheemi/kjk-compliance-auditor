"""Configuration drift detection (PRD FR-MON-05, FR-MON-06, Bagian 12.3, contract 10.13).

Compares the last good audit (state/last_results.json) with the current
compliance_results.json, rule by rule, and writes drift_events.json.

CLI (PRD Lampiran C):
    python monitoring/drift_detector.py --previous <state/last_results.json> \
        --current <latest/compliance_results.json> --out <latest/drift_events.json> [--rebaseline]
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from monitoring.common import (SCHEMA_VERSION, atomic_write_json, canonical, format_ts,  # noqa: E402
                               load_json, require_keys, utc_now)

FAILING = {"FAIL", "ERROR"}
RESULT_KEYS = ("audit_id", "server_id", "results")


def _direction(previous_status: str, current_status: str) -> str:
    if previous_status == "PASS" and current_status in FAILING:
        return "regression"
    if previous_status in FAILING and current_status == "PASS":
        return "improvement"
    return "info"  # e.g. FAIL <-> ERROR


def _event(rule_id, event_type, direction, prev, cur) -> dict:
    return {
        "rule_id": rule_id,
        "event_type": event_type,
        "direction": direction,
        "previous_status": prev.get("status") if prev else None,
        "current_status": cur.get("status") if cur else None,
        "previous_actual": prev.get("actual") if prev else None,
        "current_actual": cur.get("actual") if cur else None,
    }


def _empty_doc(current: dict, previous: dict | None, now: datetime | None) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "audit_id": current["audit_id"],
        "server_id": current["server_id"],
        "previous_audit_id": previous.get("audit_id") if previous else None,
        "generated_at": format_ts(now or utc_now()),
        "baseline_changed": False,
        "events": [],
    }


def detect_drift(previous: dict | None, current: dict, now: datetime | None = None) -> dict:
    """Return a drift_events document. ``previous`` is None on the first run (no drift)."""
    require_keys(current, RESULT_KEYS, "current compliance_results")
    doc = _empty_doc(current, previous, now)
    if previous is None:
        doc["first_run"] = True
        return doc
    require_keys(previous, RESULT_KEYS, "previous compliance_results")
    if previous["server_id"] != current["server_id"]:
        raise ValueError(f"server_id mismatch: previous {previous['server_id']!r}, "
                         f"current {current['server_id']!r}")

    prev_version, cur_version = previous.get("baseline_version"), current.get("baseline_version")
    doc["baseline_changed"] = bool(prev_version and cur_version and prev_version != cur_version)

    prev_rules = {r["rule_id"]: r for r in previous["results"]}
    cur_rules = {r["rule_id"]: r for r in current["results"]}
    order = list(cur_rules) + [rid for rid in prev_rules if rid not in cur_rules]

    for rid in order:
        prev, cur = prev_rules.get(rid), cur_rules.get(rid)
        if prev is None:
            doc["events"].append(_event(rid, "new_rule", "info", None, cur))
        elif cur is None:
            doc["events"].append(_event(rid, "removed_rule", "info", prev, None))
        elif prev["status"] != cur["status"]:
            doc["events"].append(_event(rid, "status_changed",
                                        _direction(prev["status"], cur["status"]), prev, cur))
        elif canonical(prev.get("actual")) != canonical(cur.get("actual")):
            doc["events"].append(_event(rid, "actual_changed", "info", prev, cur))
    return doc


def rebaseline_doc(current: dict, previous: dict | None = None, now: datetime | None = None) -> dict:
    """Drift document for a deliberate rebaseline: no events, so no drift alerts (FR-MON-06)."""
    require_keys(current, RESULT_KEYS, "current compliance_results")
    doc = _empty_doc(current, previous, now)
    doc["rebaseline"] = True
    if previous:
        doc["baseline_changed"] = previous.get("baseline_version") != current.get("baseline_version")
    return doc


def regressions(drift: dict | None) -> set[str]:
    """Rule IDs with a PASS -> FAIL/ERROR transition that should raise drift_regression.

    Suppressed when the baseline changed or on rebaseline (PRD 12.3: no mass drift alerts).
    """
    if not drift or drift.get("baseline_changed") or drift.get("rebaseline"):
        return set()
    return {e["rule_id"] for e in drift.get("events", [])
            if e["event_type"] == "status_changed" and e["direction"] == "regression"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Detect configuration drift between two audits.")
    ap.add_argument("--previous", required=True, help="state/last_results.json (may not exist yet)")
    ap.add_argument("--current", required=True, help="latest/compliance_results.json")
    ap.add_argument("--out", required=True, help="latest/drift_events.json")
    ap.add_argument("--rebaseline", action="store_true",
                    help="copy current results to --previous without drift events")
    args = ap.parse_args(argv)

    try:
        current = load_json(args.current)
        if current is None:
            print(f"error: {args.current} not found", file=sys.stderr)
            return 2
        previous = load_json(args.previous)
        if args.rebaseline:
            doc = rebaseline_doc(current, previous)
            atomic_write_json(args.previous, current)
        else:
            doc = detect_drift(previous, current)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    atomic_write_json(args.out, doc)
    print(json.dumps({"audit_id": doc["audit_id"], "events": len(doc["events"]),
                      "regressions": sorted(regressions(doc)),
                      "baseline_changed": doc["baseline_changed"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
