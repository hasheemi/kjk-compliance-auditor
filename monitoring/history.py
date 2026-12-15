"""Audit history (PRD FR-MON-04, contract 10.11).

* full copy of each audit:  data/servers/<server_id>/history/audits/<audit_id>.json
* index of runs:            data/audit_history.json  (max 500 entries and 90 days)

``result_file`` in the index is relative to the data directory.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

from monitoring.common import (SCHEMA_VERSION, atomic_write_json, load_json, parse_ts,
                               require_keys, server_dir, utc_now)

MAX_ENTRIES = 500
RETENTION_DAYS = 90
INDEX_NAME = "audit_history.json"


def _safe_name(audit_id: str) -> str:
    if not audit_id or "/" in audit_id or audit_id.startswith("."):
        raise ValueError(f"invalid audit_id: {audit_id!r}")
    return audit_id


def history_file(base: Path, server_id: str, audit_id: str) -> Path:
    return server_dir(base, server_id) / "history" / "audits" / f"{_safe_name(audit_id)}.json"


def record_audit(base: Path | str, results: dict, scoring: dict | None = None, *,
                 new_alerts: int = 0, resolved_alerts: int = 0, now: datetime | None = None,
                 max_entries: int = MAX_ENTRIES, retention_days: int = RETENTION_DAYS) -> dict:
    """Store the audit copy, upsert its index entry, prune old runs. Returns the entry."""
    base = Path(base)
    require_keys(results, ("audit_id", "server_id", "started_at", "finished_at", "results"),
                 "compliance_results")
    server_id, audit_id = results["server_id"], results["audit_id"]
    copy_path = history_file(base, server_id, audit_id)
    atomic_write_json(copy_path, results)

    # weighted_score/classification come from Izhar's scoring engine; never recomputed here.
    score = scoring if scoring is not None and scoring.get("audit_id") == audit_id else {}
    entry = {
        "audit_id": audit_id,
        "server_id": server_id,
        "hostname": results.get("hostname"),
        "started_at": results["started_at"],
        "finished_at": results["finished_at"],
        "result_file": copy_path.relative_to(base).as_posix(),
        "summary": results.get("summary"),
        "weighted_score": score.get("weighted_score"),
        "classification": score.get("classification"),
        "new_alerts": new_alerts,
        "resolved_alerts": resolved_alerts,
    }

    index_path = base / INDEX_NAME
    index = load_json(index_path) or {"schema_version": SCHEMA_VERSION, "runs": []}
    runs = [r for r in index.get("runs", []) if r["audit_id"] != audit_id] + [entry]
    runs.sort(key=lambda r: r["started_at"])
    runs = _prune(base, runs, now or utc_now(), max_entries, retention_days)
    atomic_write_json(index_path, {"schema_version": SCHEMA_VERSION, "runs": runs})
    return entry


def _prune(base: Path, runs: list[dict], now: datetime, max_entries: int,
           retention_days: int) -> list[dict]:
    cutoff = now - timedelta(days=retention_days)
    keep = [r for r in runs if parse_ts(r["finished_at"]) >= cutoff]
    keep = keep[-max_entries:] if max_entries > 0 else []
    kept_ids = {r["audit_id"] for r in keep}
    servers_root = (base / "servers").resolve()
    for r in runs:
        if r["audit_id"] in kept_ids:
            continue
        path = (base / r["result_file"]).resolve()
        if servers_root in path.parents:          # never delete outside data/servers/
            path.unlink(missing_ok=True)
    return keep


def latest_run(base: Path | str, server_id: str | None = None) -> dict | None:
    runs = (load_json(Path(base) / INDEX_NAME) or {}).get("runs", [])
    if server_id:
        runs = [r for r in runs if r["server_id"] == server_id]
    return runs[-1] if runs else None
