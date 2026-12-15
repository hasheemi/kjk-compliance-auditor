#!/usr/bin/env python3
"""Unified Compliance Auditor pipeline orchestrator (PRD Section 12.2).

Sequence per enabled server:
  1. Checker (checker/compliance_checker.py) -> servers/<id>/latest/compliance_results.json
  2. Scoring (risk_analysis/risk_analys/scoring_engine.py) -> servers/<id>/latest/scoring_results.json
  3. Risk prioritization (risk_analysis/risk_analys/risk_prioritization.py) -> servers/<id>/latest/risk_priorities.json
  4. Monitoring (monitoring/monitor.py) -> drift_events.json, alert_logs.json, audit_history.json, state, audit.log
  5. Aggregate flat dashboard files in <data_dir>/ for Dashboard (dashboard/app.py).

Exit codes (PRD FR-INT-04):
  0 = full success
  1 = partial success (at least one audit ERROR)
  2 = pipeline/configuration failure
"""
from __future__ import annotations

import argparse
from contextlib import nullcontext
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from monitoring.common import log_event  # noqa: E402
from monitoring.monitor import process_audit  # noqa: E402
from risk_analysis.risk_analys.risk_prioritization import prioritize_risks  # noqa: E402
from risk_analysis.risk_analys.scoring_engine import (  # noqa: E402
    compute_scores,
    load_baseline as load_scoring_baseline,
)

LOCK_ENV = "COMPLIANCE_PIPELINE_LOCK_HELD"
SCHEMA_VERSION = "1.0"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_json(path: Path, payload: Dict[str, Any], mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _load_json(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _acquire_lock(lock_path: Path):
    if fcntl is None or os.environ.get(LOCK_ENV) == "1":
        return nullcontext(True)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = lock_path.open("a", encoding="utf-8")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        fh.close()
        return None

    class _LockCtx:
        def __enter__(self) -> bool:
            return True

        def __exit__(self, *_exc: object) -> None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            finally:
                fh.close()

    return _LockCtx()


def _propagate_host_fields(raw_doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    top_host = raw_doc.get("hostname")
    top_sid = raw_doc.get("server_id")
    enriched: List[Dict[str, Any]] = []
    for item in raw_doc.get("results", []):
        row = dict(item)
        if not row.get("hostname") and top_host:
            row["hostname"] = top_host
        if not row.get("server_id") and top_sid:
            row["server_id"] = top_sid
        enriched.append(row)
    return enriched


def _build_prd_scoring_doc(
    results_doc: Dict[str, Any],
    server_score: Dict[str, Any],
) -> Dict[str, Any]:
    results = results_doc.get("results", [])
    failed_ids = [r["rule_id"] for r in results if r.get("status") == "FAIL"]
    error_ids = [r["rule_id"] for r in results if r.get("status") == "ERROR"]
    crit_high_ids = [
        r["rule_id"]
        for r in results
        if r.get("status") in {"FAIL", "ERROR"}
        and str(r.get("severity", "")).lower() in {"critical", "high"}
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "audit_id": results_doc["audit_id"],
        "server_id": results_doc["server_id"],
        "hostname": results_doc["hostname"],
        "baseline_version": results_doc.get("baseline_version", ""),
        "computed_at": _utc_now(),
        "counts": results_doc.get("summary", {}),
        "raw_score": server_score["raw_score"],
        "weight_earned": server_score["weight_earned"],
        "weight_total": server_score["weight_total"],
        "weighted_score": server_score["weighted_score"],
        "classification": server_score["classification"],
        "critical_or_high_failures": crit_high_ids,
        "failed_rule_ids": failed_ids,
        "error_rule_ids": error_ids,
    }


def _run_checker_for_server(
    *,
    server_id: str,
    baseline_path: Path,
    inventory_path: Path,
    out_path: Path,
    collector_hash: Path,
    timeout: int,
    facts_path: Optional[Path] = None,
    audit_id: Optional[str] = None,
) -> int:
    cmd = [
        sys.executable,
        str(REPO_ROOT / "checker" / "compliance_checker.py"),
        "--baseline",
        str(baseline_path),
        "--inventory",
        str(inventory_path),
        "--server",
        server_id,
        "--out",
        str(out_path),
    ]
    if facts_path is not None:
        cmd.extend(["--facts", str(facts_path), "--no-ssh"])
    else:
        cmd.extend(["--collector-hash", str(collector_hash), "--timeout", str(timeout)])
    if audit_id:
        cmd.extend(["--audit-id", audit_id])

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode not in (0, 1):
        raise RuntimeError(
            f"checker failed for {server_id} (rc={proc.returncode}): "
            f"{(proc.stderr or proc.stdout).strip()}"
        )
    return proc.returncode


def run_pipeline(args: argparse.Namespace) -> int:
    baseline_path = Path(args.baseline).resolve()
    inventory_path = Path(args.inventory).resolve()
    data_dir = Path(args.data_dir).resolve()
    log_path = Path(args.log_file).resolve() if args.log_file else (REPO_ROOT / "logs" / "audit.log")
    collector_hash = Path(args.collector_hash).resolve()
    facts_path = Path(args.facts).resolve() if args.facts else None

    lock_ctx = _acquire_lock(data_dir / "state" / "pipeline.lock")
    if lock_ctx is None:
        log_event("warning", "pipeline", "skipped_locked", log_path=log_path)
        return 0

    with lock_ctx:
        baseline_raw = _load_json(baseline_path)
        baseline_rules_map = {
            r["rule_id"]: r
            for r in baseline_raw.get("rules", [])
            if r.get("enabled", True) is not False
        }
        scoring_baseline = load_scoring_baseline(baseline_path)

        risk_mapping_path = REPO_ROOT / "risk_analysis" / "risk_analys" / "risk_mapping.json"
        risk_mappings = _load_json(risk_mapping_path).get("mappings", {})

        fix_src = REPO_ROOT / "risk_analysis" / "risk_analys" / "fix_recommendations.json"
        fix_dst = data_dir / "fix_recommendations.json"
        if fix_src.exists():
            data_dir.mkdir(parents=True, exist_ok=True)
            if not fix_dst.exists() or fix_src.read_bytes() != fix_dst.read_bytes():
                shutil.copy2(fix_src, fix_dst)

        inventory = _load_json(inventory_path)
        servers = [
            s for s in inventory.get("servers", [])
            if s.get("enabled", True) is not False
        ]
        if args.server:
            servers = [s for s in servers if str(s.get("server_id")) == args.server]
        if not servers:
            raise RuntimeError("tidak ada server aktif yang cocok di server_inventory.json")

        all_flat_results: List[Dict[str, Any]] = []
        had_partial_error = False
        last_audit_id = ""

        for srv in servers:
            server_id = str(srv["server_id"])
            latest_dir = data_dir / "servers" / server_id / "latest"
            comp_out = latest_dir / "compliance_results.json"

            checker_rc = _run_checker_for_server(
                server_id=server_id,
                baseline_path=baseline_path,
                inventory_path=inventory_path,
                out_path=comp_out,
                collector_hash=collector_hash,
                timeout=args.timeout,
                facts_path=facts_path,
                audit_id=args.audit_id,
            )

            comp_doc = _load_json(comp_out)
            if facts_path is not None and srv.get("hostname") and comp_doc.get("hostname") == server_id:
                comp_doc["hostname"] = str(srv["hostname"])
                _atomic_write_json(comp_out, comp_doc)
            last_audit_id = comp_doc.get("audit_id", last_audit_id)
            if checker_rc == 1 or comp_doc.get("overall_status") == "error":
                had_partial_error = True

            flat_rows = _propagate_host_fields(comp_doc)
            all_flat_results.extend(flat_rows)

            srv_scoring_report = compute_scores(flat_rows, scoring_baseline)
            srv_score = srv_scoring_report["servers"][0]
            prd_scoring = _build_prd_scoring_doc(comp_doc, srv_score)
            _atomic_write_json(latest_dir / "scoring_results.json", prd_scoring)

            srv_risks = prioritize_risks(flat_rows, baseline_rules_map, risk_mappings)
            _atomic_write_json(latest_dir / "risk_priorities.json", srv_risks)

            process_audit(
                comp_doc,
                scoring=prd_scoring,
                base_dir=data_dir,
                rebaseline=args.rebaseline,
                log_path=log_path,
            )

        # Write flat dashboard-compatible aggregates in <data_dir>/
        _atomic_write_json(
            data_dir / "compliance_results.json",
            {
                "schema_version": SCHEMA_VERSION,
                "audit_id": last_audit_id,
                "generated_at": _utc_now(),
                "baseline_version": baseline_raw.get("policy_version", ""),
                "policy_id": baseline_raw.get("policy_id", ""),
                "results": all_flat_results,
            },
        )
        _atomic_write_json(
            data_dir / "scoring_results.json",
            compute_scores(all_flat_results, scoring_baseline),
        )
        _atomic_write_json(
            data_dir / "risk_prioritization.json",
            prioritize_risks(all_flat_results, baseline_rules_map, risk_mappings),
        )

        log_event(
            "info",
            "pipeline",
            "run_audit_completed",
            audit_id=last_audit_id,
            servers=len(servers),
            partial_error=had_partial_error,
            log_path=log_path,
        )
        return 1 if had_partial_error else 0


def build_parser() -> argparse.ArgumentParser:
    default_data = os.environ.get("COMPLIANCE_DATA_DIR") or os.environ.get("DATA_DIR") or str(REPO_ROOT / "data")
    ap = argparse.ArgumentParser(description="Compliance Auditor unified audit pipeline.")
    ap.add_argument("--baseline", default=str(REPO_ROOT / "policy" / "baseline.json"))
    ap.add_argument("--inventory", default=str(REPO_ROOT / "server_inventory.json"))
    ap.add_argument("--data-dir", default=default_data)
    ap.add_argument("--log-file", default=None, help="default: <repo>/logs/audit.log")
    ap.add_argument("--server", help="audit only a specific server_id")
    ap.add_argument("--facts", help="offline collector facts JSON fixture (testing only)")
    ap.add_argument("--collector-hash", default=str(REPO_ROOT / "deployment" / "collector.sha256"))
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--audit-id", help="optional explicit audit_id")
    ap.add_argument("--rebaseline", action="store_true", help="align drift state without regression alerts")
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run_pipeline(args)
    except Exception as exc:
        print(f"pipeline error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
