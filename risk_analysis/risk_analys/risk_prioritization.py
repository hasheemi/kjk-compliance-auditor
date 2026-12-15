#!/usr/bin/env python3
"""Risk Prioritization Engine (CVSS v3.1 + CISA KEV) aligned with KJK-CA-POLICY-001."""

from collections import defaultdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
from typing import Any, Dict, List


def _find_repo_root(start: Path) -> Path:
    for parent in start.parents:
        if (parent / "policy" / "baseline.json").exists():
            return parent
    return start.parent.parent


BASE_DIR = Path(__file__).resolve().parent
REPO_ROOT = _find_repo_root(BASE_DIR)
KEV_BOOST = 3.5


def _atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def resolve_path(env_key: str, default_path: Path) -> Path:
    raw = os.getenv(env_key, "").strip()
    return Path(raw).expanduser().resolve() if raw else default_path


def assign_priority_level(effective_score: float, cisa_kev: bool, severity: str) -> str:
    if cisa_kev or effective_score >= 9.0 or severity == "CRITICAL":
        return "P1 - Immediate (<= 24h)"
    if effective_score >= 7.0 or severity == "HIGH":
        return "P2 - Urgent (This Week)"
    if effective_score >= 4.0 or severity == "MEDIUM":
        return "P3 - Scheduled"
    return "P4 - Routine"


def prioritize_risks(
    results: List[Dict[str, Any]],
    baseline: Dict[str, Dict[str, Any]],
    mappings: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    affected_by_rule: Dict[str, List[str]] = defaultdict(list)
    statuses_by_rule: Dict[str, set] = defaultdict(set)

    for row in results:
        status = str(row.get("status", "PASS")).upper()
        if status in {"FAIL", "ERROR"}:
            rid = row.get("rule_id", "")
            host = row.get("hostname") or row.get("server") or "unknown"
            if host not in affected_by_rule[rid]:
                affected_by_rule[rid].append(host)
            statuses_by_rule[rid].add(status)

    raw_risks: List[Dict[str, Any]] = []
    for rid, hosts in affected_by_rule.items():
        base_rule = baseline.get(rid, {})
        risk_meta = mappings.get(rid, {})

        severity = str(risk_meta.get("severity") or base_rule.get("severity") or "HIGH").upper()
        cvss = float(risk_meta.get("cvss_score", 7.5 if severity == "HIGH" else 9.0))
        is_kev = bool(risk_meta.get("cisa_kev", False))
        weight = float(base_rule.get("weight", 1.0))
        effective_score = round(min(10.0, cvss + (KEV_BOOST if is_kev else 0.0)), 2)

        raw_risks.append(
            {
                "rule_id": rid,
                "remediation_ref": risk_meta.get("remediation_ref") or base_rule.get("remediation_ref", f"FIX-{rid}"),
                "title": risk_meta.get("title") or base_rule.get("title", rid),
                "category": str(risk_meta.get("category") or base_rule.get("category") or "SECURITY").upper(),
                "severity": severity,
                "weight": weight,
                "cvss_score": cvss,
                "effective_risk_score": effective_score,
                "cvss_vector": risk_meta.get("cvss_vector", ""),
                "cisa_kev": is_kev,
                "related_cve": risk_meta.get("related_cve", "-"),
                "priority_level": assign_priority_level(effective_score, is_kev, severity),
                "trigger_statuses": sorted(statuses_by_rule[rid]),
                "affected_servers": sorted(hosts),
                "risk_description": risk_meta.get("risk_description") or base_rule.get("description", ""),
            }
        )

    raw_risks.sort(
        key=lambda r: (
            0 if r["cisa_kev"] else 1,
            -r["effective_risk_score"],
            -r["cvss_score"],
            -r["weight"],
            -len(r["affected_servers"]),
            r["rule_id"],
        )
    )

    for idx, item in enumerate(raw_risks, start=1):
        item["priority_rank"] = idx

    return {
        "schema_version": "1.0",
        "policy_id": "KJK-CA-POLICY-001",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "prioritized_risks": raw_risks,
    }


def main() -> None:
    data_dir = resolve_path("DATA_DIR", REPO_ROOT / "data")
    baseline_path = resolve_path("BASELINE_FILE", REPO_ROOT / "policy" / "baseline.json")
    results_path = resolve_path("COMPLIANCE_RESULTS_FILE", data_dir / "compliance_results.json")
    mapping_path = resolve_path("RISK_MAPPING_FILE", BASE_DIR / "risk_mapping.json")
    output_path = resolve_path("RISK_PRIORITIZATION_FILE", data_dir / "risk_prioritization.json")

    with baseline_path.open("r", encoding="utf-8") as fh:
        baseline_rules = {
            r["rule_id"]: r for r in json.load(fh).get("rules", []) if r.get("enabled", True) is not False
        }
    with results_path.open("r", encoding="utf-8") as fh:
        raw_res = json.load(fh)
        if isinstance(raw_res, list):
            results = [dict(item) for item in raw_res]
        else:
            top_host = raw_res.get("hostname")
            top_sid = raw_res.get("server_id")
            results = []
            for item in raw_res.get("results", raw_res.get("checks", [])):
                row = dict(item)
                if not row.get("hostname") and top_host:
                    row["hostname"] = top_host
                if not row.get("server_id") and top_sid:
                    row["server_id"] = top_sid
                results.append(row)
    with mapping_path.open("r", encoding="utf-8") as fh:
        mappings = json.load(fh).get("mappings", {})

    report = prioritize_risks(results, baseline_rules, mappings)

    _atomic_write_json(output_path, report)
    print(f"[OK] Risk prioritization selesai -> {output_path} ({len(report['prioritized_risks'])} risiko)")


if __name__ == "__main__":
    main()