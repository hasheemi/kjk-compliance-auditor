#!/usr/bin/env python3
"""Weighted Compliance Scoring Engine aligned with KJK-CA-POLICY-001."""

from collections import defaultdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any, Dict, List

BASE_DIR = Path(__file__).resolve().parent
REPO_ROOT = BASE_DIR.parent if (BASE_DIR.parent / "policy").exists() else BASE_DIR


def resolve_path(env_key: str, default_path: Path) -> Path:
    raw = os.getenv(env_key, "").strip()
    return Path(raw).expanduser().resolve() if raw else default_path


def classify_server(
    weighted_score: float,
    failed_rules: List[Dict[str, Any]],
    baseline: Dict[str, Dict[str, Any]],
) -> str:
    has_crit_or_high_issue = any(
        baseline.get(r["rule_id"], {}).get("severity", "").lower() in {"critical", "high"}
        for r in failed_rules
    )
    if weighted_score >= 90.0 and not has_crit_or_high_issue:
        return "compliant"
    if weighted_score >= 70.0:
        return "partially_compliant"
    return "non_compliant"


def load_baseline(baseline_path: Path) -> Dict[str, Dict[str, Any]]:
    with baseline_path.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)
    rules = {}
    for item in payload.get("rules", []):
        if item.get("enabled", True) is False:
            continue
        rid = item["rule_id"]
        rules[rid] = {
            "rule_id": rid,
            "title": item.get("title", rid),
            "severity": str(item.get("severity", "medium")).lower(),
            "weight": float(item.get("weight", 1.0)),
        }
    return rules


def load_results(results_path: Path) -> List[Dict[str, Any]]:
    with results_path.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)
    if isinstance(payload, list):
        return payload
    return payload.get("results", payload.get("checks", []))


def compute_scores(
    results: List[Dict[str, Any]],
    baseline: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for row in results:
        hostname = row.get("hostname") or row.get("server") or "unknown"
        grouped[hostname].append(row)

    servers_output: List[Dict[str, Any]] = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    for hostname, checks in sorted(grouped.items()):
        passed = 0
        failed = 0
        errored = 0
        weight_total = 0.0
        weight_earned = 0.0
        non_passing: List[Dict[str, Any]] = []

        for chk in checks:
            rid = chk.get("rule_id", "")
            status = str(chk.get("status", "FAIL")).upper()
            rule_meta = baseline.get(rid, {"weight": 1.0, "severity": "medium"})
            w = float(rule_meta["weight"])
            weight_total += w

            if status == "PASS":
                passed += 1
                weight_earned += w
            elif status == "ERROR":
                errored += 1
                non_passing.append(chk)
            else:
                failed += 1
                non_passing.append(chk)

        total_rules = passed + failed + errored
        raw_score = round((passed / total_rules) * 100.0, 2) if total_rules > 0 else 0.0
        weighted_score = round((weight_earned / weight_total) * 100.0, 2) if weight_total > 0 else 0.0
        classification = classify_server(weighted_score, non_passing, baseline)
        latest_ts = max((c.get("timestamp", "") for c in checks), default=now_iso) or now_iso

        servers_output.append(
            {
                "hostname": hostname,
                "total_rules": total_rules,
                "passed_rules": passed,
                "failed_rules": failed,
                "error_rules": errored,
                "weight_earned": weight_earned,
                "weight_total": weight_total,
                "raw_score": raw_score,
                "weighted_score": weighted_score,
                "compliance_score": weighted_score,
                "classification": classification,
                "timestamp": latest_ts,
            }
        )

    return {
        "schema_version": "1.0",
        "policy_id": "KJK-CA-POLICY-001",
        "generated_at": now_iso,
        "servers": servers_output,
    }


def main() -> None:
    data_dir = resolve_path("DATA_DIR", REPO_ROOT / "data")
    baseline_path = resolve_path("BASELINE_FILE", REPO_ROOT / "policy" / "baseline.json")
    results_path = resolve_path("COMPLIANCE_RESULTS_FILE", data_dir / "compliance_results.json")
    output_path = resolve_path("SCORING_RESULTS_FILE", data_dir / "scoring_results.json")

    baseline = load_baseline(baseline_path)
    results = load_results(results_path)
    report = compute_scores(results, baseline)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
    print(f"[OK] Scoring selesai -> {output_path} ({len(report['servers'])} server)")


if __name__ == "__main__":
    main()