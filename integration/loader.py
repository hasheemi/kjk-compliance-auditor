"""Safe JSON loader and flexible schema normalizers aligned with KJK-CA-POLICY-001."""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import IntegrationConfig, MODULE_METADATA

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def _extract_list(raw: Any, candidate_keys: Tuple[str, ...]) -> List[Dict[str, Any]]:
    """Extract a list of dicts whether JSON is a top-level list or wrapped in a dict."""
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    if isinstance(raw, dict):
        for key in candidate_keys:
            value = raw.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
    return []


def _format_value(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def _normalize_status(value: Any) -> str:
    if isinstance(value, bool):
        return "PASS" if value else "FAIL"
    text = str(value or "").strip().upper()
    if text in {"PASS", "PASSED", "OK", "COMPLIANT", "TRUE"}:
        return "PASS"
    if text in {"ERROR", "ERR", "UNKNOWN", "COLLECTOR_ERROR"}:
        return "ERROR"
    return "FAIL"


def _normalize_severity(value: Any, default: str = "MEDIUM") -> str:
    text = str(value or "").strip().upper()
    if text in SEVERITY_ORDER:
        return text
    return default


def _normalize_classification(value: Any, score: float) -> str:
    text = str(value or "").strip().lower().replace(" ", "_").replace("-", "_")
    if text in {"compliant", "partially_compliant", "non_compliant"}:
        return text
    if score >= 90.0:
        return "compliant"
    if score >= 70.0:
        return "partially_compliant"
    return "non_compliant"


class DataLoader:
    """Loads and normalizes JSON outputs from Person A-E modules."""

    def __init__(self, config: IntegrationConfig) -> None:
        self.config = config

    def load_raw(self, key: str) -> Tuple[Optional[Any], Dict[str, Any]]:
        meta = MODULE_METADATA[key]
        path: Path = self.config.get_file_path(key)
        status_info: Dict[str, Any] = {
            "key": key,
            "filename": meta["filename"],
            "owner": meta["owner"],
            "module": meta["module"],
            "path": str(path),
            "status": "missing",
            "error": None,
            "updated_at": None,
            "record_count": 0,
        }

        if not path.exists():
            status_info["error"] = f"File tidak ditemukan: {path.name}"
            return None, status_info

        try:
            mtime = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
            status_info["updated_at"] = mtime.strftime("%Y-%m-%dT%H:%M:%SZ")
            with path.open("r", encoding="utf-8") as fh:
                payload = json.load(fh)
            status_info["status"] = "loaded"
            return payload, status_info
        except json.JSONDecodeError as exc:
            status_info["status"] = "invalid_json"
            status_info["error"] = f"Format JSON tidak valid: {exc.msg} (baris {exc.lineno})"
            return None, status_info
        except OSError as exc:
            status_info["status"] = "error"
            status_info["error"] = str(exc)
            return None, status_info

    def load_baseline(self) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Any]]:
        raw, meta = self.load_raw("baseline")
        items = _extract_list(raw, ("rules", "baseline", "items"))
        rules_by_id: Dict[str, Dict[str, Any]] = {}
        for item in items:
            if item.get("enabled") is False:
                continue
            rule_id = str(item.get("rule_id") or item.get("id") or "").strip()
            if not rule_id:
                continue
            expected = (
                item.get("expected_value")
                if item.get("expected_value") is not None
                else item.get("expected")
            )
            rules_by_id[rule_id] = {
                "rule_id": rule_id,
                "category": str(item.get("category") or "general").upper(),
                "title": str(item.get("title") or item.get("name") or rule_id),
                "description": str(item.get("description") or ""),
                "expected_value": _format_value(expected),
                "severity": _normalize_severity(item.get("severity"), "MEDIUM"),
                "weight": float(item.get("weight") or 1.0),
                "check_type": str(item.get("check_type") or ""),
                "remediation_ref": str(item.get("remediation_ref") or f"FIX-{rule_id}"),
            }
        meta["record_count"] = len(rules_by_id)
        return rules_by_id, meta

    def load_servers(self) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        raw, meta = self.load_raw("server_inventory")
        items = _extract_list(raw, ("servers", "inventory", "hosts"))
        servers: List[Dict[str, Any]] = []
        for item in items:
            if item.get("enabled") is False:
                continue
            hostname = str(item.get("hostname") or item.get("host") or item.get("name") or "").strip()
            if not hostname:
                continue
            servers.append(
                {
                    "server_id": str(item.get("server_id") or hostname),
                    "hostname": hostname,
                    "ip_address": str(item.get("ip_address") or item.get("ip") or "-"),
                    "ssh_host": str(item.get("ssh_host") or item.get("ip") or "-"),
                    "ssh_port": int(item.get("ssh_port") or 22),
                    "os": str(item.get("os") or "Ubuntu 22.04 LTS"),
                    "role": str(item.get("role") or item.get("function") or "Managed Server"),
                    "environment": str(item.get("environment") or "production"),
                    "audit_user": str(item.get("audit_user") or "auditor"),
                    "collector_path": str(item.get("collector_path") or ""),
                }
            )
        meta["record_count"] = len(servers)
        return servers, meta

    def load_compliance_results(self) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        raw, meta = self.load_raw("compliance_results")
        top_hostname = str(raw.get("hostname") or "").strip() if isinstance(raw, dict) else ""
        top_server_id = str(raw.get("server_id") or "").strip() if isinstance(raw, dict) else ""
        items = _extract_list(raw, ("results", "checks", "compliance_results"))
        normalized: List[Dict[str, Any]] = []
        for item in items:
            hostname = str(
                item.get("hostname") or item.get("server") or item.get("host") or top_hostname
            ).strip()
            rule_id = str(item.get("rule_id") or item.get("id") or "").strip()
            if not hostname or not rule_id:
                continue
            actual = item.get("actual_value") if "actual_value" in item else item.get("actual")
            expected = item.get("expected_value") if "expected_value" in item else item.get("expected")
            normalized.append(
                {
                    "server_id": str(item.get("server_id") or top_server_id),
                    "hostname": hostname,
                    "rule_id": rule_id,
                    "actual_value": _format_value(actual),
                    "expected_value": _format_value(expected),
                    "status": _normalize_status(item.get("status")),
                    "error_message": str(item.get("error") or item.get("error_message") or ""),
                    "timestamp": str(
                        item.get("timestamp") or item.get("checked_at") or meta.get("updated_at") or ""
                    ),
                }
            )
        meta["record_count"] = len(normalized)
        return normalized, meta

    def load_scoring_results(self) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Any]]:
        raw, meta = self.load_raw("scoring_results")
        items = _extract_list(raw, ("servers", "scores", "results"))
        scores_by_host: Dict[str, Dict[str, Any]] = {}
        for item in items:
            hostname = str(item.get("hostname") or item.get("server") or "").strip()
            if not hostname:
                continue
            passed = int(item.get("passed_rules") if item.get("passed_rules") is not None else item.get("pass_count", 0))
            failed = int(item.get("failed_rules") if item.get("failed_rules") is not None else item.get("fail_count", 0))
            errored = int(item.get("error_rules") if item.get("error_rules") is not None else item.get("error_count", 0))
            total = int(item.get("total_rules") or (passed + failed + errored))
            raw_score = (
                item.get("weighted_score")
                if item.get("weighted_score") is not None
                else item.get("compliance_score")
            )
            score = float(
                raw_score
                if raw_score is not None
                else (round((passed / total) * 100.0, 2) if total > 0 else 0.0)
            )
            scores_by_host[hostname] = {
                "hostname": hostname,
                "total_rules": total,
                "passed_rules": passed,
                "failed_rules": failed,
                "error_rules": errored,
                "compliance_score": round(score, 2),
                "classification": _normalize_classification(item.get("classification"), score),
                "timestamp": str(item.get("timestamp") or meta.get("updated_at") or ""),
            }
        meta["record_count"] = len(scores_by_host)
        return scores_by_host, meta

    def load_risk_prioritization(self) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        raw, meta = self.load_raw("risk_prioritization")
        items = _extract_list(raw, ("prioritized_risks", "risks", "items"))
        risks: List[Dict[str, Any]] = []
        for idx, item in enumerate(items, start=1):
            rule_id = str(item.get("rule_id") or item.get("id") or "").strip()
            if not rule_id:
                continue
            affected = item.get("affected_servers") or item.get("servers") or []
            if isinstance(affected, str):
                affected = [affected]
            risks.append(
                {
                    "priority_rank": int(item.get("priority_rank") or item.get("rank") or idx),
                    "rule_id": rule_id,
                    "remediation_ref": str(item.get("remediation_ref") or f"FIX-{rule_id}"),
                    "title": str(item.get("title") or rule_id),
                    "category": str(item.get("category") or "Security").upper(),
                    "severity": _normalize_severity(item.get("severity"), "HIGH"),
                    "cvss_score": float(item.get("cvss_score") if item.get("cvss_score") is not None else item.get("cvss", 0.0)),
                    "cvss_vector": str(item.get("cvss_vector") or ""),
                    "cisa_kev": bool(item.get("cisa_kev") if item.get("cisa_kev") is not None else item.get("is_kev", False)),
                    "related_cve": str(item.get("related_cve") or item.get("cve") or "-"),
                    "priority_level": str(item.get("priority_level") or "P2 - Urgent"),
                    "affected_servers": list(affected),
                    "risk_description": str(item.get("risk_description") or item.get("description") or ""),
                }
            )
        meta["record_count"] = len(risks)
        return risks, meta

    def load_fix_recommendations(self) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Any]]:
        raw, meta = self.load_raw("fix_recommendations")
        items = _extract_list(raw, ("recommendations", "fixes", "items"))
        by_rule: Dict[str, Dict[str, Any]] = {}
        for item in items:
            rule_id = str(item.get("rule_id") or item.get("id") or "").strip()
            ref_id = str(item.get("remediation_ref") or "").strip()
            if not rule_id and ref_id.startswith("FIX-"):
                rule_id = ref_id[4:]
            if not rule_id:
                continue
            steps = item.get("steps") or []
            if isinstance(steps, str):
                steps = [steps]
            by_rule[rule_id] = {
                "rule_id": rule_id,
                "remediation_ref": ref_id or f"FIX-{rule_id}",
                "summary": str(item.get("summary") or item.get("recommendation") or ""),
                "estimated_effort": str(item.get("estimated_effort") or "5 menit"),
                "steps": list(steps),
                "remediation_command": str(item.get("remediation_command") or item.get("command") or ""),
            }
        meta["record_count"] = len(by_rule)
        return by_rule, meta

    def load_alerts(self) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        raw, meta = self.load_raw("alert_logs")
        items = _extract_list(raw, ("alerts", "logs", "events"))
        alerts: List[Dict[str, Any]] = []
        for idx, item in enumerate(items, start=1):
            raw_type = str(item.get("alert_type") or item.get("type") or "VIOLATION").strip().upper()
            prev_status = str(item.get("previous_status") or "").strip().upper()
            curr_status = str(item.get("current_status") or "FAIL").strip().upper()
            is_recovery = raw_type == "RECOVERY" or (prev_status == "FAIL" and curr_status == "PASS")
            is_drift = raw_type in {"DRIFT", "DRIFT_REGRESSION"} or (
                prev_status == "PASS" and curr_status in {"FAIL", "ERROR"}
            )
            status_state = str(
                item.get("status") or item.get("state") or item.get("alert_status") or ""
            ).strip().lower()
            resolved = bool(item.get("resolved", False)) or status_state == "resolved" or is_recovery
            acknowledged = bool(item.get("acknowledged", False)) or resolved

            if is_drift:
                display_type = "DRIFT_REGRESSION"
            elif is_recovery:
                display_type = "RECOVERY"
            else:
                display_type = raw_type

            prev_val = (
                item.get("previous_value")
                if "previous_value" in item
                else item.get("previous_actual")
            )
            curr_val = (
                item.get("current_value")
                if "current_value" in item
                else item.get("current_actual")
            )

            alerts.append(
                {
                    "alert_id": str(item.get("alert_id") or f"ALT-{idx:03d}"),
                    "hostname": str(item.get("hostname") or item.get("server") or "unknown"),
                    "rule_id": str(item.get("rule_id") or "-"),
                    "alert_type": display_type,
                    "is_drift": is_drift,
                    "is_recovery": is_recovery,
                    "resolved": resolved,
                    "severity": _normalize_severity(item.get("severity"), "INFO" if is_recovery else "HIGH"),
                    "previous_status": prev_status or ("PASS" if is_drift else "FAIL"),
                    "current_status": curr_status,
                    "previous_value": _format_value(prev_val),
                    "current_value": _format_value(curr_val),
                    "description": str(item.get("description") or item.get("message") or ""),
                    "acknowledged": acknowledged,
                    "timestamp": str(
                        item.get("timestamp")
                        or item.get("last_seen_at")
                        or item.get("created_at")
                        or meta.get("updated_at")
                        or ""
                    ),
                }
            )
        alerts.sort(key=lambda a: a["timestamp"], reverse=True)
        meta["record_count"] = len(alerts)
        return alerts, meta

    def load_audit_history(self) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        raw, meta = self.load_raw("audit_history")
        items = _extract_list(raw, ("history", "runs", "audits"))
        history: List[Dict[str, Any]] = []
        for item in items:
            raw_score = item.get("average_score")
            if raw_score is None:
                raw_score = item.get("weighted_score")
            avg_score = round(float(raw_score if raw_score is not None else 0.0), 2)
            summary = item.get("summary") if isinstance(item.get("summary"), dict) else {}
            total_pass = item.get("total_pass")
            if total_pass is None:
                total_pass = summary.get("pass", 0)
            total_fail = item.get("total_fail")
            if total_fail is None:
                total_fail = summary.get("fail", 0)
            drift_count = item.get("drift_count")
            if drift_count is None:
                drift_count = item.get("new_alerts", 0)
            server_scores = item.get("server_scores")
            if not server_scores and item.get("hostname"):
                server_scores = {str(item["hostname"]): avg_score}

            history.append(
                {
                    "audit_id": str(item.get("audit_id") or "-"),
                    "timestamp": str(
                        item.get("timestamp")
                        or item.get("finished_at")
                        or item.get("started_at")
                        or ""
                    ),
                    "average_score": avg_score,
                    "total_pass": int(total_pass or 0),
                    "total_fail": int(total_fail or 0),
                    "drift_count": int(drift_count or 0),
                    "server_scores": server_scores or {},
                }
            )
        history.sort(key=lambda h: h["timestamp"])
        meta["record_count"] = len(history)
        return history, meta
