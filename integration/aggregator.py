"""Main aggregator combining Policy, Inventory, Checker, Scoring, Risk, and Monitoring outputs."""

from collections import defaultdict
from typing import Any, Dict, List, Optional

from .config import IntegrationConfig
from .loader import DataLoader, SEVERITY_ORDER


def _classify(score: float) -> str:
    if score >= 90.0:
        return "compliant"
    if score >= 60.0:
        return "partially_compliant"
    return "non_compliant"


def _classification_label(classification: str) -> str:
    mapping = {
        "compliant": "Compliant",
        "partially_compliant": "Partially Compliant",
        "non_compliant": "Non-Compliant",
    }
    return mapping.get(classification, "Non-Compliant")


class ComplianceAggregator:
    """Produces unified dashboard view-models with weighted fallback scoring."""

    def __init__(self, config: Optional[IntegrationConfig] = None) -> None:
        self.config = config or IntegrationConfig.from_env()
        self.loader = DataLoader(self.config)

    def _compute_weighted_fallback_scores(
        self,
        compliance_results: List[Dict[str, Any]],
        baseline: Dict[str, Dict[str, Any]],
    ) -> Dict[str, Dict[str, Any]]:
        """Compute weighted compliance score matching KJK-CA-POLICY-001 (total weight=34)."""
        grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for row in compliance_results:
            grouped[row["hostname"]].append(row)

        computed: Dict[str, Dict[str, Any]] = {}
        for hostname, checks in grouped.items():
            passed = sum(1 for c in checks if c["status"] == "PASS")
            failed = sum(1 for c in checks if c["status"] == "FAIL")
            errored = sum(1 for c in checks if c["status"] == "ERROR")
            total = passed + failed + errored

            total_weight = sum(baseline.get(c["rule_id"], {}).get("weight", 1.0) for c in checks)
            passed_weight = sum(
                baseline.get(c["rule_id"], {}).get("weight", 1.0)
                for c in checks
                if c["status"] == "PASS"
            )
            score = round((passed_weight / total_weight) * 100.0, 2) if total_weight > 0 else 0.0
            latest_ts = max((c["timestamp"] for c in checks), default="")
            computed[hostname] = {
                "hostname": hostname,
                "total_rules": total,
                "passed_rules": passed,
                "failed_rules": failed,
                "error_rules": errored,
                "compliance_score": score,
                "classification": _classify(score),
                "timestamp": latest_ts,
            }
        return computed

    def get_module_health(self) -> Dict[str, Any]:
        _, m_base = self.loader.load_baseline()
        _, m_inv = self.loader.load_servers()
        _, m_comp = self.loader.load_compliance_results()
        _, m_score = self.loader.load_scoring_results()
        _, m_risk = self.loader.load_risk_prioritization()
        _, m_fix = self.loader.load_fix_recommendations()
        _, m_alert = self.loader.load_alerts()
        _, m_hist = self.loader.load_audit_history()

        modules = [m_base, m_inv, m_comp, m_score, m_risk, m_fix, m_alert, m_hist]
        loaded_count = sum(1 for m in modules if m["status"] == "loaded")
        return {
            "data_mode": self.config.data_mode,
            "data_dir": str(self.config.data_dir),
            "loaded_count": loaded_count,
            "total_modules": len(modules),
            "healthy": loaded_count == len(modules),
            "modules": modules,
        }

    def get_overview(self) -> Dict[str, Any]:
        baseline, m_base = self.loader.load_baseline()
        inventory, m_inv = self.loader.load_servers()
        results, m_comp = self.loader.load_compliance_results()
        scores_by_host, m_score = self.loader.load_scoring_results()
        risks, m_risk = self.loader.load_risk_prioritization()
        _, m_fix = self.loader.load_fix_recommendations()
        alerts, m_alert = self.loader.load_alerts()
        history, m_hist = self.loader.load_audit_history()

        scoring_source = "izhar_scoring_engine"
        if not scores_by_host and results:
            scores_by_host = self._compute_weighted_fallback_scores(results, baseline)
            scoring_source = "auto_calculated_weighted_fallback"

        inv_by_host = {srv["hostname"]: srv for srv in inventory}
        all_hostnames = list(inv_by_host.keys())
        for host in scores_by_host:
            if host not in inv_by_host:
                all_hostnames.append(host)

        alert_count_by_host: Dict[str, int] = defaultdict(int)
        drift_count_by_host: Dict[str, int] = defaultdict(int)
        for alert in alerts:
            if not alert["acknowledged"]:
                alert_count_by_host[alert["hostname"]] += 1
            if alert["is_drift"] and not alert["resolved"]:
                drift_count_by_host[alert["hostname"]] += 1

        servers_summary: List[Dict[str, Any]] = []
        for hostname in all_hostnames:
            inv = inv_by_host.get(hostname, {})
            sc = scores_by_host.get(
                hostname,
                {
                    "total_rules": 0,
                    "passed_rules": 0,
                    "failed_rules": 0,
                    "error_rules": 0,
                    "compliance_score": 0.0,
                    "classification": "non_compliant",
                    "timestamp": "",
                },
            )
            servers_summary.append(
                {
                    "server_id": inv.get("server_id", hostname),
                    "hostname": hostname,
                    "ip_address": inv.get("ip_address", "-"),
                    "ssh_host": inv.get("ssh_host", "-"),
                    "os": inv.get("os", "Ubuntu 22.04 LTS"),
                    "role": inv.get("role", "Managed Server"),
                    "environment": inv.get("environment", "production"),
                    "total_rules": sc["total_rules"],
                    "passed_rules": sc["passed_rules"],
                    "failed_rules": sc["failed_rules"],
                    "error_rules": sc.get("error_rules", 0),
                    "compliance_score": sc["compliance_score"],
                    "classification": sc["classification"],
                    "classification_label": _classification_label(sc["classification"]),
                    "active_alerts": alert_count_by_host[hostname],
                    "drift_count": drift_count_by_host[hostname],
                    "last_audit": sc["timestamp"],
                }
            )

        servers_summary.sort(key=lambda s: s["compliance_score"])

        total_servers = len(servers_summary)
        total_pass = sum(s["passed_rules"] for s in servers_summary)
        total_fail = sum(s["failed_rules"] for s in servers_summary)
        total_error = sum(s["error_rules"] for s in servers_summary)
        avg_score = (
            round(sum(s["compliance_score"] for s in servers_summary) / total_servers, 2)
            if total_servers > 0
            else 0.0
        )

        fail_by_severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for row in results:
            if row["status"] in {"FAIL", "ERROR"}:
                sev = baseline.get(row["rule_id"], {}).get("severity", "MEDIUM")
                fail_by_severity[sev] = fail_by_severity.get(sev, 0) + 1

        classification_counts = {
            "compliant": sum(1 for s in servers_summary if s["classification"] == "compliant"),
            "partially_compliant": sum(
                1 for s in servers_summary if s["classification"] == "partially_compliant"
            ),
            "non_compliant": sum(
                1 for s in servers_summary if s["classification"] == "non_compliant"
            ),
        }

        kev_count = sum(1 for r in risks if r["cisa_kev"])
        drift_alerts = sum(1 for a in alerts if a["is_drift"])
        unack_alerts = sum(1 for a in alerts if not a["acknowledged"])

        modules = [m_base, m_inv, m_comp, m_score, m_risk, m_fix, m_alert, m_hist]

        return {
            "data_mode": self.config.data_mode,
            "scoring_source": scoring_source,
            "kpis": {
                "total_servers": total_servers,
                "average_score": avg_score,
                "total_pass": total_pass,
                "total_fail": total_fail,
                "total_error": total_error,
                "total_checks": total_pass + total_fail + total_error,
                "unacknowledged_alerts": unack_alerts,
                "drift_alerts": drift_alerts,
                "kev_risks": kev_count,
                "classification_counts": classification_counts,
                "fail_by_severity": fail_by_severity,
            },
            "servers": servers_summary,
            "recent_alerts": alerts[:5],
            "top_risks": risks[:4],
            "audit_history": history,
            "module_health": {
                "loaded_count": sum(1 for m in modules if m["status"] == "loaded"),
                "total_modules": len(modules),
                "modules": modules,
            },
        }

    def get_audit_details(
        self,
        hostname: Optional[str] = None,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        query: Optional[str] = None,
    ) -> Dict[str, Any]:
        baseline, _ = self.loader.load_baseline()
        inventory, _ = self.loader.load_servers()
        results, _ = self.loader.load_compliance_results()
        fixes, _ = self.loader.load_fix_recommendations()

        inv_by_host = {srv["hostname"]: srv for srv in inventory}
        hostnames = sorted({r["hostname"] for r in results} | set(inv_by_host.keys()))

        enriched: List[Dict[str, Any]] = []
        for row in results:
            rule = baseline.get(row["rule_id"], {})
            fix = fixes.get(row["rule_id"], {})
            srv = inv_by_host.get(row["hostname"], {})
            enriched.append(
                {
                    "hostname": row["hostname"],
                    "ip_address": srv.get("ip_address", "-"),
                    "role": srv.get("role", "Managed Server"),
                    "rule_id": row["rule_id"],
                    "category": rule.get("category", "GENERAL"),
                    "title": rule.get("title", row["rule_id"]),
                    "description": rule.get("description", ""),
                    "severity": rule.get("severity", "MEDIUM"),
                    "weight": rule.get("weight", 1.0),
                    "expected_value": row["expected_value"] if row["expected_value"] != "-" else rule.get("expected_value", "-"),
                    "actual_value": row["actual_value"],
                    "status": row["status"],
                    "error_message": row.get("error_message", ""),
                    "timestamp": row["timestamp"],
                    "remediation_ref": rule.get("remediation_ref", f"FIX-{row['rule_id']}"),
                    "remediation_summary": fix.get("summary", ""),
                    "remediation_command": fix.get("remediation_command", ""),
                }
            )

        filtered = enriched
        if hostname and hostname != "ALL":
            filtered = [r for r in filtered if r["hostname"] == hostname]
        if status and status.upper() in {"PASS", "FAIL", "ERROR"}:
            filtered = [r for r in filtered if r["status"] == status.upper()]
        if severity and severity.upper() in SEVERITY_ORDER:
            filtered = [r for r in filtered if r["severity"] == severity.upper()]
        if query:
            q = query.strip().lower()
            filtered = [
                r
                for r in filtered
                if q in r["rule_id"].lower()
                or q in r["title"].lower()
                or q in r["hostname"].lower()
                or q in r["actual_value"].lower()
                or q in r["category"].lower()
            ]

        status_rank = {"ERROR": 0, "FAIL": 1, "PASS": 2}
        filtered.sort(
            key=lambda r: (
                status_rank.get(r["status"], 1),
                -SEVERITY_ORDER.get(r["severity"], 0),
                r["hostname"],
                r["rule_id"],
            )
        )

        pass_count = sum(1 for r in filtered if r["status"] == "PASS")
        fail_count = sum(1 for r in filtered if r["status"] == "FAIL")
        error_count = sum(1 for r in filtered if r["status"] == "ERROR")

        return {
            "data_mode": self.config.data_mode,
            "selected_hostname": hostname or "ALL",
            "hostnames": hostnames,
            "selected_server_info": inv_by_host.get(hostname) if hostname and hostname != "ALL" else None,
            "summary": {
                "total": len(filtered),
                "pass": pass_count,
                "fail": fail_count,
                "error": error_count,
                "compliance_rate": round((pass_count / len(filtered)) * 100.0, 2) if filtered else 0.0,
            },
            "results": filtered,
        }

    def get_alerts(
        self,
        hostname: Optional[str] = None,
        severity: Optional[str] = None,
        drift_only: bool = False,
    ) -> Dict[str, Any]:
        alerts, _ = self.loader.load_alerts()
        history, _ = self.loader.load_audit_history()
        baseline, _ = self.loader.load_baseline()

        hostnames = sorted({a["hostname"] for a in alerts})

        enriched_alerts: List[Dict[str, Any]] = []
        for alert in alerts:
            rule = baseline.get(alert["rule_id"], {})
            enriched_alerts.append(
                {
                    **alert,
                    "rule_title": rule.get("title", alert["rule_id"]),
                    "category": rule.get("category", "SECURITY"),
                }
            )

        filtered = enriched_alerts
        if hostname and hostname != "ALL":
            filtered = [a for a in filtered if a["hostname"] == hostname]
        if severity and severity.upper() in SEVERITY_ORDER:
            filtered = [a for a in filtered if a["severity"] == severity.upper()]
        if drift_only:
            filtered = [a for a in filtered if a["is_drift"]]

        return {
            "data_mode": self.config.data_mode,
            "hostnames": hostnames,
            "summary": {
                "total_alerts": len(enriched_alerts),
                "drift_count": sum(1 for a in enriched_alerts if a["is_drift"]),
                "critical_high_count": sum(
                    1 for a in enriched_alerts if a["severity"] in {"CRITICAL", "HIGH"}
                ),
                "unacknowledged_count": sum(1 for a in enriched_alerts if not a["acknowledged"]),
                "filtered_count": len(filtered),
            },
            "alerts": filtered,
            "audit_history": list(reversed(history)),
        }

    def get_risk_prioritization(
        self,
        severity: Optional[str] = None,
        kev_only: bool = False,
    ) -> Dict[str, Any]:
        risks, _ = self.loader.load_risk_prioritization()
        fixes, _ = self.loader.load_fix_recommendations()
        baseline, _ = self.loader.load_baseline()
        results, _ = self.loader.load_compliance_results()

        source = "izhar_risk_engine"
        if not risks and results:
            source = "auto_derived_from_compliance"
            failed_by_rule: Dict[str, List[str]] = defaultdict(list)
            for row in results:
                if row["status"] in {"FAIL", "ERROR"}:
                    if row["hostname"] not in failed_by_rule[row["rule_id"]]:
                        failed_by_rule[row["rule_id"]].append(row["hostname"])

            sev_to_cvss = {"CRITICAL": 9.0, "HIGH": 7.5, "MEDIUM": 5.3, "LOW": 3.1}
            ordered_rules = sorted(
                failed_by_rule.items(),
                key=lambda kv: (
                    -SEVERITY_ORDER.get(baseline.get(kv[0], {}).get("severity", "MEDIUM"), 0),
                    -baseline.get(kv[0], {}).get("weight", 1.0),
                    -len(kv[1]),
                ),
            )
            for idx, (rule_id, hosts) in enumerate(ordered_rules, start=1):
                rule = baseline.get(rule_id, {})
                sev = rule.get("severity", "MEDIUM")
                risks.append(
                    {
                        "priority_rank": idx,
                        "rule_id": rule_id,
                        "remediation_ref": rule.get("remediation_ref", f"FIX-{rule_id}"),
                        "title": rule.get("title", rule_id),
                        "category": rule.get("category", "SECURITY"),
                        "severity": sev,
                        "cvss_score": sev_to_cvss.get(sev, 5.0),
                        "cvss_vector": "Estimated from KJK-CA-POLICY-001 baseline",
                        "cisa_kev": False,
                        "related_cve": "-",
                        "priority_level": f"P{min(idx, 4)} - {sev.title()}",
                        "affected_servers": hosts,
                        "risk_description": rule.get("description", ""),
                    }
                )

        enriched: List[Dict[str, Any]] = []
        for risk in risks:
            fix = fixes.get(risk["rule_id"], {})
            rule = baseline.get(risk["rule_id"], {})
            enriched.append(
                {
                    **risk,
                    "remediation_ref": risk.get("remediation_ref") or rule.get("remediation_ref", f"FIX-{risk['rule_id']}"),
                    "expected_value": rule.get("expected_value", "-"),
                    "fix_summary": fix.get("summary", "Sesuaikan konfigurasi dengan KJK-CA-POLICY-001."),
                    "estimated_effort": fix.get("estimated_effort", "5 menit"),
                    "fix_steps": fix.get("steps", []),
                    "remediation_command": fix.get("remediation_command", ""),
                }
            )

        enriched.sort(
            key=lambda r: (
                r["priority_rank"],
                0 if r["cisa_kev"] else 1,
                -r["cvss_score"],
            )
        )

        filtered = enriched
        if severity and severity.upper() in SEVERITY_ORDER:
            filtered = [r for r in filtered if r["severity"] == severity.upper()]
        if kev_only:
            filtered = [r for r in filtered if r["cisa_kev"]]

        return {
            "data_mode": self.config.data_mode,
            "risk_source": source,
            "summary": {
                "total_risks": len(enriched),
                "kev_count": sum(1 for r in enriched if r["cisa_kev"]),
                "critical_count": sum(1 for r in enriched if r["severity"] == "CRITICAL"),
                "high_count": sum(1 for r in enriched if r["severity"] == "HIGH"),
                "max_cvss": max((r["cvss_score"] for r in enriched), default=0.0),
            },
            "risks": filtered,
        }
