"""Flask application serving the Compliance Auditor Dashboard and REST API."""

import csv
import io
import os
from typing import Optional

from flask import Flask, Response, jsonify, render_template, request

from integration.aggregator import ComplianceAggregator
from integration.config import IntegrationConfig
from integration.runner import trigger_audit_pipeline


def _safe_csv_cell(value: object) -> str:
    """Prevent CSV formula injection when opening exported reports in spreadsheets."""
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def create_app(config: Optional[IntegrationConfig] = None) -> Flask:
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config["JSON_SORT_KEYS"] = False

    integration_config = config or IntegrationConfig.from_env()
    aggregator = ComplianceAggregator(integration_config)
    app.extensions["aggregator"] = aggregator
    app.extensions["integration_config"] = integration_config

    @app.after_request
    def add_security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:;",
        )
        return response

    @app.context_processor
    def inject_global_context():
        health = aggregator.get_module_health()
        return {
            "data_mode": health["data_mode"],
            "loaded_modules": health["loaded_count"],
            "total_modules": health["total_modules"],
            "active_page": request.endpoint or "overview",
        }

    # --- Web Dashboard Views ---

    @app.route("/")
    def overview():
        data = aggregator.get_overview()
        return render_template("overview.html", data=data)

    @app.route("/audit")
    @app.route("/audit/<hostname>")
    def audit_details(hostname: Optional[str] = None):
        selected_host = hostname or request.args.get("hostname", "ALL")
        status_filter = request.args.get("status", "ALL")
        severity_filter = request.args.get("severity", "ALL")
        search_query = request.args.get("q", "")

        data = aggregator.get_audit_details(
            hostname=selected_host,
            status=None if status_filter == "ALL" else status_filter,
            severity=None if severity_filter == "ALL" else severity_filter,
            query=search_query,
        )
        return render_template(
            "audit_details.html",
            data=data,
            filters={
                "hostname": selected_host,
                "status": status_filter,
                "severity": severity_filter,
                "q": search_query,
            },
        )

    @app.route("/alerts")
    def alerts_view():
        selected_host = request.args.get("hostname", "ALL")
        severity_filter = request.args.get("severity", "ALL")
        drift_only = request.args.get("drift_only", "").lower() in {"1", "true", "on", "yes"}

        data = aggregator.get_alerts(
            hostname=selected_host,
            severity=None if severity_filter == "ALL" else severity_filter,
            drift_only=drift_only,
        )
        return render_template(
            "alerts.html",
            data=data,
            filters={
                "hostname": selected_host,
                "severity": severity_filter,
                "drift_only": drift_only,
            },
        )

    @app.route("/risks")
    def risks_view():
        severity_filter = request.args.get("severity", "ALL")
        kev_only = request.args.get("kev_only", "").lower() in {"1", "true", "on", "yes"}

        data = aggregator.get_risk_prioritization(
            severity=None if severity_filter == "ALL" else severity_filter,
            kev_only=kev_only,
        )
        return render_template(
            "risk_prioritization.html",
            data=data,
            filters={
                "severity": severity_filter,
                "kev_only": kev_only,
            },
        )

    # --- REST API Endpoints ---

    @app.route("/api/health")
    def api_health():
        return jsonify(aggregator.get_module_health())

    @app.route("/api/overview")
    def api_overview():
        return jsonify(aggregator.get_overview())

    @app.route("/api/audit")
    def api_audit():
        hostname = request.args.get("hostname", "ALL")
        status_filter = request.args.get("status")
        severity_filter = request.args.get("severity")
        query = request.args.get("q")
        return jsonify(
            aggregator.get_audit_details(
                hostname=hostname,
                status=status_filter,
                severity=severity_filter,
                query=query,
            )
        )

    @app.route("/api/alerts")
    def api_alerts():
        hostname = request.args.get("hostname", "ALL")
        severity_filter = request.args.get("severity")
        drift_only = request.args.get("drift_only", "").lower() in {"1", "true", "yes"}
        return jsonify(
            aggregator.get_alerts(
                hostname=hostname,
                severity=severity_filter,
                drift_only=drift_only,
            )
        )

    @app.route("/api/risks")
    def api_risks():
        severity_filter = request.args.get("severity")
        kev_only = request.args.get("kev_only", "").lower() in {"1", "true", "yes"}
        return jsonify(
            aggregator.get_risk_prioritization(
                severity=severity_filter,
                kev_only=kev_only,
            )
        )

    @app.route("/api/export/audit.csv")
    def api_export_audit_csv():
        hostname = request.args.get("hostname", "ALL")
        data = aggregator.get_audit_details(hostname=hostname)
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(
            [
                "hostname",
                "ip_address",
                "rule_id",
                "category",
                "severity",
                "status",
                "expected_value",
                "actual_value",
                "timestamp",
            ]
        )
        for row in data["results"]:
            writer.writerow(
                [
                    _safe_csv_cell(row["hostname"]),
                    _safe_csv_cell(row["ip_address"]),
                    _safe_csv_cell(row["rule_id"]),
                    _safe_csv_cell(row["category"]),
                    _safe_csv_cell(row["severity"]),
                    _safe_csv_cell(row["status"]),
                    _safe_csv_cell(row["expected_value"]),
                    _safe_csv_cell(row["actual_value"]),
                    _safe_csv_cell(row["timestamp"]),
                ]
            )
        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=compliance_audit_report.csv"},
        )

    @app.route("/api/pipeline/run", methods=["POST"])
    def api_pipeline_run():
        result = trigger_audit_pipeline(integration_config)
        status_code = 200 if result["ok"] else 202
        return jsonify(result), status_code

    return app


app = create_app()

if __name__ == "__main__":
    host = os.getenv("DASHBOARD_HOST", "127.0.0.1")
    port = int(os.getenv("DASHBOARD_PORT", "8000"))
    debug = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    app.run(host=host, port=port, debug=debug)
