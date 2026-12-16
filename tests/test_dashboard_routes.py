"""Route and REST API tests for Compliance Auditor Dashboard."""

import json
from pathlib import Path
import re
import tempfile
import unittest

from dashboard.app import create_app
from integration.config import IntegrationConfig, REPO_ROOT


class TestDashboardRoutes(unittest.TestCase):
    def setUp(self) -> None:
        config = IntegrationConfig(
            data_mode="mock",
            data_dir=REPO_ROOT / "integration" / "mock_data",
            baseline_file=REPO_ROOT / "policy" / "baseline.json",
            inventory_file=REPO_ROOT / "server_inventory.json",
        )
        self.app = create_app(config)
        self.app.testing = True
        self.client = self.app.test_client()

    def test_html_pages_render_real_server_and_security_headers(self) -> None:
        pages = [
            ("/", "kelompok3-kjk-104749"),
            ("/audit", "SSH-001"),
            ("/audit/kelompok3-kjk-104749", "PORT-001"),
            ("/alerts", "RECOVERY"),
            ("/risks", "CISA KEV"),
        ]
        for path, expected_text in pages:
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 200, f"Gagal pada route {path}")
            self.assertIn(expected_text, resp.get_data(as_text=True))
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(resp.headers.get("X-Frame-Options"), "SAMEORIGIN")

    def test_api_endpoints_and_csv_export(self) -> None:
        self.assertTrue(self.client.get("/api/health").get_json()["healthy"])
        self.assertEqual(self.client.get("/api/overview").get_json()["kpis"]["average_score"], 50.0)
        self.assertEqual(len(self.client.get("/api/alerts?drift_only=true").get_json()["alerts"]), 2)
        self.assertEqual(len(self.client.get("/api/risks?kev_only=true").get_json()["risks"]), 1)

        csv_resp = self.client.get("/api/export/audit.csv")
        self.assertEqual(csv_resp.status_code, 200)
        self.assertIn("kelompok3-kjk-104749", csv_resp.get_data(as_text=True))

    def test_overview_trend_chart_windowing_single_point_empty_and_csp(self) -> None:
        """Isolated regression test for trend chart edge cases: 30 runs, 1 run, 0 runs, escaping & CSP."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cfg = IntegrationConfig(
                data_mode="live",
                data_dir=tmp,
                baseline_file=REPO_ROOT / "policy" / "baseline.json",
                inventory_file=REPO_ROOT / "server_inventory.json",
            )
            app = create_app(cfg)
            app.testing = True
            client = app.test_client()

            # 1) 30 audit history entries -> windowed to latest 10 points
            history_30 = [
                {
                    "audit_id": f"audit-20261215-{idx:02d}",
                    "timestamp": f"2026-12-15T{idx // 2:02d}:{(idx % 2) * 30:02d}:00Z",
                    "average_score": float((idx * 17) % 101),
                    "total_pass": (idx % 4) + 1,
                    "total_fail": 4 - ((idx % 4) + 1),
                    "drift_count": idx % 3,
                    "server_scores": {"kelompok3-kjk-104749": float((idx * 17) % 101)},
                }
                for idx in range(30)
            ]
            (tmp / "audit_history.json").write_text(
                json.dumps({"schema_version": "1.0", "history": history_30}),
                encoding="utf-8",
            )

            resp_30 = client.get("/")
            self.assertEqual(resp_30.status_code, 200)
            csp_30 = resp_30.headers.get("Content-Security-Policy", "")
            self.assertIn("script-src 'self'", csp_30)
            html_30 = resp_30.get_data(as_text=True)
            self.assertIn("10 Terbaru / 30 Sesi", html_30)
            self.assertEqual(html_30.count('class="trend-hit"'), 10)
            self.assertIn('class="trend-line"', html_30)
            self.assertIn('class="trend-area"', html_30)
            self.assertIsNone(re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html_30, re.IGNORECASE))
            self.assertIsNone(re.search(r"\son[a-z]+\s*=", html_30, re.IGNORECASE))

            # 2) Single audit history entry -> no division by zero, centered point + halo, XSS escaped
            history_1 = [
                {
                    "audit_id": 'run-<script>alert("xss")</script>',
                    "timestamp": "",
                    "average_score": 85.5,
                    "total_pass": 3,
                    "total_fail": 1,
                    "drift_count": 0,
                    "server_scores": {"kelompok3-kjk-104749": 85.5},
                }
            ]
            (tmp / "audit_history.json").write_text(
                json.dumps({"schema_version": "1.0", "history": history_1}),
                encoding="utf-8",
            )

            resp_1 = client.get("/")
            self.assertEqual(resp_1.status_code, 200)
            self.assertIn("script-src 'self'", resp_1.headers.get("Content-Security-Policy", ""))
            html_1 = resp_1.get_data(as_text=True)
            self.assertIn('<span class="chip">1 Sesi</span>', html_1)
            self.assertEqual(html_1.count('class="trend-hit"'), 1)
            self.assertIn('class="trend-single-halo"', html_1)
            self.assertNotIn('class="trend-line"', html_1)
            self.assertNotIn('<script>alert("xss")</script>', html_1)

            # 3) Empty audit history -> renders empty state cleanly
            (tmp / "audit_history.json").write_text(
                json.dumps({"schema_version": "1.0", "history": []}),
                encoding="utf-8",
            )

            resp_0 = client.get("/")
            self.assertEqual(resp_0.status_code, 200)
            self.assertIn("script-src 'self'", resp_0.headers.get("Content-Security-Policy", ""))
            html_0 = resp_0.get_data(as_text=True)
            self.assertEqual(html_0.count('class="trend-hit"'), 0)
            self.assertIn("Belum ada data audit_history.json", html_0)


if __name__ == "__main__":
    unittest.main()
