"""Route and REST API tests for Compliance Auditor Dashboard."""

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


if __name__ == "__main__":
    unittest.main()
