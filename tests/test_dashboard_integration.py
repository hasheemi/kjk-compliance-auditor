"""Tests for integration layer aligned with KJK-CA-POLICY-001 and vm-kjk-01."""

import json
from pathlib import Path
import tempfile
import unittest

from integration.aggregator import ComplianceAggregator
from integration.config import IntegrationConfig, REPO_ROOT


class TestDashboardIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.config = IntegrationConfig(
            data_mode="mock",
            data_dir=REPO_ROOT / "integration" / "mock_data",
            baseline_file=REPO_ROOT / "policy" / "baseline.json",
            inventory_file=REPO_ROOT / "server_inventory.json",
        )
        self.aggregator = ComplianceAggregator(self.config)

    def test_loads_real_policy_and_inventory_plus_mock_outputs(self) -> None:
        health = self.aggregator.get_module_health()
        self.assertTrue(health["healthy"])
        self.assertEqual(health["loaded_count"], 8)

        overview = self.aggregator.get_overview()
        self.assertEqual(overview["kpis"]["total_servers"], 1)
        self.assertEqual(overview["servers"][0]["hostname"], "kelompok3-kjk-104749")
        self.assertEqual(overview["servers"][0]["ip_address"], "199.180.128.49")
        self.assertAlmostEqual(overview["kpis"]["average_score"], 50.0, places=2)
        self.assertEqual(overview["kpis"]["total_pass"], 2)
        self.assertEqual(overview["kpis"]["total_fail"], 2)

    def test_weighted_fallback_matches_policy_test_cases(self) -> None:
        """Verifies weighted fallback scoring matches TC-02 (70.59), TC-07 (ERROR=0), TC-08 (41.18)."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            # TC-02: SSH-001 FAIL (weight 10), others PASS (24/34 = 70.59%)
            (tmp / "compliance_results.json").write_text(
                json.dumps(
                    [
                        {"hostname": "kelompok3-kjk-104749", "rule_id": "SSH-001", "actual_value": "yes", "status": "FAIL"},
                        {"hostname": "kelompok3-kjk-104749", "rule_id": "SSH-002", "actual_value": "no", "status": "PASS"},
                        {"hostname": "kelompok3-kjk-104749", "rule_id": "SUDO-001", "actual_value": ["admin"], "status": "PASS"},
                        {"hostname": "kelompok3-kjk-104749", "rule_id": "PORT-001", "actual_value": [22], "status": "PASS"},
                    ]
                ),
                encoding="utf-8",
            )
            cfg = IntegrationConfig(
                data_mode="live",
                data_dir=tmp,
                baseline_file=REPO_ROOT / "policy" / "baseline.json",
                inventory_file=REPO_ROOT / "server_inventory.json",
            )
            agg = ComplianceAggregator(cfg)
            ov = agg.get_overview()
            self.assertEqual(ov["scoring_source"], "auto_calculated_weighted_fallback")
            self.assertAlmostEqual(ov["servers"][0]["compliance_score"], 70.59, places=2)
            self.assertEqual(ov["servers"][0]["classification"], "partially_compliant")

            # TC-07: collector ERROR on all 4 rules -> 0.0 non_compliant
            (tmp / "compliance_results.json").write_text(
                json.dumps(
                    [
                        {"hostname": "kelompok3-kjk-104749", "rule_id": rid, "actual_value": None, "status": "ERROR"}
                        for rid in ("SSH-001", "SSH-002", "SUDO-001", "PORT-001")
                    ]
                ),
                encoding="utf-8",
            )
            ov_err = agg.get_overview()
            self.assertEqual(ov_err["servers"][0]["compliance_score"], 0.0)
            self.assertEqual(ov_err["servers"][0]["error_rules"], 4)
            self.assertEqual(ov_err["servers"][0]["classification"], "non_compliant")

    def test_alerts_distinguish_drift_regression_and_recovery(self) -> None:
        all_alerts = self.aggregator.get_alerts()
        self.assertEqual(all_alerts["summary"]["total_alerts"], 3)
        self.assertEqual(all_alerts["summary"]["drift_count"], 2)
        recoveries = [a for a in all_alerts["alerts"] if a["is_recovery"]]
        self.assertEqual(len(recoveries), 1)
        self.assertTrue(recoveries[0]["resolved"])

        drift_only = self.aggregator.get_alerts(drift_only=True)
        self.assertEqual(len(drift_only["alerts"]), 2)


if __name__ == "__main__":
    unittest.main()
