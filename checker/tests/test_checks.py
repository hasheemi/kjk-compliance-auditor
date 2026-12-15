"""Unit tests for the compliance checker checks and CLI (pytest)."""

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT / "checker"))

from checks import CHECKERS, check_port_001, check_sudo_001  # noqa: E402


def load_cases():
    data = json.loads(
        (PROJECT_ROOT / "policy" / "test_cases.json").read_text(encoding="utf-8")
    )
    return {case["case_id"]: case for case in data["cases"]}


CASES = load_cases()


@pytest.mark.parametrize("case_id", sorted(CASES))
def test_expected_status(case_id):
    case = CASES[case_id]
    for rule_id, expected_status in case["expected_status"].items():
        rule = next(
            r for r in json.loads(
                (PROJECT_ROOT / "policy" / "baseline.json").read_text(encoding="utf-8")
            )["rules"]
            if r["rule_id"] == rule_id
        )
        result = CHECKERS[rule_id](case["facts"], rule["expected"], "2026-12-15T00:00:00Z")
        assert result["status"] == expected_status, f"{case_id} {rule_id}"


def test_sudo_variants():
    facts = CASES["TC-01"]["facts"].copy()
    facts["sudo"] = {
        "files": {
            "/etc/sudoers": (
                "%sudo ALL=(ALL:ALL) ALL\n"
                "auditor ALL=(root) NOPASSWD: /usr/local/sbin/compliance-collect\n"
            )
        },
        "groups": {"sudo": ["admin"]},
    }
    assert check_sudo_001(facts, ["admin"], "now")["status"] == "PASS"

    facts["sudo"]["files"]["/etc/sudoers"] = "developer ALL=(ALL:ALL) ALL\n"
    result = check_sudo_001(facts, ["admin"], "now")
    assert result["status"] == "FAIL"
    assert result["actual"] == ["developer"]


def test_port_loopback_filtered():
    facts = CASES["TC-01"]["facts"].copy()
    facts["ports"] = {
        "listening_tcp": [
            {"address": "0.0.0.0", "port": 22, "process": "sshd"},
            {"address": "127.0.0.1", "port": 8000, "process": "gunicorn"},
            {"address": "::1", "port": 9000, "process": "x"},
        ]
    }
    result = check_port_001(facts, [22], "now")
    assert result["status"] == "PASS"
    assert result["actual"] == [22]
