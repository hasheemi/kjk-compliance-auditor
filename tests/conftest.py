"""Shared pytest setup for the monitoring tests."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests" / "fixtures" / "monitoring"))

import build_fixtures  # noqa: E402

T0 = datetime(2026, 12, 15, 3, 0, 0, tzinfo=timezone.utc)


def at(hours: float = 0, minutes: float = 0) -> datetime:
    """A point in time relative to T0 (2026-12-15T03:00:00Z)."""
    return T0 + timedelta(hours=hours, minutes=minutes)


@pytest.fixture
def results():
    """results('TC-05', hours=1) -> PRD 10.6 compliance_results for that case/time."""
    def make(case_id: str, hours: float = 0, **kw):
        return build_fixtures.build_results(case_id, at(hours), **kw)
    return make


@pytest.fixture
def schema():
    """schema('alert_logs') -> validator for contracts/<name>.schema.json."""
    from jsonschema import Draft202012Validator

    def load(name: str):
        doc = json.loads((REPO_ROOT / "contracts" / f"{name}.schema.json").read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(doc)
        return Draft202012Validator(doc)
    return load


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    """Isolated data/ and logs/ directories."""
    d = tmp_path / "data"
    logs = tmp_path / "logs"
    monkeypatch.setenv("COMPLIANCE_DATA_DIR", str(d))
    monkeypatch.setenv("COMPLIANCE_LOG_DIR", str(logs))
    return d
