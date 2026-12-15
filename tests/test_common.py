import json
import os

import pytest

from monitoring import common
from conftest import at


def test_timestamp_roundtrip_and_compact():
    assert common.format_ts(at(1, 0)) == "2026-12-15T04:00:00Z"
    assert common.parse_ts("2026-12-15T04:00:00Z") == at(1)
    assert common.compact_ts(at(0, 0.1)) == "20261215T030006Z"


def test_canonical_ignores_key_order():
    assert common.canonical({"b": 1, "a": [1, 2]}) == common.canonical({"a": [1, 2], "b": 1})
    assert common.canonical([22, 8080]) != common.canonical([8080, 22])


def test_atomic_write_leaves_no_temp_file(tmp_path):
    target = tmp_path / "sub" / "x.json"
    common.atomic_write_json(target, {"a": 1})
    common.atomic_write_json(target, {"a": 2})
    assert json.loads(target.read_text()) == {"a": 2}
    assert [p.name for p in target.parent.iterdir()] == ["x.json"]
    assert oct(os.stat(target).st_mode & 0o777) == "0o640"


def test_load_json_missing_and_corrupt(tmp_path):
    assert common.load_json(tmp_path / "none.json", default={}) == {}
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(common.JsonFileError):
        common.load_json(bad)


def test_log_event_writes_json_line(tmp_path):
    log = tmp_path / "logs" / "audit.log"
    common.log_event("info", "drift", "drift_detected", audit_id="a1", server_id="vm-kjk-01",
                     log_path=log, now=at(), events=2)
    common.log_event("warning", "scheduler", "skipped_locked", log_path=log, now=at())
    lines = [json.loads(line) for line in log.read_text().splitlines()]
    assert lines[0] == {"ts": "2026-12-15T03:00:00Z", "level": "info", "module": "drift",
                        "audit_id": "a1", "server_id": "vm-kjk-01", "event": "drift_detected",
                        "events": 2}
    assert lines[1]["event"] == "skipped_locked"


def test_server_dir_rejects_path_tricks(tmp_path):
    assert common.server_dir(tmp_path, "vm-kjk-01") == tmp_path / "servers" / "vm-kjk-01"
    for bad in ("", "..", "a/b"):
        with pytest.raises(ValueError):
            common.server_dir(tmp_path, bad)
