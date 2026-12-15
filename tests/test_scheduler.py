"""Scheduler tests (PRD FR-MON-01..03, Bagian 12.1, T-16)."""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from monitoring import monitor, scheduler
from conftest import REPO_ROOT, at

FAKE_CRONTAB = """#!/bin/bash
f="$FAKE_CRONTAB_FILE"
if [ "$1" = "-l" ]; then
  [ -f "$f" ] && cat "$f" && exit 0
  echo "no crontab for $(whoami)" >&2; exit 1
elif [ "$1" = "-" ]; then
  cat > "$f"
fi
"""


@pytest.fixture
def fake_crontab(tmp_path, monkeypatch):
    script = tmp_path / "crontab"
    script.write_text(FAKE_CRONTAB)
    script.chmod(0o755)
    store = tmp_path / "crontab.txt"
    monkeypatch.setenv("COMPLIANCE_CRONTAB_BIN", str(script))
    monkeypatch.setenv("FAKE_CRONTAB_FILE", str(store))
    return store


def write_pipeline(path: Path, body: str) -> Path:
    path.write_text("import os, sys, time\n" + body)
    return path


def log_events(data_dir):
    log = data_dir.parent / "logs" / "audit.log"
    return [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []


# ---------------------------------------------------------------- install

def test_interval_resolution(monkeypatch):
    monkeypatch.delenv("AUDIT_SCHEDULE", raising=False)
    assert scheduler.resolve_interval(None) == "hourly"
    monkeypatch.setenv("AUDIT_SCHEDULE", "daily")
    assert scheduler.resolve_interval(None) == "daily"
    assert scheduler.resolve_interval("hourly") == "hourly"
    with pytest.raises(ValueError):
        scheduler.resolve_interval("weekly")


def test_deployment_cron_file_matches_renderer():
    rendered = scheduler.render_system_file(Path("/opt/compliance-auditor"),
                                            "/opt/compliance-auditor/venv/bin/python", "hourly")
    assert (REPO_ROOT / "deployment/cron/compliance-auditor").read_text() == rendered
    assert "0 * * * * auditor /usr/bin/nice -n 10" in rendered
    assert scheduler.render_system_file(Path("/opt/x"), "/p", "daily").splitlines()[-1].startswith("0 2 * * * auditor")


def test_user_install_is_idempotent_and_keeps_other_entries(fake_crontab, tmp_path):
    fake_crontab.write_text("MAILTO=\"\"\n15 4 * * * /usr/bin/echo keep-me\n")
    app = tmp_path / "app"
    first = scheduler.install("hourly", app_root=app, python="/usr/bin/python3")
    second = scheduler.install("hourly", app_root=app, python="/usr/bin/python3")
    assert first["changed"] and not second["changed"]
    text = fake_crontab.read_text()
    assert text.count(scheduler.BEGIN) == 1 and "keep-me" in text
    scheduler.install("daily", app_root=app, python="/usr/bin/python3")
    text = fake_crontab.read_text()
    assert text.count(scheduler.BEGIN) == 1 and "\n0 2 * * * /usr/bin/nice" in text


def test_user_install_with_no_existing_crontab_and_dry_run(fake_crontab, tmp_path):
    out = scheduler.install("hourly", app_root=tmp_path, python="py", dry_run=True)
    assert out["changed"] and not fake_crontab.exists()
    scheduler.install("hourly", app_root=tmp_path, python="py")
    assert fake_crontab.read_text().startswith(scheduler.BEGIN)


def test_system_install_writes_0644_file(tmp_path):
    target = tmp_path / "cron.d" / "compliance-auditor"
    out = scheduler.install("hourly", system=True, cron_file=target, app_root=tmp_path, python="py")
    assert out["changed"] and oct(target.stat().st_mode & 0o777) == "0o644"
    again = scheduler.install("hourly", system=True, cron_file=target, app_root=tmp_path, python="py")
    assert not again["changed"]
    assert sorted(p.name for p in target.parent.iterdir()) == ["compliance-auditor"]


def test_paths_with_spaces_are_quoted(tmp_path):
    cmd = scheduler.cron_command(Path("/opt/my app"), "/usr/bin/python3")
    assert "'/opt/my app/monitoring/scheduler.py'" in cmd


# ---------------------------------------------------------------- run-once

def test_run_once_passes_exit_code_and_lock_env(data_dir, tmp_path):
    marker = tmp_path / "ran.txt"
    pipe = write_pipeline(tmp_path / "pipe.py",
                          f"open({str(marker)!r}, 'w').write(os.environ.get('{scheduler.LOCK_ENV}', '') "
                          f"+ ' ' + ' '.join(sys.argv[1:]))\nsys.exit(1)\n")
    assert scheduler.run_once(pipeline=pipe, rebaseline=True) == 1
    assert marker.read_text() == "1 --rebaseline"
    events = [e["event"] for e in log_events(data_dir)]
    assert events == ["run_started", "run_finished"]


def test_run_once_missing_pipeline_returns_2(data_dir, tmp_path):
    assert scheduler.run_once(pipeline=tmp_path / "nope.py") == 2
    assert log_events(data_dir)[-1]["event"] == "pipeline_missing"


def test_run_once_timeout_returns_2(data_dir, tmp_path):
    pipe = write_pipeline(tmp_path / "slow.py", "time.sleep(5)\n")
    assert scheduler.run_once(pipeline=pipe, timeout=0.5) == 2
    assert log_events(data_dir)[-1]["event"] == "pipeline_timeout"


def test_concurrent_run_is_skipped(data_dir, tmp_path):  # T-16
    pipe = write_pipeline(tmp_path / "slow.py", "time.sleep(3)\n")
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT))
    first = subprocess.Popen([sys.executable, str(REPO_ROOT / "monitoring/scheduler.py"), "run-once",
                              "--pipeline", str(pipe)], env=env)
    try:
        deadline = time.time() + 5
        while not scheduler.lock_held() and time.time() < deadline:
            time.sleep(0.05)
        assert scheduler.lock_held()
        assert scheduler.run_once(pipeline=pipe) == 0                # second run skipped
    finally:
        assert first.wait(10) == 0
    events = [e["event"] for e in log_events(data_dir)]
    assert "skipped_locked" in events and events.count("run_finished") == 1
    assert not scheduler.lock_held()


@pytest.mark.skipif(shutil.which("flock") is None, reason="util-linux flock not installed")
def test_lock_is_compatible_with_flock_command(data_dir, tmp_path):
    lock = scheduler.lock_path()
    lock.parent.mkdir(parents=True, exist_ok=True)
    holder = subprocess.Popen(["flock", "-n", str(lock), "sleep", "2"])
    try:
        time.sleep(0.3)
        assert scheduler.run_once(pipeline=tmp_path / "unused.py") == 0
        assert log_events(data_dir)[-1]["event"] == "skipped_locked"
    finally:
        holder.wait(5)


# ---------------------------------------------------------------- status

def test_status_reports_schedule_and_last_audit(data_dir, fake_crontab, tmp_path, results):
    st = scheduler.status(cron_file=tmp_path / "absent")
    assert st["installed"] is False and st["last_audit"] is None and st["open_alerts"] == 0
    scheduler.install("daily", app_root=tmp_path, python="py")
    monitor.process_audit(results("TC-05"), now=at())
    st = scheduler.status(cron_file=tmp_path / "absent")
    assert st["installed"] and st["mode"] == "user" and st["interval"] == "daily"
    assert st["last_audit"]["audit_id"] == "20261215T030000Z-vm-kjk-01"
    assert st["open_alerts"] == 1 and st["lock_held"] is False


def test_status_reads_system_file(data_dir, fake_crontab, tmp_path):
    target = tmp_path / "compliance-auditor"
    scheduler.install("hourly", system=True, cron_file=target, app_root=tmp_path, python="py")
    st = scheduler.status(cron_file=target)
    assert st["mode"] == "system" and st["interval"] == "hourly"


def test_cli_install_dry_run_and_bad_interval(fake_crontab, capsys):
    assert scheduler.main(["install", "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["dry_run"] is True
    with pytest.raises(SystemExit):
        scheduler.main(["install", "--interval", "weekly"])
