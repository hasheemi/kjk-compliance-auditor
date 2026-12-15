"""Audit scheduler (PRD FR-MON-01..03, Bagian 12.1, 16.4).

Commands:
    scheduler.py install [--interval hourly|daily] [--system [--cron-file PATH]] [--dry-run]
    scheduler.py run-once [--rebaseline] [--pipeline PATH] [--timeout SECONDS]
    scheduler.py status

Design notes (deviations from PRD 12.1, see docs/monitoring_documentation.md):
* cron calls ``scheduler.py run-once``, which takes the ``flock`` itself
  (fcntl.flock, same lock file and semantics as ``flock -n``) and then runs
  integration/run_audit.py with COMPLIANCE_PIPELINE_LOCK_HELD=1. Wrapping the
  pipeline in ``/usr/bin/flock`` *and* locking again inside would make every
  run skip itself, because flock locks are per open file description.
* ``install`` defaults to the auditor's own crontab (``crontab -``), which works
  without root. ``--system`` writes /etc/cron.d/compliance-auditor instead and
  must be run by root/admin (``sudo``); that file also lives in
  deployment/cron/compliance-auditor.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from monitoring import history  # noqa: E402
from monitoring.common import APP_ROOT, data_dir, load_json, log_dir, log_event  # noqa: E402

SCHEDULES = {"hourly": "0 * * * *", "daily": "0 2 * * *"}
DEFAULT_TIMEOUT = 300
CRON_USER = "auditor"
SYSTEM_CRON_FILE = Path("/etc/cron.d/compliance-auditor")
BEGIN, END = "# BEGIN compliance-auditor (monitoring/scheduler.py)", "# END compliance-auditor"
LOCK_ENV = "COMPLIANCE_PIPELINE_LOCK_HELD"
CRON_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


# ---------------------------------------------------------------- cron rendering

def resolve_interval(value: str | None) -> str:
    interval = value or os.environ.get("AUDIT_SCHEDULE") or "hourly"
    if interval not in SCHEDULES:
        raise ValueError(f"interval must be one of {', '.join(SCHEDULES)}, got {interval!r}")
    return interval


def default_python(app_root: Path) -> str:
    venv = app_root / "venv" / "bin" / "python"
    return str(venv) if venv.exists() else sys.executable


def cron_command(app_root: Path, python: str) -> str:
    q = shlex.quote
    return (f"/usr/bin/nice -n 10 /usr/bin/timeout {DEFAULT_TIMEOUT + 30} {q(python)} "
            f"{q(str(app_root / 'monitoring' / 'scheduler.py'))} run-once "
            f">> {q(str(app_root / 'logs' / 'cron.log'))} 2>&1")


def render_user_block(app_root: Path, python: str, interval: str) -> str:
    return "\n".join([BEGIN, f"{SCHEDULES[interval]} {cron_command(app_root, python)}", END]) + "\n"


def render_system_file(app_root: Path, python: str, interval: str, user: str = CRON_USER) -> str:
    return "\n".join([
        "# Compliance Auditor - audit terjadwal (PRD 12.1); dipasang oleh "
        "monitoring/scheduler.py install --system",
        "SHELL=/bin/bash",
        f"PATH={CRON_PATH}",
        f"{SCHEDULES[interval]} {user} {cron_command(app_root, python)}",
    ]) + "\n"


def strip_block(text: str) -> str:
    out, skipping = [], False
    for line in text.splitlines():
        if line.strip() == BEGIN:
            skipping = True
        elif skipping and line.strip() == END:
            skipping = False
        elif not skipping:
            out.append(line)
    return "\n".join(out).rstrip("\n") + ("\n" if out else "")


# ---------------------------------------------------------------- crontab I/O

def crontab_bin() -> str:
    return os.environ.get("COMPLIANCE_CRONTAB_BIN", "crontab")


def read_user_crontab() -> str:
    proc = subprocess.run([crontab_bin(), "-l"], capture_output=True, text=True)
    if proc.returncode != 0:
        if "no crontab" in proc.stderr.lower():
            return ""
        raise RuntimeError(f"crontab -l failed: {proc.stderr.strip()}")
    return proc.stdout


def write_user_crontab(text: str) -> None:
    proc = subprocess.run([crontab_bin(), "-"], input=text, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"crontab - failed: {proc.stderr.strip()}")


def install(interval: str, *, system: bool = False, cron_file: Path = SYSTEM_CRON_FILE,
            app_root: Path = APP_ROOT, python: str | None = None, dry_run: bool = False) -> dict:
    """Install (or update) the schedule idempotently. Returns what was (or would be) written."""
    python = python or default_python(app_root)
    if system:
        content = render_system_file(app_root, python, interval)
        current = cron_file.read_text() if cron_file.exists() else None
        changed = current != content
        if changed and not dry_run:
            cron_file.parent.mkdir(parents=True, exist_ok=True)
            # cron ignores names containing "." so the temp file is never run
            tmp = cron_file.with_name(f".{cron_file.name}.tmp")
            tmp.write_text(content)
            os.chmod(tmp, 0o644)
            os.replace(tmp, cron_file)
        return {"mode": "system", "path": str(cron_file), "changed": changed,
                "dry_run": dry_run, "content": content}
    old = read_user_crontab()
    new = strip_block(old) + render_user_block(app_root, python, interval)
    changed = new != old
    if changed and not dry_run:
        write_user_crontab(new)
    return {"mode": "user", "changed": changed, "dry_run": dry_run, "content": new}


# ---------------------------------------------------------------- run-once

def lock_path() -> Path:
    return data_dir() / "state" / "pipeline.lock"


def default_pipeline() -> Path:
    env = os.environ.get("COMPLIANCE_PIPELINE")
    return Path(env) if env else APP_ROOT / "integration" / "run_audit.py"


def run_once(*, pipeline: Path | None = None, rebaseline: bool = False,
             timeout: float = DEFAULT_TIMEOUT, lock: Path | None = None) -> int:
    """Run the pipeline once under a non-blocking lock. Exit codes follow PRD FR-INT-04."""
    pipeline = Path(pipeline or default_pipeline())
    lock = Path(lock or lock_path())
    lock.parent.mkdir(parents=True, exist_ok=True)
    with open(lock, "a") as fh:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log_event("warning", "scheduler", "skipped_locked", lock=str(lock))
            return 0
        if not pipeline.exists():
            log_event("error", "scheduler", "pipeline_missing", pipeline=str(pipeline))
            print(f"error: pipeline not found: {pipeline}", file=sys.stderr)
            return 2
        args = [sys.executable, str(pipeline)] + (["--rebaseline"] if rebaseline else [])
        env = dict(os.environ, **{LOCK_ENV: "1"})
        log_event("info", "scheduler", "run_started", pipeline=str(pipeline), rebaseline=rebaseline)
        start = time.monotonic()
        try:
            code = subprocess.run(args, env=env, timeout=timeout).returncode
        except subprocess.TimeoutExpired:
            log_event("error", "scheduler", "pipeline_timeout", timeout_s=timeout,
                      duration_ms=int((time.monotonic() - start) * 1000))
            return 2
        level = "info" if code == 0 else ("warning" if code == 1 else "error")
        log_event(level, "scheduler", "run_finished", exit_code=code,
                  duration_ms=int((time.monotonic() - start) * 1000))
        return code if code in (0, 1, 2) else 2


# ---------------------------------------------------------------- status

def lock_held(lock: Path | None = None) -> bool:
    lock = Path(lock or lock_path())
    if not lock.exists():
        return False
    with open(lock, "a") as fh:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        return False


def _schedule_line(text: str, system: bool) -> str | None:
    if system:
        lines = [x for x in text.splitlines() if x and not x.startswith("#") and "=" not in x.split()[0]]
        return lines[0] if lines else None
    inside = False
    for line in text.splitlines():
        if line.strip() == BEGIN:
            inside = True
        elif line.strip() == END:
            inside = False
        elif inside and line.strip():
            return line
    return None


def status(cron_file: Path = SYSTEM_CRON_FILE) -> dict:
    try:
        user_line = _schedule_line(read_user_crontab(), system=False)
        user_error = None
    except (RuntimeError, FileNotFoundError) as exc:
        user_line, user_error = None, str(exc)
    system_line = _schedule_line(cron_file.read_text(), system=True) if cron_file.exists() else None
    line = user_line or system_line
    interval = next((name for name, expr in SCHEDULES.items() if line and line.startswith(expr + " ")), None)
    base = data_dir()
    alerts = (load_json(base / "alert_logs.json") or {}).get("alerts", [])
    return {
        "installed": bool(line),
        "mode": "user" if user_line else ("system" if system_line else None),
        "interval": interval,
        "cron_line": line,
        "crontab_error": user_error,
        "lock_held": lock_held(),
        "pipeline": str(default_pipeline()),
        "pipeline_exists": default_pipeline().exists(),
        "last_audit": history.latest_run(base),
        "open_alerts": sum(a.get("status") == "open" for a in alerts),
        "log": str(log_dir() / "audit.log"),
    }


# ---------------------------------------------------------------- CLI

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Compliance Auditor scheduler.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_inst = sub.add_parser("install", help="install/update the cron schedule (idempotent)")
    p_inst.add_argument("--interval", choices=sorted(SCHEDULES), help="default: $AUDIT_SCHEDULE or hourly")
    p_inst.add_argument("--system", action="store_true", help="write /etc/cron.d file (needs root)")
    p_inst.add_argument("--cron-file", type=Path, default=SYSTEM_CRON_FILE)
    p_inst.add_argument("--python", help="python interpreter for cron (default: <app>/venv/bin/python)")
    p_inst.add_argument("--dry-run", action="store_true", help="print what would be written")
    p_run = sub.add_parser("run-once", help="run the pipeline once under the lock")
    p_run.add_argument("--rebaseline", action="store_true")
    p_run.add_argument("--pipeline", type=Path, help="default: $COMPLIANCE_PIPELINE or integration/run_audit.py")
    p_run.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    sub.add_parser("status", help="show schedule, lock and last audit")
    args = ap.parse_args(argv)

    try:
        if args.cmd == "install":
            out = install(resolve_interval(args.interval), system=args.system, cron_file=args.cron_file,
                          python=args.python, dry_run=args.dry_run)
            if out["changed"] and not args.dry_run:
                log_event("info", "scheduler", "schedule_installed", mode=out["mode"])
            print(json.dumps(out, indent=2))
            return 0
        if args.cmd == "run-once":
            return run_once(pipeline=args.pipeline, rebaseline=args.rebaseline, timeout=args.timeout)
        print(json.dumps(status(), indent=2))
        return 0
    except (ValueError, RuntimeError, PermissionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
