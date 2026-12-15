"""Shared helpers for the monitoring module: paths, time, JSON I/O, JSON-lines logging.

Kept dependency-free (stdlib only) and Python 3.10 compatible.
"""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"
APP_ROOT = Path(os.environ.get("COMPLIANCE_APP_DIR", Path(__file__).resolve().parent.parent))


def data_dir() -> Path:
    """Data directory (PRD 10.2): $COMPLIANCE_DATA_DIR or <app>/data."""
    return Path(os.environ.get("COMPLIANCE_DATA_DIR", APP_ROOT / "data"))


def log_dir() -> Path:
    """Log directory (PRD 12.5): $COMPLIANCE_LOG_DIR or <app>/logs."""
    return Path(os.environ.get("COMPLIANCE_LOG_DIR", APP_ROOT / "logs"))


def server_dir(base: Path, server_id: str) -> Path:
    if not server_id or "/" in server_id or server_id in (".", ".."):
        raise ValueError(f"invalid server_id: {server_id!r}")
    return Path(base) / "servers" / server_id


# ---------------------------------------------------------------- time

def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def format_ts(dt: datetime) -> str:
    """ISO-8601 UTC with 'Z' suffix, second precision (PRD 10.1)."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(value: str) -> datetime:
    """Parse 'YYYY-MM-DDTHH:MM:SSZ' (Python 3.10 fromisoformat does not accept 'Z')."""
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compact_ts(dt: datetime) -> str:
    """'20261215T030006Z', used in alert_id (PRD 12.4)."""
    return dt.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


# ---------------------------------------------------------------- JSON

def canonical(value: Any) -> str:
    """Canonical JSON (sorted keys, no whitespace) so equal data compares equal (PRD 12.3)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class JsonFileError(ValueError):
    """A JSON file exists but cannot be parsed."""


def load_json(path: Path | str, default: Any = None) -> Any:
    """Return parsed JSON, or ``default`` if the file does not exist.

    A file that exists but is not valid JSON raises JsonFileError: silently
    treating a corrupt state file as "no previous audit" would hide drift.
    """
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return default
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise JsonFileError(f"{path}: invalid JSON ({exc})") from exc


def atomic_write_json(path: Path | str, data: Any, mode: int = 0o640) -> Path:
    """Write JSON atomically: temp file in the same directory, fsync, os.replace (PRD FR-INT-03)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    return path


# ---------------------------------------------------------------- logging

def log_event(level: str, module: str, event: str, *, audit_id: str | None = None,
              server_id: str | None = None, log_path: Path | str | None = None,
              now: datetime | None = None, **fields: Any) -> dict:
    """Append one JSON line to logs/audit.log (PRD FR-MON-09, 12.5) and return the record.

    Logging must never break the pipeline, so I/O errors are swallowed.
    """
    record: dict[str, Any] = {"ts": format_ts(now or utc_now()), "level": level, "module": module}
    if audit_id is not None:
        record["audit_id"] = audit_id
    if server_id is not None:
        record["server_id"] = server_id
    record["event"] = event
    record.update(fields)
    path = Path(log_path) if log_path else log_dir() / "audit.log"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
    except OSError:
        pass
    return record


def require_keys(doc: dict, keys: tuple[str, ...], what: str) -> None:
    missing = [k for k in keys if k not in doc]
    if missing:
        raise ValueError(f"{what}: missing field(s) {', '.join(missing)}")
