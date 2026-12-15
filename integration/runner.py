"""Pipeline runner hook for executing run_audit.py or modular scripts safely."""

import subprocess
import sys
from typing import Any, Dict, List

from .config import IntegrationConfig


def trigger_audit_pipeline(config: IntegrationConfig, timeout_seconds: int = 120) -> Dict[str, Any]:
    """Run configured audit orchestrator (run_audit.py) or individual module scripts."""
    run_audit_script = config.script_paths.get("run_audit")
    if run_audit_script is not None:
        pipeline = [("run_audit", "Unified Pipeline (Rafi/Izhar/Sultan)", run_audit_script)]
    else:
        pipeline = [
            (name, owner, config.script_paths.get(name))
            for name, owner in [
                ("compliance_checker", "Rafi (Person C)"),
                ("scoring_engine", "Izhar (Person D)"),
                ("risk_prioritization", "Izhar (Person D)"),
                ("drift_detector", "Sultan (Person E)"),
            ]
            if config.script_paths.get(name) is not None
        ]

    if not pipeline:
        return {
            "ok": False,
            "mode": config.data_mode,
            "message": (
                "Dashboard berjalan read-only (sesuai prinsip least privilege user 'compliance'). "
                "Untuk memicu audit di VM, jalankan run_audit.py sebagai user 'auditor' atau setel "
                "RUN_AUDIT_SCRIPT di .env pada lingkungan dev."
            ),
            "steps": [],
        }

    steps: List[Dict[str, Any]] = []
    all_ok = True

    for name, owner, script_path in pipeline:
        if script_path is None or not script_path.exists():
            all_ok = False
            steps.append(
                {
                    "module": name,
                    "owner": owner,
                    "ok": False,
                    "error": f"Script tidak ditemukan: {script_path}",
                }
            )
            continue

        try:
            proc = subprocess.run(
                [sys.executable, str(script_path)],
                cwd=str(script_path.parent),
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
            step_ok = proc.returncode == 0
            if not step_ok:
                all_ok = False
            steps.append(
                {
                    "module": name,
                    "owner": owner,
                    "ok": step_ok,
                    "returncode": proc.returncode,
                    "stdout": proc.stdout[-500:].strip(),
                    "stderr": proc.stderr[-500:].strip(),
                }
            )
        except subprocess.TimeoutExpired:
            all_ok = False
            steps.append(
                {
                    "module": name,
                    "owner": owner,
                    "ok": False,
                    "error": f"Timeout melebihi {timeout_seconds} detik",
                }
            )
        except OSError as exc:
            all_ok = False
            steps.append(
                {
                    "module": name,
                    "owner": owner,
                    "ok": False,
                    "error": str(exc),
                }
            )

    return {
        "ok": all_ok,
        "mode": config.data_mode,
        "message": "Pipeline audit selesai dijalankan." if all_ok else "Sebagian langkah pipeline gagal.",
        "steps": steps,
    }
