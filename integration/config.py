"""Configuration resolving real repo policy/inventory and runtime/mock JSON outputs."""

from dataclasses import dataclass, field
from pathlib import Path
import os
from typing import Dict, Optional

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - optional fallback
    load_dotenv = None

REPO_ROOT = Path(__file__).resolve().parent.parent

if load_dotenv is not None:
    load_dotenv(REPO_ROOT / ".env")


MODULE_METADATA: Dict[str, Dict[str, str]] = {
    "baseline": {
        "filename": "policy/baseline.json",
        "owner": "Hasheemi (Person A)",
        "module": "Security Policy & Baseline (KJK-CA-POLICY-001)",
    },
    "server_inventory": {
        "filename": "server_inventory.json",
        "owner": "Razana (Person B)",
        "module": "Server Infrastructure Inventory",
    },
    "compliance_results": {
        "filename": "compliance_results.json",
        "owner": "Rafi (Person C)",
        "module": "Compliance Engine",
    },
    "scoring_results": {
        "filename": "scoring_results.json",
        "owner": "Izhar (Person D)",
        "module": "Weighted Scoring Engine",
    },
    "risk_prioritization": {
        "filename": "risk_prioritization.json",
        "owner": "Izhar (Person D)",
        "module": "Risk Prioritization (CVSS/CISA KEV)",
    },
    "fix_recommendations": {
        "filename": "fix_recommendations.json",
        "owner": "Izhar (Person D)",
        "module": "Fix Recommendations",
    },
    "alert_logs": {
        "filename": "alert_logs.json",
        "owner": "Sultan (Person E)",
        "module": "Monitoring & Alert System",
    },
    "audit_history": {
        "filename": "audit_history.json",
        "owner": "Sultan (Person E)",
        "module": "Audit History & Drift Tracking",
    },
}


@dataclass
class IntegrationConfig:
    """Holds resolved paths for repo policy/inventory, runtime JSON outputs, and scripts."""

    data_mode: str = "mock"
    data_dir: Path = field(default_factory=lambda: REPO_ROOT / "integration" / "mock_data")
    baseline_file: Path = field(default_factory=lambda: REPO_ROOT / "policy" / "baseline.json")
    inventory_file: Path = field(default_factory=lambda: REPO_ROOT / "server_inventory.json")
    file_overrides: Dict[str, Path] = field(default_factory=dict)
    script_paths: Dict[str, Optional[Path]] = field(default_factory=dict)

    @classmethod
    def from_env(cls) -> "IntegrationConfig":
        mode = os.getenv("DATA_MODE", "mock").strip().lower()
        default_dir = (
            REPO_ROOT / "data"
            if mode == "live"
            else REPO_ROOT / "integration" / "mock_data"
        )
        raw_data_dir = os.getenv("DATA_DIR", "").strip()
        data_dir = Path(raw_data_dir).expanduser().resolve() if raw_data_dir else default_dir

        raw_baseline = os.getenv("BASELINE_FILE", "").strip()
        baseline_file = (
            Path(raw_baseline).expanduser().resolve()
            if raw_baseline
            else REPO_ROOT / "policy" / "baseline.json"
        )

        raw_inventory = os.getenv("SERVER_INVENTORY_FILE", "").strip()
        inventory_file = (
            Path(raw_inventory).expanduser().resolve()
            if raw_inventory
            else REPO_ROOT / "server_inventory.json"
        )

        file_overrides: Dict[str, Path] = {}
        for key in MODULE_METADATA:
            if key in {"baseline", "server_inventory"}:
                continue
            env_var = f"{key.upper()}_FILE"
            override = os.getenv(env_var, "").strip()
            if override:
                file_overrides[key] = Path(override).expanduser().resolve()

        script_paths: Dict[str, Optional[Path]] = {}
        for script_key, env_var in [
            ("run_audit", "RUN_AUDIT_SCRIPT"),
            ("compliance_checker", "CHECKER_SCRIPT"),
            ("scoring_engine", "SCORING_SCRIPT"),
            ("risk_prioritization", "RISK_SCRIPT"),
            ("drift_detector", "DRIFT_SCRIPT"),
        ]:
            raw_path = os.getenv(env_var, "").strip()
            script_paths[script_key] = Path(raw_path).expanduser().resolve() if raw_path else None

        return cls(
            data_mode=mode,
            data_dir=data_dir,
            baseline_file=baseline_file,
            inventory_file=inventory_file,
            file_overrides=file_overrides,
            script_paths=script_paths,
        )

    def get_file_path(self, key: str) -> Path:
        if key in self.file_overrides:
            return self.file_overrides[key]
        if key == "baseline":
            return self.baseline_file
        if key == "server_inventory":
            return self.inventory_file
        filename = MODULE_METADATA[key]["filename"]
        candidate = self.data_dir / filename
        if key == "fix_recommendations" and not candidate.exists():
            fallback = REPO_ROOT / "risk_analysis" / "risk_analys" / "fix_recommendations.json"
            if fallback.exists():
                return fallback
        return candidate
