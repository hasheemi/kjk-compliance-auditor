"""SSH-001 — root SSH login must be disabled."""

from typing import Any, Dict

RULE_ID = "SSH-001"


def _effective_value(facts: Dict[str, Any]) -> Any:
    sshd = facts.get("sshd") or {}
    effective = sshd.get("effective") or {}
    return effective.get("permitrootlogin")


def check_ssh_001(facts: Dict[str, Any], expected: Any, now: str) -> Dict[str, Any]:
    """Evaluate PermitRootLogin against the baseline value."""
    actual = _effective_value(facts)
    errors = facts.get("errors") or []

    if actual is None or str(actual).strip() == "":
        related = [
            error for error in errors
            if str(error.get("step", "")).startswith("sshd")
        ]
        message = "permitrootlogin not found in collector facts"
        if related:
            message = f"{message}: {related[0].get('message', 'sshd step failed')}"
        return {
            "actual": None,
            "status": "ERROR",
            "evidence": "sshd -T: permitrootlogin unavailable",
            "error": message,
            "checked_at": now,
        }

    value = str(actual).strip().lower()
    expected_value = str(expected).strip().lower()
    status = "PASS" if value == expected_value else "FAIL"

    return {
        "actual": value,
        "status": status,
        "evidence": f"sshd -T: permitrootlogin {value}",
        "error": None,
        "checked_at": now,
    }
