"""SSH-002 — password and keyboard-interactive authentication disabled."""

from typing import Any, Dict, List

RULE_ID = "SSH-002"
FIELDS = ("passwordauthentication", "kbdinteractiveauthentication")


def _effective_value(facts: Dict[str, Any], field: str) -> Any:
    sshd = facts.get("sshd") or {}
    effective = sshd.get("effective") or {}
    return effective.get(field)


def check_ssh_002(facts: Dict[str, Any], expected: Any, now: str) -> Dict[str, Any]:
    """Evaluate both authentication settings against the baseline value."""
    values = {field: _effective_value(facts, field) for field in FIELDS}
    errors = facts.get("errors") or []
    missing: List[str] = [
        field for field, value in values.items()
        if value is None or str(value).strip() == ""
    ]

    if missing:
        related = [
            error for error in errors
            if str(error.get("step", "")).startswith("sshd")
        ]
        message = f"missing collector fact(s): {', '.join(missing)}"
        if related:
            message = f"{message}: {related[0].get('message', 'sshd step failed')}"
        return {
            "actual": {field: values[field] for field in FIELDS},
            "status": "ERROR",
            "evidence": "sshd -T: authentication settings unavailable",
            "error": message,
            "checked_at": now,
        }

    normalized = {field: str(values[field]).strip().lower() for field in FIELDS}
    expected_value = str(expected).strip().lower()
    status = "PASS" if all(value == expected_value for value in normalized.values()) else "FAIL"
    evidence = "; ".join(
        f"{field} {normalized[field]}" for field in FIELDS
    )

    return {
        "actual": normalized,
        "status": status,
        "evidence": f"sshd -T: {evidence}",
        "error": None,
        "checked_at": now,
    }
