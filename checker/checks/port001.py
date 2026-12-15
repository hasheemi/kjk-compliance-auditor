"""PORT-001 — only allowlisted non-loopback TCP ports may listen."""

import ipaddress
from typing import Any, Dict, List

RULE_ID = "PORT-001"


def _is_loopback(address: str) -> bool:
    candidate = (address or "").strip().strip("[]").split("%", 1)[0]
    if candidate.lower() in {"localhost", ""}:
        return candidate.lower() == "localhost"
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        # unix socket or unknown address; not a network exposure
        return True


def check_port_001(facts: Dict[str, Any], expected: Any, now: str) -> Dict[str, Any]:
    """Return unique non-loopback listening TCP ports and compare to allowlist."""
    ports = facts.get("ports") or {}
    sockets = ports.get("listening_tcp")
    errors = facts.get("errors") or []

    if sockets is None:
        related = [
            error for error in errors
            if str(error.get("step", "")).startswith("ports")
        ]
        message = "listening_tcp not available in collector facts"
        if related:
            message = f"{message}: {related[0].get('message', 'ports step failed')}"
        return {
            "actual": None,
            "status": "ERROR",
            "evidence": "ss -H -ltnp: listening sockets unavailable",
            "error": message,
            "checked_at": now,
        }

    related = [
        error for error in errors
        if str(error.get("step", "")).startswith("ports")
    ]
    if related:
        message = f"collector ports step failed: {related[0].get('message', 'unknown error')}"
        return {
            "actual": None,
            "status": "ERROR",
            "evidence": "ss -H -ltnp: ports step failed",
            "error": message,
            "checked_at": now,
        }

    actual: List[int] = []
    unexpected: List[str] = []
    expected_set = {int(item) for item in (expected or [])}

    for socket_info in sockets:
        try:
            port = int(socket_info.get("port"))
        except (TypeError, ValueError):
            continue
        address = str(socket_info.get("address", ""))
        if _is_loopback(address):
            continue
        if port not in actual:
            actual.append(port)
        if port not in expected_set:
            process = socket_info.get("process") or "unknown"
            detail = f"{port} ({address or 'unknown'}, {process})"
            if detail not in unexpected:
                unexpected.append(detail)

    actual.sort()
    status = "PASS" if not unexpected else "FAIL"
    evidence = (
        "non-loopback listening TCP: "
        + (", ".join(str(port) for port in actual) if actual else "none")
    )
    if unexpected:
        evidence = "unexpected non-loopback listening TCP: " + "; ".join(unexpected)

    return {
        "actual": actual,
        "status": status,
        "evidence": evidence,
        "error": None,
        "checked_at": now,
    }
