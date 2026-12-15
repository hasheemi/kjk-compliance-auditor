"""SUDO-001 — full sudo access limited to registered administrators."""

import re
from typing import Any, Dict, List, Set

RULE_ID = "SUDO-001"

# user/group spec followed by "= (ALL..." and a command list containing ALL.
_FULL_ACCESS_RE = re.compile(
    r"^(?P<spec>.+?)\s*=\s*"
    r"\((?P<runas>[^)]*)\)\s*"
    r"(?P<commands>.*)$"
)

# User specification may be "user host", "user1,user2 host", or just "user".
def _normalize_spec(spec: str) -> str:
    tokens = [token for token in spec.split() if token]
    if len(tokens) >= 2:
        return ",".join(tokens[:-1])
    return spec.strip()


def _iter_lines(files: Dict[str, str]) -> List[tuple]:
    lines: List[tuple] = []
    for path in sorted(files):
        for raw in files[path].splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("@"):
                continue
            lines.append((path, line))
    return lines


_TAG_RE = re.compile(r"^[A-Z_]+:\s*")


def _strip_tags(commands: str) -> str:
    """Remove sudo option tags such as NOPASSWD: or SETENV: from a command list."""
    text = commands.strip()
    while True:
        match = _TAG_RE.match(text)
        if not match:
            return text
        text = text[match.end():].strip()


def _is_full_access(runas: str, commands: str) -> bool:
    # runas must include ALL, e.g. "(ALL)" or "(ALL:ALL)" or "(ALL:ALL) ALL"
    if "ALL" not in runas.upper():
        return False
    # command list may contain multiple commands separated by commas
    for command in _strip_tags(commands).split(","):
        token = command.strip().split(":", 1)[0].strip()
        if token == "ALL":
            return True
    return False


def _specs(spec: str) -> List[str]:
    return [part.strip() for part in spec.split(",") if part.strip()]


def _group_members(groups: Dict[str, List[str]], group: str) -> Set[str]:
    return set(groups.get(group) or [])


def _resolve_user(token: str, groups: Dict[str, List[str]]) -> Set[str]:
    if token.startswith("%"):
        return _group_members(groups, token[1:])
    if token.startswith("+"):
        return _group_members(groups, token[1:])
    return {token}


def check_sudo_001(facts: Dict[str, Any], expected: Any, now: str) -> Dict[str, Any]:
    """Parse sudoers facts and determine users with full sudo access."""
    sudo = facts.get("sudo") or {}
    files = sudo.get("files") or {}
    groups = sudo.get("groups") or {}
    errors = facts.get("errors") or []

    if not files:
        related = [
            error for error in errors
            if str(error.get("step", "")).startswith("sudo")
        ]
        message = "sudoers files not available in collector facts"
        if related:
            message = f"{message}: {related[0].get('message', 'sudo step failed')}"
        return {
            "actual": None,
            "status": "ERROR",
            "evidence": "sudoers files unavailable",
            "error": message,
            "checked_at": now,
        }

    full_users: Set[str] = set()
    evidence_parts: List[str] = []

    for path, line in _iter_lines(files):
        match = _FULL_ACCESS_RE.match(line)
        if not match:
            continue
        spec = _normalize_spec(match.group("spec"))
        runas = match.group("runas")
        commands = match.group("commands")
        if not _is_full_access(runas, commands):
            continue
        users: Set[str] = set()
        for token in _specs(spec):
            users.update(_resolve_user(token, groups))
        # root (UID 0) does not use sudo
        users.discard("root")
        if users:
            full_users.update(users)
            evidence_parts.append(
                f"{path}: {line.strip()} -> {', '.join(sorted(users))}"
            )

    actual = sorted(full_users)
    expected_list = sorted({str(item) for item in (expected or [])})
    status = "PASS" if actual == expected_list else "FAIL"
    evidence = "; ".join(evidence_parts) if evidence_parts else "no full-access sudo entries"
    if status == "FAIL":
        extra = sorted(set(actual) - set(expected_list))
        missing = sorted(set(expected_list) - set(actual))
        details = []
        if extra:
            details.append(f"unexpected: {', '.join(extra)}")
        if missing:
            details.append(f"missing: {', '.join(missing)}")
        evidence = f"{evidence} ({'; '.join(details)})"

    return {
        "actual": actual,
        "status": status,
        "evidence": evidence,
        "error": None,
        "checked_at": now,
    }
