"""Compliance check implementations for the Compliance Auditor checker."""

from .ssh001 import check_ssh_001
from .ssh002 import check_ssh_002
from .sudo001 import check_sudo_001
from .port001 import check_port_001

CHECKERS = {
    "SSH-001": check_ssh_001,
    "SSH-002": check_ssh_002,
    "SUDO-001": check_sudo_001,
    "PORT-001": check_port_001,
}

__all__ = [
    "CHECKERS",
    "check_ssh_001",
    "check_ssh_002",
    "check_sudo_001",
    "check_port_001",
]
