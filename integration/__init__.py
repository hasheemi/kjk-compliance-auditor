"""Integration layer for Compliance Auditor (Person F - Viko)."""

from .aggregator import ComplianceAggregator
from .config import IntegrationConfig

__all__ = ["ComplianceAggregator", "IntegrationConfig"]
