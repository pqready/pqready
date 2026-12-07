"""Shared data models for pqready scan results."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    """Finding severity.

    Ordered by remediation urgency, not by quantum impact alone. Harvest-now-
    decrypt-later risk (key exchange) weighs more heavily than authentication
    exposure (which only matters once a quantum computer exists).
    """

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingCategory(str, Enum):
    """High-level grouping for findings, used by reporters."""

    TLS_CIPHER = "tls_cipher"
    TLS_VERSION = "tls_version"
    TLS_CERT = "tls_cert"
    TLS_PQC = "tls_pqc"
    SOURCE_IMPORT = "source_import"
    SOURCE_USAGE = "source_usage"
    CERT_FILE = "cert_file"


class Axis(str, Enum):
    """Which PQC risk axis a finding belongs to.

    - ``confidentiality``: key exchange / KEM. Harvest-now-decrypt-later risk.
    - ``authentication``: signatures / certificates. Breaks only once a CRQC
      exists; stored handshakes stay safe.
    - ``hygiene``: classical best-practice gaps independent of PQC.
    - ``undetermined``: a quantum-vulnerable primitive was found but the call
      site does not reveal whether it is used for KEX or for signatures. Used
      by source scans for bare imports and generic references, where the role
      is ambiguous (``cryptography.hazmat.primitives.asymmetric.rsa`` can be
      either). Reporters surface these findings but should not use them to
      colour a per-axis badge.
    """

    CONFIDENTIALITY = "confidentiality"
    AUTHENTICATION = "authentication"
    HYGIENE = "hygiene"
    UNDETERMINED = "undetermined"


class AxisStatus(str, Enum):
    """Per-axis readiness status.

    ``kex_status`` reports the *best* key-exchange primitive the endpoint
    offers, not the floor. An endpoint that advertises a standardized hybrid
    group (``kex_status = hybrid``) can still be reachable over classical RSA
    key transport (TLS-002). The relevant TLS-002 / TLS-003 findings carry
    the classical-still-accepted detail; reporters should surface that
    alongside the ``kex_status`` badge rather than let the badge speak alone.

    - ``pq``: pure post-quantum primitive in use.
    - ``hybrid``: standardized hybrid (classical + PQ) in use.
    - ``classical``: only classical (quantum-vulnerable) primitives found.
    - ``unknown``: no evidence either way (e.g. source scan with no findings).
    - ``not_applicable``: this scan type cannot observe this axis.
    """

    PQ = "pq"
    HYBRID = "hybrid"
    CLASSICAL = "classical"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


_READY_AXIS = {AxisStatus.PQ, AxisStatus.HYBRID}
_NEUTRAL_AXIS = {AxisStatus.NOT_APPLICABLE}


@dataclass
class Finding:
    """A single finding produced by a scanner."""

    id: str
    category: FindingCategory
    severity: Severity
    title: str
    description: str
    location: str
    evidence: str
    remediation: str
    nist_ref: str
    axis: Axis = Axis.CONFIDENTIALITY
    pqc_ready: bool = False


@dataclass
class ScanResult:
    """Result of scanning one target (endpoint, file, or directory entry)."""

    target: str
    scan_type: str  # "tls" | "source" | "cert"
    findings: list[Finding] = field(default_factory=list)
    scanned_at: str = ""
    duration_ms: int = 0
    error: str | None = None
    kex_status: AxisStatus = AxisStatus.UNKNOWN
    auth_status: AxisStatus = AxisStatus.UNKNOWN

    @property
    def risk_by_axis(self) -> dict[str, int]:
        """Per-axis risk score (0-100), NOT summed across axes."""
        weights = {
            Severity.CRITICAL: 40,
            Severity.HIGH: 20,
            Severity.MEDIUM: 10,
            Severity.LOW: 5,
            Severity.INFO: 0,
        }
        scores = {a.value: 0 for a in Axis}
        for f in self.findings:
            scores[f.axis.value] += weights[f.severity]
        return {k: min(v, 100) for k, v in scores.items()}

    @property
    def risk_score(self) -> int:
        """Overall risk — the max across axes.

        Kept for backward compatibility. Prefer ``risk_by_axis`` so that a
        heavily-flagged signature axis does not mask a clean KEX axis (or
        vice versa).
        """
        by_axis = self.risk_by_axis
        return max(by_axis.values()) if by_axis else 0

    @property
    def pqc_ready(self) -> bool:
        """True only when both KEX and auth are PQ or hybrid.

        ``not_applicable`` is treated as neutral. ``unknown`` is not: a source
        scan that found nothing is not "ready", it is "nothing detected".
        """
        kex_ok = self.kex_status in _READY_AXIS or self.kex_status in _NEUTRAL_AXIS
        auth_ok = self.auth_status in _READY_AXIS or self.auth_status in _NEUTRAL_AXIS
        # At least one axis must be positively PQ/hybrid.
        has_positive = (
            self.kex_status in _READY_AXIS or self.auth_status in _READY_AXIS
        )
        return kex_ok and auth_ok and has_positive
