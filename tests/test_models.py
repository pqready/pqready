"""Tests for pqready.core.models."""

from __future__ import annotations

from pqready.core.models import (
    Axis,
    AxisStatus,
    Finding,
    FindingCategory,
    ScanResult,
    Severity,
)


def _f(severity: Severity, axis: Axis = Axis.CONFIDENTIALITY, fid: str = "TLS-001") -> Finding:
    return Finding(
        id=fid,
        category=FindingCategory.TLS_CIPHER,
        severity=severity,
        title="t",
        description="d",
        location="loc",
        evidence="e",
        remediation="r",
        nist_ref="ref",
        axis=axis,
    )


# ---------- risk scoring ----------

def test_empty_result_risk_is_zero():
    r = ScanResult(target="x", scan_type="tls")
    by_axis = r.risk_by_axis
    assert by_axis == {
        "confidentiality": 0,
        "authentication": 0,
        "hygiene": 0,
        "undetermined": 0,
    }
    assert r.risk_score == 0


def test_risk_by_axis_does_not_sum_across_axes():
    """Many hygiene findings must not drown out one critical KEX finding."""
    r = ScanResult(
        target="x",
        scan_type="tls",
        findings=[
            _f(Severity.CRITICAL, Axis.CONFIDENTIALITY),  # 40 on conf
            _f(Severity.MEDIUM, Axis.HYGIENE),             # 10 on hygiene
            _f(Severity.MEDIUM, Axis.HYGIENE),             # 10 on hygiene
            _f(Severity.LOW, Axis.AUTHENTICATION),         # 5 on auth
        ],
    )
    by_axis = r.risk_by_axis
    assert by_axis["confidentiality"] == 40
    assert by_axis["authentication"] == 5
    assert by_axis["hygiene"] == 20
    # risk_score is max across axes, not the sum.
    assert r.risk_score == 40


def test_risk_capped_per_axis():
    r = ScanResult(
        target="x",
        scan_type="tls",
        findings=[_f(Severity.CRITICAL, Axis.HYGIENE) for _ in range(10)],  # 400 raw
    )
    assert r.risk_by_axis["hygiene"] == 100
    assert r.risk_score == 100


# ---------- pqc_ready semantics ----------

def test_pqc_ready_requires_both_axes_pq_or_hybrid():
    # KEX hybrid + auth classical → not ready (signatures still vulnerable).
    r = ScanResult(
        target="x",
        scan_type="tls",
        kex_status=AxisStatus.HYBRID,
        auth_status=AxisStatus.CLASSICAL,
    )
    assert r.pqc_ready is False


def test_pqc_ready_true_when_both_axes_hybrid():
    r = ScanResult(
        target="x",
        scan_type="tls",
        kex_status=AxisStatus.HYBRID,
        auth_status=AxisStatus.HYBRID,
    )
    assert r.pqc_ready is True


def test_pqc_ready_true_when_mixed_pq_and_hybrid():
    r = ScanResult(
        target="x",
        scan_type="tls",
        kex_status=AxisStatus.PQ,
        auth_status=AxisStatus.HYBRID,
    )
    assert r.pqc_ready is True


def test_pqc_ready_not_applicable_is_neutral_but_needs_positive_axis():
    # auth=not_applicable and KEX=hybrid → ready (as for a KEM-only object).
    r = ScanResult(
        target="x",
        scan_type="tls",
        kex_status=AxisStatus.HYBRID,
        auth_status=AxisStatus.NOT_APPLICABLE,
    )
    assert r.pqc_ready is True


def test_pqc_ready_both_not_applicable_is_not_ready():
    # Nothing positively observed → not ready. "Nothing detected" ≠ "ready".
    r = ScanResult(
        target="x",
        scan_type="tls",
        kex_status=AxisStatus.NOT_APPLICABLE,
        auth_status=AxisStatus.NOT_APPLICABLE,
    )
    assert r.pqc_ready is False


def test_pqc_ready_unknown_is_not_ready():
    # Source scan with no findings → both axes unknown → not ready.
    r = ScanResult(target="x", scan_type="source")
    assert r.kex_status is AxisStatus.UNKNOWN
    assert r.auth_status is AxisStatus.UNKNOWN
    assert r.pqc_ready is False


# ---------- enum string stability ----------

def test_severity_string_values_are_stable():
    assert Severity.CRITICAL.value == "critical"
    assert Severity.HIGH.value == "high"
    assert Severity.MEDIUM.value == "medium"
    assert Severity.LOW.value == "low"
    assert Severity.INFO.value == "info"


def test_axis_string_values_are_stable():
    assert Axis.CONFIDENTIALITY.value == "confidentiality"
    assert Axis.AUTHENTICATION.value == "authentication"
    assert Axis.HYGIENE.value == "hygiene"
    assert Axis.UNDETERMINED.value == "undetermined"


def test_axis_status_string_values_are_stable():
    assert AxisStatus.PQ.value == "pq"
    assert AxisStatus.HYBRID.value == "hybrid"
    assert AxisStatus.CLASSICAL.value == "classical"
    assert AxisStatus.UNKNOWN.value == "unknown"
    assert AxisStatus.NOT_APPLICABLE.value == "not_applicable"


def test_finding_category_string_values_are_stable():
    assert FindingCategory.TLS_PQC.value == "tls_pqc"
    assert FindingCategory.SOURCE_IMPORT.value == "source_import"
    assert FindingCategory.CERT_FILE.value == "cert_file"
