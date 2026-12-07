"""Tests for the TLS scanner's finding rules.

The full ``scan_tls`` entry point talks to the network through ``sslyze``,
so these tests exercise the rule helpers directly against minimal fake
scan-result objects. Each helper accepts a duck-typed ``scan`` value, so we
build the shape with ``SimpleNamespace``.

sslyze 6+ exposes supported groups via ``supported_groups`` (replacing the
older ``elliptic_curves``); the fixtures here mirror that shape.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from pqready.core.models import Axis, AxisStatus, Severity
from pqready.core.tls import (
    _check_certificate,
    _check_cipher_weaknesses,
    _check_legacy_protocols,
    _check_pqc_groups,
)


def _suite(name: str):
    return SimpleNamespace(cipher_suite=SimpleNamespace(name=name))


def _cipher_attempt(accepted):
    return SimpleNamespace(result=SimpleNamespace(accepted_cipher_suites=accepted))


def _groups_attempt(
    *,
    elliptic_curve_groups=None,
    post_quantum_groups=None,
):
    return SimpleNamespace(
        result=SimpleNamespace(
            supported_elliptic_curve_groups=elliptic_curve_groups,
            supported_post_quantum_groups=post_quantum_groups,
        )
    )


def _scan(**kwargs):
    sr = SimpleNamespace(**kwargs)
    return SimpleNamespace(scan_result=sr)


def _build_cert(public_key, *, hash_algo=None, days_valid=365):
    if hash_algo is None:
        hash_algo = hashes.SHA256()
    issuer = subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "pqready-test")]
    )
    not_before = datetime.now(UTC) - timedelta(days=1)
    not_after = datetime.now(UTC) + timedelta(days=days_valid)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    # Self-sign with an RSA key so we can choose an arbitrary signature hash.
    signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return builder.sign(private_key=signing_key, algorithm=hash_algo)


def _fake_cert_with_sig(public_key, sig_name: str, *, days_valid: int = 365):
    """Build a duck-typed cert-like object for tests that need an unsigned hash."""
    not_after = datetime.now(UTC) + timedelta(days=days_valid)
    return SimpleNamespace(
        public_key=lambda: public_key,
        not_valid_after_utc=not_after,
        signature_hash_algorithm=SimpleNamespace(name=sig_name),
    )


def _cert_scan(cert):
    return _scan(
        certificate_info=SimpleNamespace(
            result=SimpleNamespace(
                certificate_deployments=[
                    SimpleNamespace(received_certificate_chain=[cert])
                ]
            )
        )
    )


# ---------- TLS-001: legacy protocols ----------

def test_legacy_tls_10_flagged_as_hygiene():
    scan = _scan(
        tls_1_0_cipher_suites=_cipher_attempt([_suite("TLS_RSA_WITH_AES_128_CBC_SHA")]),
        tls_1_1_cipher_suites=_cipher_attempt([]),
    )
    findings = _check_legacy_protocols(scan, "h:443")
    tls_001 = [f for f in findings if f.id == "TLS-001"]
    assert len(tls_001) == 1
    assert tls_001[0].axis is Axis.HYGIENE
    assert "TLS 1.0" in tls_001[0].title


def test_legacy_tls_not_flagged_when_unsupported():
    scan = _scan(
        tls_1_0_cipher_suites=_cipher_attempt([]),
        tls_1_1_cipher_suites=_cipher_attempt([]),
    )
    assert _check_legacy_protocols(scan, "h:443") == []


# ---------- TLS-002: RSA KEX ----------

def test_rsa_kex_flagged_critical():
    scan = _scan(
        tls_1_2_cipher_suites=_cipher_attempt(
            [_suite("TLS_RSA_WITH_AES_256_GCM_SHA384")]
        ),
        tls_1_3_cipher_suites=_cipher_attempt([]),
        tls_1_1_cipher_suites=_cipher_attempt([]),
        tls_1_0_cipher_suites=_cipher_attempt([]),
    )
    findings = _check_cipher_weaknesses(scan, "h:443")
    rsa_findings = [f for f in findings if f.id == "TLS-002"]
    assert len(rsa_findings) == 1
    assert rsa_findings[0].severity is Severity.CRITICAL
    assert rsa_findings[0].axis is Axis.CONFIDENTIALITY


def test_ecdhe_only_no_rsa_kex_finding():
    scan = _scan(
        tls_1_2_cipher_suites=_cipher_attempt(
            [_suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")]
        ),
        tls_1_3_cipher_suites=_cipher_attempt([]),
        tls_1_1_cipher_suites=_cipher_attempt([]),
        tls_1_0_cipher_suites=_cipher_attempt([]),
    )
    assert not any(f.id == "TLS-002" for f in _check_cipher_weaknesses(scan, "h:443"))


# ---------- TLS-003: weak ciphers ----------

def test_rc4_cipher_flagged_as_hygiene():
    scan = _scan(
        tls_1_2_cipher_suites=_cipher_attempt([_suite("TLS_RSA_WITH_RC4_128_SHA")]),
        tls_1_3_cipher_suites=_cipher_attempt([]),
        tls_1_1_cipher_suites=_cipher_attempt([]),
        tls_1_0_cipher_suites=_cipher_attempt([]),
    )
    findings = _check_cipher_weaknesses(scan, "h:443")
    tls_003 = [f for f in findings if f.id == "TLS-003"]
    assert tls_003 and tls_003[0].axis is Axis.HYGIENE


def test_3des_cipher_flagged():
    scan = _scan(
        tls_1_2_cipher_suites=_cipher_attempt(
            [_suite("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA")]
        ),
        tls_1_3_cipher_suites=_cipher_attempt([]),
        tls_1_1_cipher_suites=_cipher_attempt([]),
        tls_1_0_cipher_suites=_cipher_attempt([]),
    )
    assert any(f.id == "TLS-003" for f in _check_cipher_weaknesses(scan, "h:443"))


# ---------- TLS-006 / TLS-004: RSA cert ----------

def test_rsa_cert_2048_only_medium_no_hygiene():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = _build_cert(key.public_key())
    findings, auth = _check_certificate(_cert_scan(cert), "h:443")
    tls_006 = [f for f in findings if f.id == "TLS-006"]
    assert len(tls_006) == 1
    assert tls_006[0].severity is Severity.MEDIUM
    assert tls_006[0].axis is Axis.AUTHENTICATION
    # No TLS-004 because key >= 2048.
    assert not any(f.id == "TLS-004" for f in findings)
    assert auth is AxisStatus.CLASSICAL


def test_rsa_cert_3072_also_only_medium():
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    cert = _build_cert(key.public_key())
    findings, _ = _check_certificate(_cert_scan(cert), "h:443")
    # One MEDIUM for the quantum axis, regardless of RSA size.
    tls_006 = [f for f in findings if f.id == "TLS-006"]
    assert len(tls_006) == 1
    assert tls_006[0].severity is Severity.MEDIUM


# ---------- TLS-005: ECC cert ----------

def test_ecc_cert_flagged_medium():
    key = ec.generate_private_key(ec.SECP256R1())
    cert = _build_cert(key.public_key())
    findings, auth = _check_certificate(_cert_scan(cert), "h:443")
    ecc = [f for f in findings if f.id == "TLS-005"]
    assert len(ecc) == 1
    assert ecc[0].severity is Severity.MEDIUM
    assert ecc[0].axis is Axis.AUTHENTICATION
    assert auth is AxisStatus.CLASSICAL


# ---------- TLS-010: Ed25519 cert ----------

def test_ed25519_cert_flagged_medium():
    key = ed25519.Ed25519PrivateKey.generate()
    cert = _build_cert(key.public_key())
    findings, auth = _check_certificate(_cert_scan(cert), "h:443")
    tls_010 = [f for f in findings if f.id == "TLS-010"]
    assert len(tls_010) == 1
    assert tls_010[0].severity is Severity.MEDIUM
    assert tls_010[0].axis is Axis.AUTHENTICATION
    assert auth is AxisStatus.CLASSICAL


# ---------- TLS-008: short expiry ----------

def test_short_expiry_flagged_as_hygiene():
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    cert = _build_cert(key.public_key(), days_valid=5)
    findings, _ = _check_certificate(_cert_scan(cert), "h:443")
    tls_008 = [f for f in findings if f.id == "TLS-008"]
    assert tls_008 and tls_008[0].axis is Axis.HYGIENE


# ---------- TLS-009: weak signature ----------

def test_sha1_signature_flagged_as_hygiene():
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    cert = _fake_cert_with_sig(key.public_key(), "sha1")
    findings, _ = _check_certificate(_cert_scan(cert), "h:443")
    weak_sig = [f for f in findings if f.id == "TLS-009"]
    assert len(weak_sig) == 1
    assert weak_sig[0].severity is Severity.CRITICAL
    assert weak_sig[0].axis is Axis.HYGIENE


def test_md5_signature_flagged():
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    cert = _fake_cert_with_sig(key.public_key(), "md5")
    findings, _ = _check_certificate(_cert_scan(cert), "h:443")
    assert any(f.id == "TLS-009" for f in findings)


# ---------- TLS-007 / TLS-013: PQC KEX (new sslyze SUPPORTED_GROUPS shape) ----------

def test_standardized_hybrid_marks_hybrid_kex():
    scan = _scan(
        supported_groups=_groups_attempt(
            post_quantum_groups=[SimpleNamespace(name="X25519MLKEM768")],
        )
    )
    findings, kex = _check_pqc_groups(scan, "h:443")
    tls_007 = [f for f in findings if f.id == "TLS-007"]
    assert len(tls_007) == 1
    assert tls_007[0].severity is Severity.INFO
    assert tls_007[0].pqc_ready is True
    assert kex is AxisStatus.HYBRID


def test_pure_mlkem_marks_pq_kex():
    scan = _scan(
        supported_groups=_groups_attempt(
            post_quantum_groups=[SimpleNamespace(name="MLKEM768")],
        )
    )
    findings, kex = _check_pqc_groups(scan, "h:443")
    assert kex is AxisStatus.PQ
    assert findings[0].pqc_ready is True


def test_no_hybrid_marks_classical_kex_high_severity():
    scan = _scan(
        supported_groups=_groups_attempt(
            elliptic_curve_groups=[
                SimpleNamespace(name="x25519"),
                SimpleNamespace(name="secp256r1"),
            ],
            post_quantum_groups=[],
        )
    )
    findings, kex = _check_pqc_groups(scan, "h:443")
    tls_007 = [f for f in findings if f.id == "TLS-007"]
    assert len(tls_007) == 1
    # The hotfix raises TLS-007 (no hybrid) from INFO to HIGH.
    assert tls_007[0].severity is Severity.HIGH
    assert tls_007[0].pqc_ready is False
    assert kex is AxisStatus.CLASSICAL


def test_prestandard_kyber_only_is_not_ready():
    scan = _scan(
        supported_groups=_groups_attempt(
            post_quantum_groups=[SimpleNamespace(name="X25519Kyber768")],
        )
    )
    findings, kex = _check_pqc_groups(scan, "h:443")
    ids = [f.id for f in findings]
    assert "TLS-013" in ids
    tls_013 = [f for f in findings if f.id == "TLS-013"]
    assert tls_013[0].severity is Severity.MEDIUM
    # Pre-standard only = not ready.
    assert kex is AxisStatus.CLASSICAL


def test_no_supported_groups_result_means_unknown_kex():
    scan = _scan(supported_groups=None)
    findings, kex = _check_pqc_groups(scan, "h:443")
    assert findings == []
    assert kex is AxisStatus.UNKNOWN


# ---------- No "re-issue with RSA >= 3072" remediation anywhere ----------

def test_no_rsa_3072_interim_remediation():
    """The hotfix removes every 'issue RSA ≥ 3072 as an interim step' line."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = _build_cert(key.public_key())
    findings, _ = _check_certificate(_cert_scan(cert), "h:443")
    for f in findings:
        assert "3072" not in f.remediation, f"stale 3072 recommendation in {f.id}"
