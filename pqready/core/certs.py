"""Certificate-file scanner for PEM / DER / CRT / CER / KEY material."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import (
    dh,
    dsa,
    ec,
    ed448,
    ed25519,
    rsa,
    x448,
    x25519,
)
from cryptography.hazmat.primitives.serialization import (
    load_der_private_key,
    load_der_public_key,
    load_pem_private_key,
    load_pem_public_key,
)

from .models import Axis, AxisStatus, Finding, FindingCategory, ScanResult, Severity


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def scan_cert_file(path: str) -> ScanResult:
    """Parse and assess a PEM/DER/CRT/CER/KEY file on disk."""

    started = time.monotonic()
    p = Path(path)
    result = ScanResult(target=str(p), scan_type="cert", scanned_at=_now_iso())

    if not p.exists():
        result.error = f"file does not exist: {p}"
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    try:
        data = p.read_bytes()
    except OSError as exc:
        result.error = f"read failed: {exc}"
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    cert = _try_load_certificate(data)
    if cert is not None:
        findings, auth_status = _assess_certificate(cert, str(p))
        result.findings.extend(findings)
        result.auth_status = auth_status
        result.kex_status = AxisStatus.NOT_APPLICABLE
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    pubkey = _try_load_public_key(data) or _try_load_public_key_via_private(data)
    if pubkey is not None:
        findings, status = _assess_public_key(pubkey, str(p))
        result.findings.extend(findings)
        # A bare key file doesn't tell us whether it's used for auth or KEX;
        # report it as the authentication axis for TLS-style cert material and
        # as the confidentiality axis for X25519/X448 (which are KEX keys).
        if isinstance(pubkey, (x25519.X25519PublicKey, x448.X448PublicKey, dh.DHPublicKey)):
            result.kex_status = status
            result.auth_status = AxisStatus.NOT_APPLICABLE
        else:
            result.auth_status = status
            result.kex_status = AxisStatus.NOT_APPLICABLE
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    result.error = "could not parse file as certificate or private key"
    result.duration_ms = int((time.monotonic() - started) * 1000)
    return result


def _try_load_certificate(data: bytes):
    for loader in (x509.load_pem_x509_certificate, x509.load_der_x509_certificate):
        try:
            return loader(data)
        except Exception:
            continue
    return None


def _try_load_public_key(data: bytes):
    for loader in (load_pem_public_key, load_der_public_key):
        try:
            return loader(data)
        except Exception:
            continue
    return None


def _try_load_public_key_via_private(data: bytes):
    for loader in (load_pem_private_key, load_der_private_key):
        try:
            key = loader(data, password=None)
            return key.public_key()
        except Exception:
            continue
    return None


def _assess_certificate(cert, location: str) -> tuple[list[Finding], AxisStatus]:
    findings: list[Finding] = []
    key_findings, auth_status = _assess_public_key(cert.public_key(), location)
    findings.extend(key_findings)
    findings.extend(_assess_validity(cert, location))
    findings.extend(_assess_signature(cert, location))
    return findings, auth_status


def _assess_public_key(public_key, location: str) -> tuple[list[Finding], AxisStatus]:
    """Return (findings, axis_status) for a public key.

    ``axis_status`` is the AxisStatus value that applies to the key's primary
    use (authentication for signing keys, confidentiality for KEX keys).
    """
    findings: list[Finding] = []

    if isinstance(public_key, rsa.RSAPublicKey):
        key_size = public_key.key_size
        findings.append(
            Finding(
                id="CERT-006",
                category=FindingCategory.CERT_FILE,
                severity=Severity.MEDIUM,
                title=f"RSA key {key_size}-bit — quantum-vulnerable",
                description=(
                    "RSA is quantum-vulnerable. Signatures break only once a CRQC "
                    "exists, but you should still plan rotation to ML-DSA."
                ),
                location=location,
                evidence=f"RSA-{key_size}",
                remediation="Track CA roadmap for ML-DSA (FIPS 204) issuance.",
                nist_ref="FIPS 204 (ML-DSA)",
                axis=Axis.AUTHENTICATION,
            )
        )
        # CERT-004: classical hygiene for RSA < 2048.
        if key_size < 2048:
            findings.append(
                Finding(
                    id="CERT-004",
                    category=FindingCategory.CERT_FILE,
                    severity=Severity.CRITICAL,
                    title=f"RSA key below 2048 bits ({key_size}-bit)",
                    description=(
                        "RSA key is below the modern classical floor of 2048 bits. "
                        "Independent of PQC, this is a hygiene issue."
                    ),
                    location=location,
                    evidence=f"RSA-{key_size}",
                    remediation="Re-issue with RSA ≥ 2048 bits immediately.",
                    nist_ref="NIST SP 800-131A Rev. 2",
                    axis=Axis.HYGIENE,
                )
            )
        return findings, AxisStatus.CLASSICAL

    if isinstance(public_key, ec.EllipticCurvePublicKey):
        curve_name = public_key.curve.name
        findings.append(
            Finding(
                id="CERT-005",
                category=FindingCategory.CERT_FILE,
                severity=Severity.MEDIUM,
                title=f"ECC key on {curve_name} — quantum-vulnerable",
                description=(
                    "Elliptic-curve keys are quantum-vulnerable. Signature breaks "
                    "only matter once a CRQC exists; plan migration to ML-DSA."
                ),
                location=location,
                evidence=f"ECC {curve_name}",
                remediation="Schedule migration to ML-DSA (FIPS 204).",
                nist_ref="FIPS 204 (ML-DSA)",
                axis=Axis.AUTHENTICATION,
            )
        )
        return findings, AxisStatus.CLASSICAL

    if isinstance(public_key, ed25519.Ed25519PublicKey):
        findings.append(
            Finding(
                id="CERT-010",
                category=FindingCategory.CERT_FILE,
                severity=Severity.MEDIUM,
                title="Ed25519 key — quantum-vulnerable",
                description=(
                    "Ed25519 is an elliptic-curve signature scheme and is "
                    "quantum-vulnerable."
                ),
                location=location,
                evidence="Ed25519",
                remediation="Plan migration to ML-DSA (FIPS 204).",
                nist_ref="FIPS 204 (ML-DSA)",
                axis=Axis.AUTHENTICATION,
            )
        )
        return findings, AxisStatus.CLASSICAL

    if isinstance(public_key, ed448.Ed448PublicKey):
        findings.append(
            Finding(
                id="CERT-011",
                category=FindingCategory.CERT_FILE,
                severity=Severity.MEDIUM,
                title="Ed448 key — quantum-vulnerable",
                description=(
                    "Ed448 is an elliptic-curve signature scheme and is "
                    "quantum-vulnerable."
                ),
                location=location,
                evidence="Ed448",
                remediation="Plan migration to ML-DSA (FIPS 204).",
                nist_ref="FIPS 204 (ML-DSA)",
                axis=Axis.AUTHENTICATION,
            )
        )
        return findings, AxisStatus.CLASSICAL

    if isinstance(public_key, dsa.DSAPublicKey):
        key_size = getattr(public_key, "key_size", 0)
        findings.append(
            Finding(
                id="CERT-012",
                category=FindingCategory.CERT_FILE,
                severity=Severity.MEDIUM,
                title=f"DSA key ({key_size}-bit) — quantum-vulnerable",
                description=(
                    "DSA is quantum-vulnerable (and deprecated for TLS). Replace "
                    "with ML-DSA (FIPS 204)."
                ),
                location=location,
                evidence=f"DSA-{key_size}",
                remediation="Replace with ML-DSA (FIPS 204).",
                nist_ref="FIPS 204 (ML-DSA)",
                axis=Axis.AUTHENTICATION,
            )
        )
        return findings, AxisStatus.CLASSICAL

    if isinstance(public_key, x25519.X25519PublicKey):
        findings.append(
            Finding(
                id="CERT-013",
                category=FindingCategory.CERT_FILE,
                severity=Severity.MEDIUM,
                title="X25519 key-exchange key — quantum-vulnerable",
                description=(
                    "X25519 is a Diffie-Hellman key-exchange primitive and is "
                    "quantum-vulnerable. Harvest-now-decrypt-later applies."
                ),
                location=location,
                evidence="X25519",
                remediation="Plan migration to ML-KEM (FIPS 203) / hybrid KEX.",
                nist_ref="FIPS 203 (ML-KEM)",
                axis=Axis.CONFIDENTIALITY,
            )
        )
        return findings, AxisStatus.CLASSICAL

    if isinstance(public_key, x448.X448PublicKey):
        findings.append(
            Finding(
                id="CERT-014",
                category=FindingCategory.CERT_FILE,
                severity=Severity.MEDIUM,
                title="X448 key-exchange key — quantum-vulnerable",
                description=(
                    "X448 is a Diffie-Hellman key-exchange primitive and is "
                    "quantum-vulnerable. Harvest-now-decrypt-later applies."
                ),
                location=location,
                evidence="X448",
                remediation="Plan migration to ML-KEM (FIPS 203) / hybrid KEX.",
                nist_ref="FIPS 203 (ML-KEM)",
                axis=Axis.CONFIDENTIALITY,
            )
        )
        return findings, AxisStatus.CLASSICAL

    if isinstance(public_key, dh.DHPublicKey):
        key_size = getattr(public_key, "key_size", 0)
        findings.append(
            Finding(
                id="CERT-015",
                category=FindingCategory.CERT_FILE,
                severity=Severity.MEDIUM,
                title=f"Finite-field DH key ({key_size}-bit) — quantum-vulnerable",
                description=(
                    "Finite-field Diffie-Hellman is quantum-vulnerable. "
                    "Harvest-now-decrypt-later applies."
                ),
                location=location,
                evidence=f"DH-{key_size}",
                remediation="Plan migration to ML-KEM (FIPS 203) / hybrid KEX.",
                nist_ref="FIPS 203 (ML-KEM)",
                axis=Axis.CONFIDENTIALITY,
            )
        )
        return findings, AxisStatus.CLASSICAL

    return findings, AxisStatus.UNKNOWN


def _assess_validity(cert, location: str) -> list[Finding]:
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_after is None:
        not_after = cert.not_valid_after
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=UTC)

    days_left = (not_after - datetime.now(UTC)).days
    if days_left < 30:
        return [
            Finding(
                id="CERT-008",
                category=FindingCategory.CERT_FILE,
                severity=Severity.HIGH,
                title=f"Certificate expires in {days_left} day(s)",
                description=(
                    "Short-dated certificate. Renew before expiry; also a good "
                    "opportunity to upgrade key parameters."
                ),
                location=location,
                evidence=f"not_after={not_after.isoformat()}",
                remediation="Renew; consider stronger key params during rotation.",
                nist_ref="CA/B Forum BR §6.3.2",
                axis=Axis.HYGIENE,
            )
        ]
    return []


def _assess_signature(cert, location: str) -> list[Finding]:
    sig_algo = ""
    hash_obj = getattr(cert, "signature_hash_algorithm", None)
    if hash_obj is not None:
        sig_algo = getattr(hash_obj, "name", "") or ""

    sig_lower = sig_algo.lower()
    if "md5" in sig_lower or "sha1" in sig_lower:
        return [
            Finding(
                id="CERT-009",
                category=FindingCategory.CERT_FILE,
                severity=Severity.CRITICAL,
                title=f"Certificate signed with {sig_algo}",
                description=(
                    "Certificate uses a broken hash for its signature. Trivially "
                    "forgeable; replace immediately."
                ),
                location=location,
                evidence=f"signature_hash={sig_algo}",
                remediation="Re-issue with SHA-256 or stronger.",
                nist_ref="NIST SP 800-131A Rev. 2",
                axis=Axis.HYGIENE,
            )
        ]
    return []
