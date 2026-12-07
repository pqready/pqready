"""TLS endpoint scanner backed by sslyze."""

from __future__ import annotations

import time
from datetime import UTC, datetime

from cryptography.hazmat.primitives.asymmetric import dsa as _dsa
from cryptography.hazmat.primitives.asymmetric import ec as _ec
from cryptography.hazmat.primitives.asymmetric import ed448 as _ed448
from cryptography.hazmat.primitives.asymmetric import ed25519 as _ed25519
from cryptography.hazmat.primitives.asymmetric import rsa as _rsa

from .models import Axis, AxisStatus, Finding, FindingCategory, ScanResult, Severity

# Weak / quantum-relevant cipher fragments. Matched case-insensitively against
# the cipher suite name.
_WEAK_CIPHER_FRAGMENTS = ("RC4", "3DES", "DES_", "_DES_", "NULL", "EXPORT")

# Standardized hybrid PQC KEX groups (ML-KEM based, per FIPS 203). Matched
# case-insensitively against sslyze's reported group names.
_STANDARD_HYBRID_GROUPS = {
    "x25519mlkem768",
    "secp256r1mlkem768",
    "secp384r1mlkem1024",
}

# Pure ML-KEM groups (no classical fallback). Treated as "pq".
_PURE_PQ_GROUPS = {
    "mlkem512",
    "mlkem768",
    "mlkem1024",
}

# Pre-standard hybrid name still seen in older deployments. Not counted as
# ready — the client/server pair must move to the standardized ML-KEM name.
_PRESTANDARD_HYBRID_GROUPS = {
    "x25519kyber768",
    "x25519kyber768draft00",
}


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _error_result(target: str, started: float, message: str) -> ScanResult:
    return ScanResult(
        target=target,
        scan_type="tls",
        findings=[],
        scanned_at=_now_iso(),
        duration_ms=int((time.monotonic() - started) * 1000),
        error=message,
        kex_status=AxisStatus.UNKNOWN,
        auth_status=AxisStatus.UNKNOWN,
    )


def scan_tls(
    hostname: str,
    port: int = 443,
    *,
    ip_address: str | None = None,
) -> ScanResult:
    """Scan a single HTTPS endpoint for PQC-relevant TLS weaknesses.

    When ``ip_address`` is given, sslyze connects to that address while still
    sending ``hostname`` as the SNI and certificate check name. This lets the
    MCP remote mode resolve-and-vet the target once, then scan the exact
    address it approved — closing the TOCTOU window where the resolver could
    answer twice with different addresses.
    """

    started = time.monotonic()
    target = f"{hostname}:{port}"

    try:
        from sslyze import (
            ScanCommand,
            Scanner,
            ServerNetworkLocation,
            ServerScanRequest,
            ServerScanStatusEnum,
        )
    except ImportError as exc:  # pragma: no cover - import guard
        return _error_result(target, started, f"sslyze not installed: {exc}")

    try:
        # sslyze 6.x+ accepts an optional ip_address alongside hostname; it
        # uses the hostname for SNI/cert verification and the IP for the
        # connection.
        location = ServerNetworkLocation(
            hostname=hostname, port=port, ip_address=ip_address
        )
    except Exception as exc:
        return _error_result(target, started, f"invalid target: {exc}")

    scan_commands = {
        ScanCommand.SSL_2_0_CIPHER_SUITES,
        ScanCommand.SSL_3_0_CIPHER_SUITES,
        ScanCommand.TLS_1_0_CIPHER_SUITES,
        ScanCommand.TLS_1_1_CIPHER_SUITES,
        ScanCommand.TLS_1_2_CIPHER_SUITES,
        ScanCommand.TLS_1_3_CIPHER_SUITES,
        ScanCommand.CERTIFICATE_INFO,
        ScanCommand.SUPPORTED_GROUPS,
    }

    request = ServerScanRequest(server_location=location, scan_commands=scan_commands)
    scanner = Scanner()

    try:
        scanner.queue_scans([request])
        result = next(iter(scanner.get_results()), None)
    except Exception as exc:
        return _error_result(target, started, f"scan failed: {exc}")

    if result is None:
        return _error_result(target, started, "no scan result returned")

    if result.scan_status != ServerScanStatusEnum.COMPLETED:
        reason = getattr(result, "connectivity_error_trace", None) or "connectivity error"
        return _error_result(target, started, str(reason))

    findings: list[Finding] = []
    findings.extend(_check_legacy_protocols(result, target))
    findings.extend(_check_cipher_weaknesses(result, target))
    cert_findings, auth_status = _check_certificate(result, target)
    findings.extend(cert_findings)
    pqc_findings, kex_status = _check_pqc_groups(result, target)
    findings.extend(pqc_findings)

    return ScanResult(
        target=target,
        scan_type="tls",
        findings=findings,
        scanned_at=_now_iso(),
        duration_ms=int((time.monotonic() - started) * 1000),
        error=None,
        kex_status=kex_status,
        auth_status=auth_status,
    )


def _attempted(attempt):
    """Return the inner result of an sslyze ScanCommandAttempt, or None."""
    if attempt is None:
        return None
    return getattr(attempt, "result", None)


def _check_legacy_protocols(scan, target: str) -> list[Finding]:
    findings: list[Finding] = []
    sr = scan.scan_result

    legacy_attempts = {
        "TLS 1.0": _attempted(getattr(sr, "tls_1_0_cipher_suites", None)),
        "TLS 1.1": _attempted(getattr(sr, "tls_1_1_cipher_suites", None)),
    }

    for label, result in legacy_attempts.items():
        if result is None:
            continue
        accepted = getattr(result, "accepted_cipher_suites", []) or []
        if not accepted:
            continue
        findings.append(
            Finding(
                id="TLS-001",
                category=FindingCategory.TLS_VERSION,
                severity=Severity.HIGH,
                title=f"Legacy protocol {label} supported",
                description=(
                    f"The endpoint accepts {label} cipher suites. These protocols are "
                    "deprecated independent of PQC."
                ),
                location=target,
                evidence=f"{len(accepted)} {label} cipher suite(s) accepted",
                remediation="Disable TLS 1.0/1.1 and require TLS 1.2 or 1.3.",
                nist_ref="NIST SP 800-52 Rev. 2",
                axis=Axis.HYGIENE,
            )
        )
    return findings


def _check_cipher_weaknesses(scan, target: str) -> list[Finding]:
    findings: list[Finding] = []
    sr = scan.scan_result

    cipher_attempts = [
        getattr(sr, "tls_1_2_cipher_suites", None),
        getattr(sr, "tls_1_3_cipher_suites", None),
        getattr(sr, "tls_1_1_cipher_suites", None),
        getattr(sr, "tls_1_0_cipher_suites", None),
    ]

    rsa_kex_found: list[str] = []
    weak_cipher_found: list[str] = []

    for attempt in cipher_attempts:
        result = _attempted(attempt)
        if result is None:
            continue
        for accepted in getattr(result, "accepted_cipher_suites", []) or []:
            suite = getattr(accepted, "cipher_suite", None)
            name = (getattr(suite, "name", "") or "").upper()
            if not name:
                continue

            # TLS-002: RSA key exchange (no PFS). TLS 1.3 ciphers don't encode KEX
            # in the name; only the RSA-keyed TLS_RSA_WITH_* ciphers do.
            if name.startswith("TLS_RSA_WITH_"):
                rsa_kex_found.append(name)

            # TLS-003: RC4 / 3DES / NULL / EXPORT.
            if any(frag in name for frag in _WEAK_CIPHER_FRAGMENTS):
                weak_cipher_found.append(name)

    if rsa_kex_found:
        findings.append(
            Finding(
                id="TLS-002",
                category=FindingCategory.TLS_CIPHER,
                severity=Severity.CRITICAL,
                title="RSA key exchange offered (no perfect forward secrecy)",
                description=(
                    "Cipher suites using RSA key transport were accepted. RSA key "
                    "exchange has no forward secrecy and is fully breakable by a "
                    "future quantum adversary holding a recorded handshake."
                ),
                location=target,
                evidence=", ".join(sorted(set(rsa_kex_found))[:5]),
                remediation=(
                    "Disable TLS_RSA_* cipher suites; require (EC)DHE-based suites "
                    "and enable the standardized hybrid group X25519MLKEM768."
                ),
                nist_ref="NIST SP 800-52 Rev. 2 §3.3.1",
                axis=Axis.CONFIDENTIALITY,
            )
        )

    if weak_cipher_found:
        findings.append(
            Finding(
                id="TLS-003",
                category=FindingCategory.TLS_CIPHER,
                severity=Severity.CRITICAL,
                title="Weak symmetric cipher accepted (RC4 / 3DES / NULL / EXPORT)",
                description=(
                    "The endpoint accepts cipher suites with broken or export-grade "
                    "symmetric algorithms. These are insecure today, regardless of PQC."
                ),
                location=target,
                evidence=", ".join(sorted(set(weak_cipher_found))[:5]),
                remediation="Restrict ciphers to AES-GCM or ChaCha20-Poly1305 suites.",
                nist_ref="NIST SP 800-131A Rev. 2",
                axis=Axis.HYGIENE,
            )
        )

    return findings


def _check_certificate(scan, target: str) -> tuple[list[Finding], AxisStatus]:
    """Return (findings, auth_status). ``auth_status`` reflects the leaf key."""
    findings: list[Finding] = []
    cert_attempt = getattr(scan.scan_result, "certificate_info", None)
    cert_result = _attempted(cert_attempt)
    if cert_result is None:
        return findings, AxisStatus.UNKNOWN

    auth_status = AxisStatus.UNKNOWN

    for deployment in getattr(cert_result, "certificate_deployments", []) or []:
        chain = getattr(deployment, "received_certificate_chain", []) or []
        if not chain:
            continue
        leaf = chain[0]

        public_key = leaf.public_key()

        # Any classical public-key algorithm → authentication axis is classical.
        auth_status = AxisStatus.CLASSICAL

        if isinstance(public_key, _rsa.RSAPublicKey):
            key_size = getattr(public_key, "key_size", 0)
            findings.append(
                Finding(
                    id="TLS-006",
                    category=FindingCategory.TLS_CERT,
                    severity=Severity.MEDIUM,
                    title=f"RSA certificate ({key_size}-bit) — quantum-vulnerable",
                    description=(
                        "The server certificate uses RSA. RSA signatures are "
                        "quantum-vulnerable but only matter once a cryptanalytically "
                        "relevant quantum computer exists (signatures are not "
                        "harvest-now-decrypt-later). Plan migration to ML-DSA."
                    ),
                    location=target,
                    evidence=f"RSA-{key_size}",
                    remediation="Track CA roadmap for ML-DSA (FIPS 204) issuance.",
                    nist_ref="FIPS 204 (ML-DSA)",
                    axis=Axis.AUTHENTICATION,
                )
            )
            # TLS-004: separate classical-hygiene flag for RSA < 2048.
            if key_size and key_size < 2048:
                findings.append(
                    Finding(
                        id="TLS-004",
                        category=FindingCategory.TLS_CERT,
                        severity=Severity.CRITICAL,
                        title=f"RSA certificate below 2048 bits ({key_size}-bit)",
                        description=(
                            "RSA key is below the modern classical floor of 2048 "
                            "bits. Independent of PQC, this is a hygiene issue."
                        ),
                        location=target,
                        evidence=f"RSA-{key_size}",
                        remediation="Re-issue with RSA ≥ 2048 bits immediately.",
                        nist_ref="NIST SP 800-131A Rev. 2",
                        axis=Axis.HYGIENE,
                    )
                )

        elif isinstance(public_key, _ec.EllipticCurvePublicKey):
            curve = getattr(getattr(public_key, "curve", None), "name", "unknown")
            findings.append(
                Finding(
                    id="TLS-005",
                    category=FindingCategory.TLS_CERT,
                    severity=Severity.MEDIUM,
                    title=f"ECC certificate ({curve}) — quantum-vulnerable",
                    description=(
                        "Elliptic-curve certificates are quantum-vulnerable but "
                        "signature breaks only matter once a CRQC exists. Plan "
                        "migration to ML-DSA."
                    ),
                    location=target,
                    evidence=f"ECC {curve}",
                    remediation="Schedule migration from ECDSA to ML-DSA (FIPS 204).",
                    nist_ref="FIPS 204 (ML-DSA)",
                    axis=Axis.AUTHENTICATION,
                )
            )

        elif isinstance(public_key, _ed25519.Ed25519PublicKey):
            findings.append(
                Finding(
                    id="TLS-010",
                    category=FindingCategory.TLS_CERT,
                    severity=Severity.MEDIUM,
                    title="Ed25519 certificate — quantum-vulnerable",
                    description=(
                        "Ed25519 is an elliptic-curve signature scheme and is "
                        "quantum-vulnerable. Plan migration to ML-DSA."
                    ),
                    location=target,
                    evidence="Ed25519",
                    remediation="Plan migration to ML-DSA (FIPS 204).",
                    nist_ref="FIPS 204 (ML-DSA)",
                    axis=Axis.AUTHENTICATION,
                )
            )

        elif isinstance(public_key, _ed448.Ed448PublicKey):
            findings.append(
                Finding(
                    id="TLS-011",
                    category=FindingCategory.TLS_CERT,
                    severity=Severity.MEDIUM,
                    title="Ed448 certificate — quantum-vulnerable",
                    description=(
                        "Ed448 is an elliptic-curve signature scheme and is "
                        "quantum-vulnerable. Plan migration to ML-DSA."
                    ),
                    location=target,
                    evidence="Ed448",
                    remediation="Plan migration to ML-DSA (FIPS 204).",
                    nist_ref="FIPS 204 (ML-DSA)",
                    axis=Axis.AUTHENTICATION,
                )
            )

        elif isinstance(public_key, _dsa.DSAPublicKey):
            key_size = getattr(public_key, "key_size", 0)
            findings.append(
                Finding(
                    id="TLS-012",
                    category=FindingCategory.TLS_CERT,
                    severity=Severity.MEDIUM,
                    title=f"DSA certificate ({key_size}-bit) — quantum-vulnerable",
                    description=(
                        "DSA is quantum-vulnerable (and deprecated for TLS). "
                        "Replace with ML-DSA (FIPS 204)."
                    ),
                    location=target,
                    evidence=f"DSA-{key_size}",
                    remediation="Replace with ML-DSA (FIPS 204).",
                    nist_ref="FIPS 204 (ML-DSA)",
                    axis=Axis.AUTHENTICATION,
                )
            )

        # TLS-008: expiry < 30 days (hygiene)
        not_after = getattr(leaf, "not_valid_after_utc", None) or getattr(
            leaf, "not_valid_after", None
        )
        if not_after is not None:
            if not_after.tzinfo is None:
                not_after = not_after.replace(tzinfo=UTC)
            days_left = (not_after - datetime.now(UTC)).days
            if days_left < 30:
                findings.append(
                    Finding(
                        id="TLS-008",
                        category=FindingCategory.TLS_CERT,
                        severity=Severity.HIGH,
                        title=f"Certificate expires in {days_left} day(s)",
                        description=(
                            "Short-dated certificate. Replace before expiry; this is "
                            "also a good opportunity to upgrade key parameters."
                        ),
                        location=target,
                        evidence=f"not_after={not_after.isoformat()}",
                        remediation="Renew before expiry; consider stronger key params.",
                        nist_ref="CA/B Forum BR §6.3.2",
                        axis=Axis.HYGIENE,
                    )
                )

        # TLS-009: MD5 or SHA-1 signature (hygiene)
        sig_algo = ""
        oid_attr = getattr(leaf, "signature_hash_algorithm", None)
        if oid_attr is not None:
            sig_algo = getattr(oid_attr, "name", "") or ""
        sig_lower = sig_algo.lower()
        if "md5" in sig_lower or "sha1" in sig_lower:
            findings.append(
                Finding(
                    id="TLS-009",
                    category=FindingCategory.TLS_CERT,
                    severity=Severity.CRITICAL,
                    title=f"Certificate signed with {sig_algo}",
                    description=(
                        "Certificate uses a broken hash for its signature. This is "
                        "trivially forgeable and must be replaced."
                    ),
                    location=target,
                    evidence=f"signature_hash={sig_algo}",
                    remediation="Re-issue with SHA-256 or stronger; prefer SHA-384.",
                    nist_ref="NIST SP 800-131A Rev. 2",
                    axis=Axis.HYGIENE,
                )
            )

    return findings, auth_status


def _check_pqc_groups(scan, target: str) -> tuple[list[Finding], AxisStatus]:
    """Return (findings, kex_status).

    sslyze 6+ exposes supported groups via ``supported_groups`` (replacing the
    older ``elliptic_curves``). The result carries three group lists:
    ``supported_elliptic_curve_groups``, ``supported_finite_field_dh_groups``
    and ``supported_post_quantum_groups``.
    """
    sg_attempt = getattr(scan.scan_result, "supported_groups", None)
    sg_result = _attempted(sg_attempt)
    if sg_result is None:
        return [], AxisStatus.UNKNOWN

    def _lower_names(seq) -> set[str]:
        out: set[str] = set()
        for g in seq or []:
            name = getattr(g, "name", None) or getattr(g, "value", None) or str(g)
            out.add(name.lower())
        return out

    ec_names = _lower_names(getattr(sg_result, "supported_elliptic_curve_groups", None))
    pq_names = _lower_names(getattr(sg_result, "supported_post_quantum_groups", None))

    standard_hybrid = pq_names & _STANDARD_HYBRID_GROUPS
    pure_pq = pq_names & _PURE_PQ_GROUPS
    prestandard = pq_names & _PRESTANDARD_HYBRID_GROUPS
    # Some servers still surface the pre-standard kyber name in the EC-groups
    # list rather than in the PQ list; cover that too.
    prestandard |= ec_names & _PRESTANDARD_HYBRID_GROUPS

    findings: list[Finding] = []

    if standard_hybrid:
        findings.append(
            Finding(
                id="TLS-007",
                category=FindingCategory.TLS_PQC,
                severity=Severity.INFO,
                title="Hybrid PQC key exchange offered",
                description=(
                    "Endpoint negotiates at least one standardized hybrid "
                    "post-quantum KEM group. Recorded handshakes are protected "
                    "against a future quantum adversary."
                ),
                location=target,
                evidence=", ".join(sorted(standard_hybrid)),
                remediation=(
                    "Keep hybrid key exchange enabled; prefer the highest ML-KEM "
                    "parameter set your clients support."
                ),
                nist_ref="FIPS 203 (ML-KEM)",
                axis=Axis.CONFIDENTIALITY,
                pqc_ready=True,
            )
        )
        return findings, AxisStatus.HYBRID

    if pure_pq:
        findings.append(
            Finding(
                id="TLS-007",
                category=FindingCategory.TLS_PQC,
                severity=Severity.INFO,
                title="Pure ML-KEM key exchange offered",
                description=(
                    "Endpoint offers a pure ML-KEM group (no classical fallback). "
                    "Interop with non-PQ clients may be limited; a hybrid group is "
                    "generally preferred during the transition period."
                ),
                location=target,
                evidence=", ".join(sorted(pure_pq)),
                remediation=(
                    "Keep ML-KEM enabled; consider also offering a hybrid group "
                    "(X25519MLKEM768) for broader client interop."
                ),
                nist_ref="FIPS 203 (ML-KEM)",
                axis=Axis.CONFIDENTIALITY,
                pqc_ready=True,
            )
        )
        return findings, AxisStatus.PQ

    if prestandard:
        findings.append(
            Finding(
                id="TLS-013",
                category=FindingCategory.TLS_PQC,
                severity=Severity.MEDIUM,
                title="Pre-standard hybrid group (x25519kyber768) only",
                description=(
                    "Endpoint advertises the pre-standard x25519kyber768 draft "
                    "group but no standardized ML-KEM hybrid. Clients and servers "
                    "that only speak the draft name will not negotiate with "
                    "shipping ML-KEM implementations."
                ),
                location=target,
                evidence=", ".join(sorted(prestandard)),
                remediation=(
                    "Move to the standardized ML-KEM hybrid group X25519MLKEM768."
                ),
                nist_ref="FIPS 203 (ML-KEM)",
                axis=Axis.CONFIDENTIALITY,
            )
        )
        # Pre-standard only = classical from the ML-KEM-ready perspective.
        return findings, AxisStatus.CLASSICAL

    findings.append(
        Finding(
            id="TLS-007",
            category=FindingCategory.TLS_PQC,
            severity=Severity.HIGH,
            title="No hybrid PQC key exchange offered",
            description=(
                "Endpoint does not advertise X25519MLKEM768 or another "
                "standardized hybrid post-quantum group. Recorded handshakes are "
                "vulnerable to harvest-now-decrypt-later."
            ),
            location=target,
            evidence="no standardized ML-KEM hybrid in supported_groups",
            remediation=(
                "Upgrade the TLS terminator (recent Cloudflare, OpenSSL ≥ 3.5, "
                "BoringSSL, nginx with a recent OpenSSL) and enable "
                "X25519MLKEM768."
            ),
            nist_ref="FIPS 203 (ML-KEM)",
            axis=Axis.CONFIDENTIALITY,
            pqc_ready=False,
        )
    )
    return findings, AxisStatus.CLASSICAL
