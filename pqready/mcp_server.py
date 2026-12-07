"""fastmcp server exposing pqready scanners as MCP tools.

Two modes:

- **stdio (default)**: registers every scanner tool. Intended for local
  agents (Claude Code, Cursor, Cline) that already trust the host filesystem.
- **remote (``PQREADY_MCP_REMOTE=1``)**: registers only ``scan_tls_endpoint``,
  resolves the hostname first, and refuses loopback / private / link-local /
  CGNAT / metadata addresses (v4 and v6). Only ports 443 and 8443 are allowed
  unless ``PQREADY_MCP_ALLOWED_PORTS`` says otherwise.

The remote mode is defense in depth for anyone fronting ``pqready-mcp`` with an
HTTP proxy. It does **not** replace a properly-scoped backend ACL.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import tempfile
from dataclasses import asdict

from fastmcp import FastMCP

from .core.certs import scan_cert_file as _scan_cert_file
from .core.source import scan_source
from .core.tls import scan_tls
from .reporters.html import render_html

mcp = FastMCP("pqready")


# ---------- remote-mode address filter ----------

_DEFAULT_ALLOWED_PORTS = frozenset({443, 8443})

# IMDS v4/v6 endpoints and link-local DNS64/NAT64. Blocked verbatim.
_BLOCKED_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),  # AWS/GCP/Azure/OpenStack IMDS
        ipaddress.ip_address("fd00:ec2::254"),    # AWS IPv6 IMDS
    }
)


def _is_remote_mode() -> bool:
    return os.environ.get("PQREADY_MCP_REMOTE") == "1"


def _allowed_ports() -> frozenset[int]:
    raw = os.environ.get("PQREADY_MCP_ALLOWED_PORTS")
    if not raw:
        return _DEFAULT_ALLOWED_PORTS
    ports: set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            p = int(part)
        except ValueError:
            continue
        if 1 <= p <= 65535:
            ports.add(p)
    return frozenset(ports) if ports else _DEFAULT_ALLOWED_PORTS


def _is_blocked_address(addr: ipaddress._BaseAddress) -> bool:
    """Return True if ``addr`` must not be reachable in remote mode.

    Blocks: loopback, private (RFC1918 + ULA fc00::/7), link-local,
    multicast, unspecified, reserved, CGNAT (100.64.0.0/10), site-local
    IPv6, IPv4-mapped IPv6 that decodes to a blocked v4 address, and the
    well-known metadata endpoints.
    """
    if addr in _BLOCKED_IPS:
        return True

    # IPv4-mapped IPv6 (::ffff:a.b.c.d) → evaluate the embedded v4 address.
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return _is_blocked_address(addr.ipv4_mapped)

    if addr.is_loopback or addr.is_private or addr.is_link_local:
        return True
    if addr.is_multicast or addr.is_unspecified or addr.is_reserved:
        return True

    if isinstance(addr, ipaddress.IPv4Address):
        # CGNAT 100.64.0.0/10 (RFC6598) — not covered by is_private.
        if ipaddress.IPv4Address("100.64.0.0") <= addr <= ipaddress.IPv4Address(
            "100.127.255.255"
        ):
            return True
        # Benchmarking 198.18.0.0/15 — is_reserved in recent stdlib, double-check.
        if ipaddress.IPv4Address("198.18.0.0") <= addr <= ipaddress.IPv4Address(
            "198.19.255.255"
        ):
            return True

    if isinstance(addr, ipaddress.IPv6Address):
        # IPv6 site-local (deprecated) fec0::/10
        if addr in ipaddress.IPv6Network("fec0::/10"):
            return True
        # IPv4-mapped ::ffff:0:0/96 already handled above via ipv4_mapped.
        # IPv4/IPv6 translation 64:ff9b::/96 can be ab-used for internal RFC1918:
        # resolve and re-check via ipv4_mapped is not available here; be strict.
        if addr in ipaddress.IPv6Network("64:ff9b::/96"):
            return True

    return False


def _validate_remote_target(
    hostname: str, port: int
) -> tuple[str | None, str | None]:
    """Vet a remote-mode target.

    Returns ``(error, vetted_ip)``:

    - ``error`` is an error string if the target is unsafe, else ``None``.
    - ``vetted_ip`` is the first resolved address when every address passed
      the filter, else ``None``. The caller passes it on to ``scan_tls`` so
      the scanner connects to the exact address we approved rather than
      resolving again and possibly reaching a different host.
    """
    if port not in _allowed_ports():
        allowed = ", ".join(str(p) for p in sorted(_allowed_ports()))
        return (
            f"port {port} not allowed in remote mode (allowed: {allowed})",
            None,
        )

    if not hostname or len(hostname) > 253:
        return "hostname missing or too long", None

    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return f"name resolution failed: {exc}", None

    if not infos:
        return "name resolution returned no addresses", None

    vetted: list[ipaddress._BaseAddress] = []
    for info in infos:
        sockaddr = info[4]
        try:
            addr = ipaddress.ip_address(sockaddr[0])
        except (ValueError, IndexError):
            return f"unparseable address from resolver: {sockaddr!r}", None
        if _is_blocked_address(addr):
            return f"target resolves to blocked address {addr}", None
        vetted.append(addr)

    # Return the first vetted address; sslyze will connect to exactly this IP
    # while still sending ``hostname`` as SNI and using it for cert checks.
    return None, str(vetted[0])


# ---------- serialization helpers ----------

def _serialize(obj):
    """Dataclass → dict with enum values turned into strings."""
    out = asdict(obj)
    out = _normalize(out)
    # Attach computed properties so clients don't have to recompute them.
    if hasattr(obj, "risk_score"):
        out["risk_score"] = obj.risk_score
    if hasattr(obj, "risk_by_axis"):
        out["risk_by_axis"] = obj.risk_by_axis
    if hasattr(obj, "pqc_ready"):
        out["pqc_ready"] = obj.pqc_ready
    return out


def _normalize(value):
    if isinstance(value, dict):
        return {k: _normalize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalize(v) for v in value]
    if hasattr(value, "value") and hasattr(value, "name"):
        return value.value
    return value


# ---------- tool definitions ----------

@mcp.tool()
def scan_tls_endpoint(hostname: str, port: int = 443) -> dict:
    """Scan a TLS endpoint for PQC readiness. Returns a serialized ScanResult."""
    if _is_remote_mode():
        err, vetted_ip = _validate_remote_target(hostname, port)
        if err is not None:
            return {
                "error": err,
                "target": f"{hostname}:{port}",
                "scan_type": "tls",
                "findings": [],
            }
        # Pin sslyze to the IP we vetted so a second DNS lookup can't land on
        # a different (possibly private) address.
        return _serialize(scan_tls(hostname, port, ip_address=vetted_ip))
    return _serialize(scan_tls(hostname, port))


if not _is_remote_mode():

    @mcp.tool()
    def scan_source_code(path: str) -> dict:
        """Scan a directory or file for vulnerable cryptographic patterns.

        Returns {"results": [ScanResult, ...]} — one entry per file scanned.
        """
        results = scan_source(path)
        return {"results": [_serialize(r) for r in results]}

    @mcp.tool()
    def scan_cert_file(path: str) -> dict:
        """Parse and assess a PEM/CRT/CER/KEY certificate file."""
        return _serialize(_scan_cert_file(path))

    @mcp.tool()
    def generate_html_report(results_json: str, output_path: str = "") -> dict:
        """Render a self-contained HTML report from a JSON ScanResult payload.

        ``results_json`` accepts either a single ScanResult dict, a list of
        ScanResult dicts, or a ``{"results": [...]}`` wrapper. If ``output_path``
        is empty, a temp file is created and its path returned.
        """
        from .core.models import (
            Axis,
            AxisStatus,
            Finding,
            FindingCategory,
            ScanResult,
            Severity,
        )

        try:
            payload = json.loads(results_json)
        except json.JSONDecodeError as exc:
            return {"error": f"invalid JSON: {exc}"}

        if isinstance(payload, dict) and "results" in payload:
            raw_results = payload["results"]
        elif isinstance(payload, dict):
            raw_results = [payload]
        elif isinstance(payload, list):
            raw_results = payload
        else:
            return {"error": "expected dict or list payload"}

        reconstructed: list[ScanResult] = []
        for r in raw_results:
            findings = [
                Finding(
                    id=f["id"],
                    category=FindingCategory(f["category"]),
                    severity=Severity(f["severity"]),
                    title=f["title"],
                    description=f["description"],
                    location=f["location"],
                    evidence=f["evidence"],
                    remediation=f["remediation"],
                    nist_ref=f["nist_ref"],
                    axis=Axis(f.get("axis", Axis.CONFIDENTIALITY.value)),
                    pqc_ready=f.get("pqc_ready", False),
                )
                for f in r.get("findings", [])
            ]
            reconstructed.append(
                ScanResult(
                    target=r.get("target", ""),
                    scan_type=r.get("scan_type", ""),
                    findings=findings,
                    scanned_at=r.get("scanned_at", ""),
                    duration_ms=r.get("duration_ms", 0),
                    error=r.get("error"),
                    kex_status=AxisStatus(r.get("kex_status", AxisStatus.UNKNOWN.value)),
                    auth_status=AxisStatus(r.get("auth_status", AxisStatus.UNKNOWN.value)),
                )
            )

        if not output_path:
            tmp = tempfile.NamedTemporaryFile(
                mode="w", suffix=".html", delete=False, encoding="utf-8"
            )
            tmp.close()
            output_path = tmp.name

        render_html(reconstructed, output_path)
        return {"output_path": output_path, "targets": len(reconstructed)}


def main() -> None:
    """Entry point for `pqready-mcp` and `python -m pqready.mcp_server`."""
    mcp.run()


if __name__ == "__main__":
    main()
