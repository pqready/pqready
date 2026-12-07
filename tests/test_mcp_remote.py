"""Tests for the MCP server's remote-mode address filter."""

from __future__ import annotations

import ipaddress
import socket

import pytest

from pqready import mcp_server

# ---------- unit tests on the address predicate ----------

@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",          # loopback v4
        "127.0.0.5",
        "0.0.0.0",            # unspecified
        "10.0.0.1",           # private
        "172.16.5.4",
        "192.168.1.1",
        "169.254.10.20",      # link-local v4
        "169.254.169.254",    # cloud metadata endpoint
        "100.64.0.1",         # CGNAT
        "100.127.255.254",
        "198.18.0.1",         # benchmarking
        "224.0.0.1",          # multicast
        "::1",                # loopback v6
        "::",                 # unspecified v6
        "fc00::1",            # ULA (private v6)
        "fe80::1",            # link-local v6
        "fec0::1",            # IPv6 site-local (deprecated)
        "fd00:ec2::254",      # AWS IPv6 IMDS
        "::ffff:10.0.0.1",    # IPv4-mapped private
        "::ffff:169.254.169.254",  # IPv4-mapped metadata
        "64:ff9b::1",         # NAT64 translation range (strict refuse)
        "ff02::1",            # multicast v6
    ],
)
def test_blocked_addresses(ip):
    addr = ipaddress.ip_address(ip)
    assert mcp_server._is_blocked_address(addr), f"{ip} should be blocked"


@pytest.mark.parametrize(
    "ip",
    [
        "1.1.1.1",
        "8.8.8.8",
        "93.184.216.34",      # example.com (historical)
        "2606:4700:4700::1111",  # cloudflare dns v6
        "2001:4860:4860::8888",
    ],
)
def test_allowed_addresses(ip):
    addr = ipaddress.ip_address(ip)
    assert not mcp_server._is_blocked_address(addr), f"{ip} should not be blocked"


# ---------- validate_remote_target end-to-end ----------

def _stub_resolver(addrs):
    """Return a getaddrinfo stand-in that reports ``addrs`` for any lookup."""

    def _fake(host, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (a, 0)) for a in addrs]

    return _fake


def test_rejects_disallowed_port(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _stub_resolver(["1.1.1.1"]))
    err, vetted = mcp_server._validate_remote_target("example.com", 22)
    assert err is not None and "port 22 not allowed" in err
    assert vetted is None


def test_allows_443(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _stub_resolver(["1.1.1.1"]))
    err, vetted = mcp_server._validate_remote_target("example.com", 443)
    assert err is None
    # The vetted IP must be one of the ones we accepted.
    assert vetted == "1.1.1.1"


def test_allows_8443(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _stub_resolver(["1.1.1.1"]))
    err, vetted = mcp_server._validate_remote_target("example.com", 8443)
    assert err is None
    assert vetted == "1.1.1.1"


def test_rejects_private_resolution(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _stub_resolver(["10.0.0.5"]))
    err, vetted = mcp_server._validate_remote_target("evil.example", 443)
    assert err is not None and "blocked address" in err
    assert vetted is None


def test_rejects_metadata_endpoint(monkeypatch):
    monkeypatch.setattr(
        socket, "getaddrinfo", _stub_resolver(["169.254.169.254"])
    )
    err, _ = mcp_server._validate_remote_target("meta.example", 443)
    assert err is not None and "blocked address" in err


def test_rejects_any_private_in_mixed_result(monkeypatch):
    # Even one blocked address among many must fail-closed.
    monkeypatch.setattr(
        socket, "getaddrinfo", _stub_resolver(["1.1.1.1", "10.0.0.5"])
    )
    err, vetted = mcp_server._validate_remote_target("mixed.example", 443)
    assert err is not None
    assert vetted is None


def test_rejects_gaierror(monkeypatch):
    def _fail(*a, **kw):
        raise socket.gaierror("no such name")

    monkeypatch.setattr(socket, "getaddrinfo", _fail)
    err, vetted = mcp_server._validate_remote_target("no.such.host.example", 443)
    assert err is not None and "name resolution failed" in err
    assert vetted is None


# ---------- vetted IP flows into the scanner ----------

def _fake_scan_factory(captured: dict):
    from pqready.core.models import AxisStatus, ScanResult

    def _fake_scan(hostname, port=443, *, ip_address=None):
        captured["hostname"] = hostname
        captured["port"] = port
        captured["ip_address"] = ip_address
        return ScanResult(
            target=f"{hostname}:{port}",
            scan_type="tls",
            findings=[],
            scanned_at="2026-12-06T00:00:00+00:00",
            duration_ms=0,
            error=None,
            kex_status=AxisStatus.UNKNOWN,
            auth_status=AxisStatus.UNKNOWN,
        )

    return _fake_scan


def test_remote_scan_passes_vetted_ip_to_scan_tls(monkeypatch):
    """The remote-mode tool must hand sslyze the IP it just approved.

    Otherwise the resolver would be consulted twice — once to vet, once by
    sslyze — and the second answer could point at a different address,
    defeating the private-range filter.
    """
    monkeypatch.setenv("PQREADY_MCP_REMOTE", "1")
    monkeypatch.setattr(socket, "getaddrinfo", _stub_resolver(["1.1.1.1"]))
    captured: dict[str, object] = {}
    monkeypatch.setattr(mcp_server, "scan_tls", _fake_scan_factory(captured))
    out = mcp_server.scan_tls_endpoint("example.com", 443)
    assert captured == {"hostname": "example.com", "port": 443, "ip_address": "1.1.1.1"}
    assert out["error"] is None


def test_local_scan_does_not_pass_ip_address(monkeypatch):
    """Outside remote mode, no vetting runs and no explicit IP is pinned."""
    monkeypatch.delenv("PQREADY_MCP_REMOTE", raising=False)
    captured: dict[str, object] = {}
    monkeypatch.setattr(mcp_server, "scan_tls", _fake_scan_factory(captured))
    mcp_server.scan_tls_endpoint("example.com", 443)
    assert captured["ip_address"] is None


def test_allowed_ports_env_override(monkeypatch):
    monkeypatch.setenv("PQREADY_MCP_ALLOWED_PORTS", "443,9443")
    ports = mcp_server._allowed_ports()
    assert ports == frozenset({443, 9443})
    # Clean up: env override on empty string falls back to defaults.
    monkeypatch.setenv("PQREADY_MCP_ALLOWED_PORTS", "")
    assert mcp_server._allowed_ports() == frozenset({443, 8443})
