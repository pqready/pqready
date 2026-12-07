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
    err = mcp_server._validate_remote_target("example.com", 22)
    assert err is not None and "port 22 not allowed" in err


def test_allows_443(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _stub_resolver(["1.1.1.1"]))
    assert mcp_server._validate_remote_target("example.com", 443) is None


def test_allows_8443(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _stub_resolver(["1.1.1.1"]))
    assert mcp_server._validate_remote_target("example.com", 8443) is None


def test_rejects_private_resolution(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _stub_resolver(["10.0.0.5"]))
    err = mcp_server._validate_remote_target("evil.example", 443)
    assert err is not None and "blocked address" in err


def test_rejects_metadata_endpoint(monkeypatch):
    monkeypatch.setattr(
        socket, "getaddrinfo", _stub_resolver(["169.254.169.254"])
    )
    err = mcp_server._validate_remote_target("meta.example", 443)
    assert err is not None and "blocked address" in err


def test_rejects_any_private_in_mixed_result(monkeypatch):
    # Even one blocked address among many must fail-closed.
    monkeypatch.setattr(
        socket, "getaddrinfo", _stub_resolver(["1.1.1.1", "10.0.0.5"])
    )
    assert mcp_server._validate_remote_target("mixed.example", 443) is not None


def test_rejects_gaierror(monkeypatch):
    def _fail(*a, **kw):
        raise socket.gaierror("no such name")

    monkeypatch.setattr(socket, "getaddrinfo", _fail)
    err = mcp_server._validate_remote_target("no.such.host.example", 443)
    assert err is not None and "name resolution failed" in err


def test_allowed_ports_env_override(monkeypatch):
    monkeypatch.setenv("PQREADY_MCP_ALLOWED_PORTS", "443,9443")
    ports = mcp_server._allowed_ports()
    assert ports == frozenset({443, 9443})
    # Clean up: env override on empty string falls back to defaults.
    monkeypatch.setenv("PQREADY_MCP_ALLOWED_PORTS", "")
    assert mcp_server._allowed_ports() == frozenset({443, 8443})
