"""Integration test: scan a real public endpoint known to offer a hybrid group.

Marked ``network`` and skipped by default (see pyproject.toml). Run with
``pytest -m network tests/test_tls_integration.py`` to exercise it.

Cloudflare has supported X25519MLKEM768 by default on its edge since mid-2025,
so ``cloudflare.com:443`` is a reliable positive. If the endpoint stops
advertising ML-KEM for any reason, re-pick a known-PQC host.
"""

from __future__ import annotations

import pytest

from pqready.core.models import AxisStatus
from pqready.core.tls import scan_tls


@pytest.mark.network
def test_scan_real_endpoint_detects_hybrid_group():
    result = scan_tls("cloudflare.com", 443)

    assert result.error is None, f"scan errored: {result.error}"

    # Report what we observed so the integration log stays useful.
    tls_007 = [f for f in result.findings if f.id == "TLS-007"]
    assert tls_007, "no TLS-007 finding at all"
    [tls_007] = tls_007

    assert result.kex_status in (AxisStatus.HYBRID, AxisStatus.PQ), (
        f"expected hybrid/PQ KEX, got {result.kex_status!r}; "
        f"TLS-007 evidence: {tls_007.evidence!r}"
    )
    assert tls_007.pqc_ready, (
        f"TLS-007 not marked pqc_ready; evidence: {tls_007.evidence!r}"
    )
