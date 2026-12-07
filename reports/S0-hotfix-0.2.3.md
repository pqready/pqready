# S0 — pqready 0.2.3 hotfix report

**Date:** 2026-12-06
**Branch:** `hotfix/0.2.3` (not pushed)
**Base commit:** `9fb5bab` (v0.2.2)
**Scope:** targeted hotfix; no larger redesign.

## sslyze version tested and exact API used

- Installed under a fresh venv with the pre-fix constraint `sslyze>=5.2`.
  pip resolved to **sslyze 7.0.1**.
- Confirmed by direct inspection in the venv:
  - `ScanCommand.ELLIPTIC_CURVES` — **absent**.
  - `ScanCommand.SUPPORTED_GROUPS` — present.
  - `ServerScanResult.scan_result` is `AllScanCommandsAttempts`; the
    attribute is `.supported_groups` (`SupportedGroupsScanAttempt`).
  - `.result` is `SupportedGroupsScanResult` with fields
    `supported_elliptic_curve_groups`, `rejected_elliptic_curve_groups`,
    `supports_elliptic_curve_key_exchange`,
    `supported_finite_field_dh_groups`, `rejected_finite_field_dh_groups`,
    `supported_post_quantum_groups`, `rejected_post_quantum_groups`,
    `supports_post_quantum_key_exchange`.
  - `OpenSslGroupNameEnum` exposes `MLKEM512/768/1024`, `X25519MLKEM768`,
    `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` as standard PQ group names.
- The hotfix ports `_check_pqc_groups` to
  `ScanCommand.SUPPORTED_GROUPS` and the new result shape.
- `pyproject.toml` pinned to `sslyze>=6.0,<8` — 6.0 is the first release
  that renamed the command; 8.x is held for a future deliberate bump.

## Outcome of the manual network test

Endpoint: `cloudflare.com:443`.

Run: `pytest -m network tests/test_tls_integration.py -v` (one test, passed).

Direct scan via `pqready.core.tls.scan_tls`:

```
target: cloudflare.com:443
error: None
kex_status: hybrid
auth_status: classical
pqc_ready: False
risk_by_axis: {'confidentiality': 40, 'authentication': 20, 'hygiene': 80}
findings:
  TLS-001  high      hygiene          Legacy protocol TLS 1.0 supported
  TLS-001  high      hygiene          Legacy protocol TLS 1.1 supported
  TLS-002  critical  confidentiality  RSA key exchange offered (no PFS)
  TLS-003  critical  hygiene          Weak symmetric cipher accepted (3DES)
  TLS-005  medium    authentication   ECC certificate (secp256r1)
  TLS-006  medium    authentication   RSA certificate (2048-bit)
  TLS-007  info      confidentiality  Hybrid PQC key exchange offered
                                      evidence: x25519mlkem768
```

Interpretation: Cloudflare's main site advertises the standardized
`x25519mlkem768` hybrid KEM group, so `kex_status = hybrid` and TLS-007
reports INFO/pqc_ready. Classical signatures and lingering TLS 1.0/1.1 /
RSA KEX / 3DES keep the result from being overall PQC-ready — which is
exactly what the new two-axis model is for. (TLS 1.0/1.1 and RSA KEX
support on `cloudflare.com` in late-2026 is itself noteworthy; it is not
a defect in `pqready`.)

## Files changed

| File | One-line reason |
| ---- | --------------- |
| `pqready/core/models.py` | Added `Axis`, `AxisStatus`, `kex_status`/`auth_status`, `risk_by_axis`; redefined `pqc_ready` on the two axes. |
| `pqready/core/tls.py` | Ported to `ScanCommand.SUPPORTED_GROUPS`; new PQ KEX detection; TLS-004/005/006 recut; new TLS-010/011/012/013. |
| `pqready/core/certs.py` | Flags Ed25519/Ed448/DSA/X25519/X448/DH; CERT-004 becomes classical-hygiene; sets `auth_status`/`kex_status`. |
| `pqready/core/source.py` | SRC-003 threshold lowered to `<2048` (hygiene); all findings tagged with an `axis`. |
| `pqready/mcp_server.py` | Added remote mode (`PQREADY_MCP_REMOTE=1`), address filter, and port allowlist. |
| `pqready/cli.py` | Prints KEX/Auth axes separately; aggregate uses `max` per axis, never sums. |
| `pqready/reporters/html.py` | Three cards (conf/auth/hygiene) replace the single YES/NO. |
| `pqready/__init__.py` | Version bump 0.2.2 → 0.2.3. |
| `pyproject.toml` | Version bump; `sslyze>=6.0,<8`; `network` marker + default `-m 'not network'`. |
| `cf_worker/wrangler.toml` | `pqready.com` → `pqready.app` (route + zone). |
| `cf_worker/src/index.ts` | `VERSION` 0.2.0 → 0.2.3. |
| `cf_worker/README.md` | Added "experimental, not deployed" banner; URL updated. |
| `README.md` | New axis model; new finding tables; "assesses configuration and usage", not "validates"; liboqs references removed; experimental Worker note. |
| `skill/SKILL.md` | Same wording fixes; new schema; per-ID remediation updated. |
| `tests/test_tls.py` | Fixtures use `supported_groups` shape; cover new TLS-010/013 and axis assertions; guard against stale "3072" remediation text. |
| `tests/test_models.py` | Reworked around `risk_by_axis` and the two-axis `pqc_ready`. |
| `tests/test_source.py` | SRC-003 test uses `RSA.generate(1024)`; added 2048-is-fine case. |
| `tests/test_mcp_remote.py` | New — unit tests for the remote-mode address filter and port allowlist. |
| `tests/test_tls_integration.py` | New — `@pytest.mark.network` scan of `cloudflare.com:443`. |
| `CHANGELOG.md` | New — 0.2.3 release notes. |
| `reports/S0-hotfix-0.2.3.md` | This file. |

## Finding IDs

### New

| ID | Severity | Axis | Note |
| -- | -------- | ---- | ---- |
| TLS-010 | MEDIUM | authentication | Ed25519 certificate |
| TLS-011 | MEDIUM | authentication | Ed448 certificate |
| TLS-012 | MEDIUM | authentication | DSA certificate |
| TLS-013 | MEDIUM | confidentiality | Pre-standard x25519kyber768 only (no ML-KEM hybrid) |
| CERT-010 | MEDIUM | authentication | Ed25519 key |
| CERT-011 | MEDIUM | authentication | Ed448 key |
| CERT-012 | MEDIUM | authentication | DSA key |
| CERT-013 | MEDIUM | confidentiality | X25519 KEX key |
| CERT-014 | MEDIUM | confidentiality | X448 KEX key |
| CERT-015 | MEDIUM | confidentiality | DH KEX key |

### Changed

| ID | Before | After | Axis | Note |
| -- | ------ | ----- | ---- | ---- |
| TLS-001 | HIGH | HIGH | hygiene | severity same; axis moved from "PQC blocker" wording to hygiene |
| TLS-003 | CRITICAL | CRITICAL | hygiene | axis relabel |
| TLS-004 | CRITICAL (<3072) | CRITICAL (<2048) | hygiene | threshold lowered; now a separate classical-hygiene finding |
| TLS-005 | HIGH | MEDIUM | authentication | signatures aren't HNDL |
| TLS-006 | MEDIUM | MEDIUM | authentication | now fires for any RSA size; TLS-004 handles the <2048 hygiene case |
| TLS-007 (no hybrid) | INFO | HIGH | confidentiality | HNDL exposure |
| TLS-007 (hybrid) | INFO | INFO | confidentiality | unchanged; remediation wording replaced |
| TLS-008 | HIGH | HIGH | hygiene | axis relabel |
| TLS-009 | CRITICAL | CRITICAL | hygiene | axis relabel |
| CERT-004 | CRITICAL (<3072) | CRITICAL (<2048) | hygiene | same reshape as TLS-004 |
| CERT-005 | HIGH | MEDIUM | authentication | mirror TLS-005 |
| CERT-006 | MEDIUM | MEDIUM | authentication | now fires for any RSA size |
| SRC-003 | CRITICAL (<3072) | CRITICAL (<2048) | hygiene | threshold lowered; axis relabel |
| SRC-005 | MEDIUM | MEDIUM | hygiene | axis relabel |
| SRC-006 | LOW | LOW | hygiene | axis relabel |
| SRC-001, SRC-002, SRC-004, SRC-007 | — | — | authentication | axis labels added |

### Removed language

- Every "re-issue with RSA ≥ 3072 bits as an interim step" recommendation.
- "monitor for ML-KEM-only support" remediation on TLS-007 positive —
  replaced with "keep hybrid key exchange enabled; prefer the highest
  ML-KEM parameter set your clients support".
- liboqs references in README/SKILL.md (the package does not use it).

## Test and ruff output summary

```
$ ruff check .
All checks passed!

$ pytest
============================= test session starts =============================
platform win32 -- Python 3.12.3, pytest-9.2.0
rootdir: C:\Users\David\Documents\projects\pqc\pqready
configfile: pyproject.toml
testpaths: tests
collected 81 items / 1 deselected / 80 selected
tests\test_mcp_remote.py ...................................   [ 43%]
tests\test_models.py .............                             [ 60%]
tests\test_source.py .............                             [ 76%]
tests\test_tls.py ...................                          [100%]
====================== 80 passed, 1 deselected in 14.32s ======================

$ pytest -m network tests/test_tls_integration.py -v
tests/test_tls_integration.py::test_scan_real_endpoint_detects_hybrid_group PASSED
================================ 1 passed ==================================
```

(The `1 deselected` from the default run is the network integration test,
excluded by the `-m 'not network'` default.)

## Things I could not do or chose differently

- **MCP schema change on remote mode is observable.** `scan_source_code`,
  `scan_cert_file` and `generate_html_report` are genuinely absent from
  `tools/list` in remote mode (they are registered conditionally at module
  import). I chose this over "advertised but refuses" — presenting a tool
  that always rejects feels worse than not advertising it. If a user wants
  parity between modes, `PQREADY_MCP_REMOTE=0` is the escape hatch.
- **Source scanner axes for found crypto are still `unknown`.** A source
  finding tells us what the code *imports/calls*, not what's deployed.
  Promoting the ScanResult's `auth_status` to `classical` on any
  classical-crypto import would match the "flag classical use" intent but
  misrepresents a lint result as a deployment fact. Per the spec's wording
  ("For source scans with no findings, both are `unknown`"), I interpreted
  this to mean source scans are axis-opaque at the ScanResult level; axes
  are set only by what the scan actually observes on the wire or in a cert
  file. Each finding still carries its own `axis` for reporting.
- **No integration test for Ed25519 / Ed448 / DSA endpoints.** Ed25519
  server certs are rare on the public web and I did not find a stable
  known-public endpoint to pin. The unit tests cover the certificate code
  path directly (TLS-010); the network test only asserts hybrid KEM
  detection. If a reviewer knows a reliable Ed25519 endpoint, we can add
  it under the `network` marker later.
- **No network test for TLS-013 (pre-standard x25519kyber768 only).**
  Modern deployments all speak the standardized name; finding a server
  that offers *only* the draft name is impractical. Covered by unit test
  with a fabricated result.
- **IPv6 NAT64 range (64:ff9b::/96) is refused outright.** It can legitimately
  carry public v4 traffic in a dual-stack deployment, but it can also
  tunnel RFC1918 addresses; the resolver would surface a public-looking
  v6 whose embedded v4 is private. Rather than parse the embedded address,
  I refuse the whole range in remote mode. If a legitimate deployment ever
  needs this, we can relax to "extract and re-check the embedded v4".
- **Not deployed anything.** The cf_worker URL note is a wording fix;
  no `wrangler deploy` was run (and none would be, per the rules).

## Open questions for the reviewer

1. **Severity floor for quantum-vulnerable auth keys.** The hotfix lands
   TLS-005 (ECC cert) at MEDIUM and TLS-010/011 (Ed25519/Ed448) at MEDIUM.
   This matches the "signatures aren't HNDL" rationale, but `pqc_ready`
   stays False because `auth_status = classical`. Should we add a LOW
   "informational" tier for keys that are classical today but where
   migration is blocked on CA availability? Or leave the gating at the
   axis level (as it is) and keep the finding severity low?
2. **Source scanner axis semantics.** See "could not do" above — I kept
   source ScanResults at `kex_status = auth_status = unknown`. If the
   intent was "an SRC-001 finding flips auth_status to classical", I can
   switch to that; it changes the pqc_ready contract for source scans.
3. **sslyze pin upper bound.** I pinned `<8`. If 7.x moves faster than
   we can keep up, `<7.1` would be safer for pins; `<8` reflects "we
   tested against the current major" and is what the task said.
4. **Cloudflare Worker status.** I added an "experimental, not deployed"
   banner and did not touch deploy configuration. If the plan is to
   actually stand up `mcp.pqready.app` at some point, we probably want
   to delete `cf_worker/` for now rather than ship stale config in the
   source distribution (it is currently included via `tool.hatch.build.targets.sdist`).
5. **HTML report gauge.** I removed the single-score gauge in favor of
   three axis cards. The old `.gauge` CSS block is now unused; should I
   strip it in this hotfix, or wait for a reporter cleanup pass?
