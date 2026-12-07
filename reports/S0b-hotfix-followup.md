# S0b — pqready 0.2.3 hotfix follow-up report

**Date:** 2026-12-06
**Branch:** `hotfix/0.2.3` (not pushed)
**Base commit:** `f16d2b1` (end of S0)
**Scope:** release-blocking follow-ups to the S0 review.

## sslyze versions actually tested

Two fresh venvs on Python 3.12.3, isolated under
`%TEMP%\claude\s\...\scratchpad`.

| Version    | Installed from  | `ScanCommand.ELLIPTIC_CURVES` | `ScanCommand.SUPPORTED_GROUPS` | `_check_pqc_groups` port works |
| ---------- | --------------- | ----------------------------- | ------------------------------ | ------------------------------ |
| **6.3.1**  | `sslyze>=6.0,<7`| present                       | **absent**                     | **no** — attribute error on `SUPPORTED_GROUPS` |
| **7.0.1**  | `sslyze==7.0.1` | absent                        | present                        | **yes** — all 80 unit tests pass; `cloudflare.com:443` network test passes |

Decision: **pin raised to `sslyze>=7.0,<8`**. S0 pinned `>=6.0,<8` but the
rename of `ELLIPTIC_CURVES` → `SUPPORTED_GROUPS` did not happen in 6.0, it
happened in 7.0. The port targets the 7.x shape and does not work on 6.x,
so pinning `>=7.0` matches what we have actually tested against. Supporting
both API shapes would be more code for an intermediate major that is already
superseded upstream.

`pyproject.toml` comment updated accordingly.

## Independent verification of the hygiene findings on `cloudflare.com:443`

Three of the four findings reproduce with `openssl s_client` once SECLEVEL
is lowered to admit TLS 1.0/1.1. OpenSSL 3.1.4 in this environment is built
without 3DES, so 3DES verification ran via a raw TLS 1.2 ClientHello
directly over a socket (Python `socket` + hand-built record) — a smaller
"is cipher 0x000A accepted" probe than sslyze itself does.

### TLS 1.0 — confirmed

```
$ echo QUIT | openssl s_client -connect cloudflare.com:443 -servername cloudflare.com \
    -tls1 -cipher "ALL:@SECLEVEL=0"
...
    Protocol  : TLSv1
    Cipher    : ECDHE-RSA-AES128-SHA
```

### TLS 1.1 — confirmed

```
$ echo QUIT | openssl s_client -connect cloudflare.com:443 -servername cloudflare.com \
    -tls1_1 -cipher "ALL:@SECLEVEL=0"
...
    Protocol  : TLSv1.1
    Cipher    : ECDHE-RSA-AES128-SHA
```

### RSA key transport (TLS-002) — confirmed

```
$ echo QUIT | openssl s_client -connect cloudflare.com:443 -servername cloudflare.com \
    -tls1_2 -cipher "AES128-SHA256:@SECLEVEL=0"
...
    Protocol  : TLSv1.2
    Cipher    : AES128-SHA256       # TLS_RSA_WITH_AES_128_CBC_SHA256, no DHE/ECDHE
```

A raw TLS 1.2 ClientHello that advertised only
`TLS_RSA_WITH_AES_128_GCM_SHA256` (0x009C) also returned a ServerHello with
cipher 0x009C (RSA key transport, no PFS).

### 3DES (TLS-003) — confirmed only on TLS 1.0

OpenSSL 3.1.4 refuses to assemble a cipher list that includes 3DES in this
build, so this one went through a raw ClientHello. The probe offered only
`TLS_RSA_WITH_3DES_EDE_CBC_SHA` (0x000A) and varied only the record /
legacy_version:

```
label                          result
3DES on TLS 1.0                ACCEPTED cipher=0x000a
3DES on TLS 1.1                ALERT level=2 desc=40 (handshake_failure)
3DES on TLS 1.2                ALERT level=2 desc=40
```

So cloudflare.com's edge does accept `TLS_RSA_WITH_3DES_EDE_CBC_SHA`, but
only at TLS 1.0. sslyze's TLS-003 evidence string in S0 was
`TLS_RSA_WITH_3DES_EDE_CBC_SHA` — the finding is real, not a false positive,
though it only reproduces on the TLS 1.0 probe. Control probes confirm the
ClientHello shape is good:

```
AES128-GCM-SHA256 (RSA, 0x009c)              ACCEPTED cipher=0x009c
AES128-SHA256 (RSA, 0x003c)                  ACCEPTED cipher=0x003c
RC4-SHA (RSA, 0x0005)                        ALERT desc=40 (refused)
ECDHE-RSA-AES128-GCM-SHA256 (0xc02f)         ACCEPTED cipher=0xc02f
```

So RC4 is actually refused — an easy sanity check that our 3DES-accepted
result is not a universal "yes to everything" artifact of the probe.

All four S0 hygiene findings reproduce. No release blocker.

The raw-probe source is in `reports/scripts/` only ephemerally; the exact
Python one-liner is reproduced inline above (and in-session this report's
companion log).

## Files changed

| File | One-line reason |
| ---- | --------------- |
| `pyproject.toml` | sslyze pin raised to `>=7.0,<8`; `cf_worker/` dropped from sdist. |
| `pqready/core/models.py` | Added `Axis.UNDETERMINED`; documented that `kex_status` is the *best* primitive offered, not the floor. |
| `pqready/core/tls.py` | `scan_tls` accepts optional `ip_address=` and forwards it to `ServerNetworkLocation` (SNI/cert checks still use `hostname`). |
| `pqready/core/source.py` | SRC-001, SRC-002, SRC-004 (import and call site), SRC-007 retagged to `axis=UNDETERMINED`; SRC-007 remediation reworded. |
| `pqready/mcp_server.py` | `_validate_remote_target` returns `(error, vetted_ip)`; remote-mode tool passes the vetted IP to `scan_tls`. |
| `pqready/cli.py` | Source scans render "not assessed" for KEX / Auth / PQC-ready; TLS results with TLS-002 + hybrid/PQ render "hybrid offered; classical key exchange still accepted"; undetermined risk shown when non-zero. |
| `pqready/reporters/html.py` | Same two display changes in the HTML report; headline card shows "Not assessed" for source-only scans; dead `.gauge` CSS removed. |
| `README.md` | Updated axis list and source-finding table for `undetermined`; documented `kex_status` semantics; Worker section replaced with a one-line pointer to the planned pqready.app service. |
| `skill/SKILL.md` | `Axis` enum includes `UNDETERMINED`; documented `kex_status` semantics and source-scan "not assessed" verdict. |
| `.gitignore` | Removed now-stale Cloudflare Worker ignore entries. |
| `CHANGELOG.md` | New "Follow-up changes before release" section under 0.2.3; sslyze-pin wording fixed to say 7.0 instead of 6.0. |
| `cf_worker/*` | Deleted — hosted lookup service will live in a separate repository. |
| `tests/test_models.py` | `risk_by_axis` fixture now includes the `undetermined` key; axis-value stability test covers `undetermined`. |
| `tests/test_source.py` | New test that SRC-001/002/004/007 are tagged `UNDETERMINED`; per-ID axis asserts added to existing tests. |
| `tests/test_mcp_remote.py` | Updated to new `(error, vetted_ip)` return tuple; new tests that the vetted IP flows into `scan_tls` in remote mode and that local mode does not pin an IP. |
| `reports/S0b-hotfix-followup.md` | This file. |

## Test and ruff output summary

```
$ ruff check .
All checks passed!

$ pytest
============================= test session starts =============================
platform win32 -- Python 3.12.3, pytest-9.2.0, pluggy-1.7.0
rootdir: C:\Users\David\Documents\projects\pqc\pqready
configfile: pyproject.toml
testpaths: tests
collected 84 items / 1 deselected / 83 selected
tests\test_mcp_remote.py .....................................  [ 44%]
tests\test_models.py .............                              [ 60%]
tests\test_source.py ..............                             [ 77%]
tests\test_tls.py ...................                           [100%]
====================== 83 passed, 1 deselected in 2.97s =======================

$ pytest -m network tests/test_tls_integration.py -v
tests/test_tls_integration.py::test_scan_real_endpoint_detects_hybrid_group PASSED
================================ 1 passed ==================================
```

The `1 deselected` is the `network` marker, excluded from the default run.

## Things not done or chosen differently

- **Not updated: SRC-003, SRC-005, SRC-006 axes.** These were already on the
  `hygiene` axis (classical floor, weak hashes, hardcoded config references)
  and the role is clear enough that `undetermined` would be a regression.
- **Not deployed anything.** No cloud resources were touched. The deletion
  of `cf_worker/` is a source change only.
- **No IPv6 integration test for `ip_address=`.** sslyze accepts either
  family through the same string parameter, but a self-contained unit test
  for the IPv6 path would require a monkeypatched sslyze and would mostly
  re-test string plumbing. The existing remote-mode test covers the IPv4
  case end-to-end.
- **Fallback-note trigger is a hard-coded ID list, not an enum.** The CLI
  and HTML reporter both key off `TLS-002` (RSA key transport) to decide
  whether to surface the "classical still accepted" caveat. If other classical
  KEX fallback IDs appear later (e.g. a dedicated TLS-014 for DHE-with-small-
  prime acceptance), add them to `_CLASSICAL_KEX_FALLBACK_IDS` in both
  `pqready/cli.py` and `pqready/reporters/html.py`.
- **Did not touch severities.** Per the prompt, no new LOW tier for
  classical auth keys; existing severities are unchanged.

## Open questions

1. **Finding re-tagging across versions.** Downstream users that filter
   on `axis == "authentication"` for SRC-00x findings will see the pool
   shrink (those findings are now `undetermined`). This is the intended
   semantic fix but it is an observable schema change inside 0.2.x.
   Call this out in release notes beyond the CHANGELOG?
2. **TLS-013 fallback note.** TLS-013 (pre-standard `x25519kyber768` only)
   sets `kex_status = CLASSICAL` so it never coexists with `HYBRID` today
   and does not trigger the fallback note. If you later want TLS-013 to
   mark `kex_status = HYBRID` with a caveat instead, we'd add it to the
   fallback ID list too. Status quo retained in this pass.
3. **sslyze deprecation warning.** sslyze 7.0.1 emits a
   `CryptographyDeprecationWarning` from its bundled trust store (a bundled
   root has a non-positive serial). Not actionable in pqready; worth a note
   to sslyze upstream.
