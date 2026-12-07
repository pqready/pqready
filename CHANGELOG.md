# Changelog

All notable changes to this project are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project adheres to Semantic Versioning.

## [0.2.3] — 2026-12-06

### Fixed

- **TLS key-exchange group detection on current sslyze.** sslyze 7.0 removed
  `ScanCommand.ELLIPTIC_CURVES` in favor of `ScanCommand.SUPPORTED_GROUPS` and
  reshaped the result dataclass (now `supported_elliptic_curve_groups`,
  `supported_post_quantum_groups`, …). Fresh installs with `sslyze>=5.2`
  resolved to 7.x and every TLS scan raised `AttributeError` on
  `ScanCommand.ELLIPTIC_CURVES`. `_check_pqc_groups` is ported to the new
  API, and `sslyze` is pinned to `>=7.0,<8` (6.x still exposes the pre-rename
  shape and is not supported by this port).
- **`pqc_ready` no longer reports YES for quantum-vulnerable targets.**
  Previously the property was "no CRITICAL/HIGH findings", so an RSA-3072
  certificate with no hybrid key exchange (only MEDIUM/INFO findings)
  reported ready. Ed25519/Ed448/DSA/DH keys were not flagged at all. The
  property now requires both a KEX axis and an auth axis in `pq` or
  `hybrid` state, with `not_applicable` treated as neutral. A source scan
  with no findings leaves both axes at `unknown` and is **not** ready.
- Ed25519, Ed448, DSA, DH, X25519 and X448 keys are now flagged (new IDs
  TLS-010..012, CERT-010..015).

### Changed — severities, axes, and remediation text

- `Finding` gains an `axis` field — `confidentiality`, `authentication`, or
  `hygiene`. TLS-001, TLS-003, TLS-004, TLS-008, TLS-009, SRC-003, SRC-005,
  SRC-006, CERT-004, CERT-008 and CERT-009 are `hygiene`. The signatures
  axis is distinct from the KEX axis so that the signatures-only exposure
  cannot block readiness on its own.
- `ScanResult` gains `kex_status` and `auth_status`.
- `risk_by_axis` is the authoritative risk reporter — one 0–100 score per
  axis, max across files, never summed. `risk_score` now returns the max
  across axes (kept for backward compatibility).
- **TLS-007 "no hybrid PQC key exchange"** raised from INFO to HIGH.
- **TLS-005 / CERT-005 (ECC cert)** lowered from HIGH to MEDIUM.
- **TLS-006 (RSA cert)** is now a single MEDIUM regardless of key size for
  the quantum/authentication axis; TLS-004 remains CRITICAL for RSA < 2048
  as a separate classical-hygiene finding.
- **SRC-003 (`RSA.generate(<N)`)** threshold lowered from `<3072` to `<2048`
  — SRC-003 is now a classical-hygiene finding, not a PQC one.
- **TLS-013**: pre-standard `x25519kyber768` (without a standardized ML-KEM
  hybrid) is reported MEDIUM and does **not** count as ready.
- Removed every "re-issue with RSA ≥ 3072 as an interim step" recommendation.
- Removed "monitor for ML-KEM-only support" boilerplate; replaced with "keep
  hybrid key exchange enabled; prefer the highest ML-KEM parameter set your
  clients support".

### Added

- **MCP remote mode** (`PQREADY_MCP_REMOTE=1`): registers only
  `scan_tls_endpoint`; resolves the hostname first and refuses loopback,
  private, link-local, CGNAT, site-local IPv6 and well-known metadata
  addresses (v4 and v6; IPv4-mapped IPv6 handled; 64:ff9b::/96 refused).
  Only ports 443 and 8443 are allowed by default; override with
  `PQREADY_MCP_ALLOWED_PORTS`. stdio mode continues to register all four
  tools.
- Integration test `tests/test_tls_integration.py` marked `network`, skipped
  by default, that scans `cloudflare.com:443` and asserts X25519MLKEM768 is
  detected. Registered a `network` marker and `-m 'not network'` default.
- CLI prints the two axes (`KEX: … · Auth: …`) and per-axis risk scores.
- HTML report prints three cards (confidentiality / authentication /
  hygiene) instead of a single YES/NO.

### Docs & wording

- README and `skill/SKILL.md`: the tool *assesses configuration and
  inventories usage*; it does not *validate* cryptographic implementations.
  Removed every incorrect liboqs reference (the package does not use it).
  Finding tables updated for the new IDs, severities and axes.

### Follow-up changes before release

- **sslyze pin raised to `>=7.0,<8`.** Verified against 6.3.1 that 6.x still
  exposes `ScanCommand.ELLIPTIC_CURVES` and the pre-rename result shape, so
  the port does not build there. Pin reflects what was actually tested.
- **New axis value `undetermined`.** SRC-001 / SRC-002 / SRC-004 / SRC-007
  no longer claim to be `authentication` findings — an `rsa` or `ec` import
  (or a generic `.pem` reference) does not say whether the code is signing
  or exchanging keys. Reporters surface these findings without colouring a
  per-axis badge.
- **`kex_status` semantics documented.** The status reports the *best*
  KEX primitive the endpoint offers, not the floor. CLI and HTML reports
  now say "hybrid offered; classical key exchange still accepted" when
  TLS-002 (RSA key transport) coexists with `kex_status = hybrid` or `pq`.
- **Source scans say "not assessed".** CLI and HTML show source-scan KEX /
  auth axes as "not assessed" and report `pqc_ready` the same way, rather
  than as a PQC-ready NO verdict.
- **MCP remote mode pins the vetted IP.** `_validate_remote_target` now
  returns the first vetted address; `scan_tls_endpoint` passes it to
  `scan_tls` as `ip_address=`, and `ServerNetworkLocation` connects to that
  exact IP while still using the hostname for SNI and certificate checks.
  Closes the TOCTOU window where the resolver could answer twice with
  different addresses.
- **Cloudflare Worker removed.** `cf_worker/` is deleted and dropped from
  the sdist include list; the hosted lookup service will live in a separate
  repository. README's worker section is now a single line pointing to the
  planned pqready.app service.
- **Dead `.gauge` CSS removed from the HTML reporter.**

## [0.2.2] — 2026-05-18

- Docs refresh; repo URLs updated to `pqready/pqready`.

## [0.2.1] — 2026-05-18

- README expansion; PyPI metadata; `.gitignore` tightening.

## [0.2.0] — 2026-05-18

- Initial public release — TLS + source scanner, MCP server, Cloudflare
  Worker proxy, SKILL.md.
