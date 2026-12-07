# pqready

[![PyPI version](https://img.shields.io/pypi/v/pqready.svg)](https://pypi.org/project/pqready/)
[![Python versions](https://img.shields.io/pypi/pyversions/pqready.svg)](https://pypi.org/project/pqready/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![CI](https://github.com/pqready/pqready/actions/workflows/test.yml/badge.svg)](https://github.com/pqready/pqready/actions/workflows/test.yml)

**Post-quantum cryptography readiness scanner.** Assesses TLS endpoints,
source code, and certificate files for quantum-vulnerable cryptography and
inventories where it is used. Available as a CLI, a Python library, and an
MCP server.

`pqready` assesses *configuration* and *usage*. It does not validate
cryptographic implementations.

---

## Install

```bash
pip install pqready
```

Requires Python 3.11+. Installs two console scripts:

| Command       | What it is                                          |
| ------------- | --------------------------------------------------- |
| `pqready`     | the audit CLI                                       |
| `pqready-mcp` | MCP server over stdio (Claude Code, Cursor, Cline)  |

## Quickstart

```bash
# Scan a TLS endpoint
pqready tls api.example.com

# Scan a source tree
pqready source ./my-service

# Inspect a certificate file
pqready cert /etc/ssl/certs/api.example.com.pem

# Auto-detect target type
pqready scan ./my-service
pqready scan api.example.com

# Generate an HTML report alongside the terminal summary
pqready tls api.example.com --output report.html
```

**Exit codes:** `0` clean · `1` CRITICAL/HIGH findings · `2` scan error.

## Two axes, not one

`pqready` splits PQC readiness into two independent axes because they carry
very different risk:

- **Confidentiality (key exchange)** — exposed to *harvest-now-decrypt-later*.
  A recorded TLS handshake can be decrypted years later once a
  cryptographically relevant quantum computer (CRQC) exists. This is the
  urgent axis.
- **Authentication (signatures)** — only breaks once a CRQC exists. A
  compromised signature cannot retroactively affect handshakes that already
  completed.

A result is PQC-ready only when **both** axes are PQ or hybrid. Classical
hygiene (legacy TLS, weak ciphers, short hashes, short expiries) is tracked
as a third axis but does not block readiness. Findings whose role cannot be
read from the call site land on a fourth axis, `undetermined`, which does
not fold into either readiness axis.

`kex_status` reports the **best** key-exchange primitive the endpoint
offers, not the floor. An endpoint can read `kex_status = hybrid` while also
still accepting RSA key transport (TLS-002); the CLI and HTML report flag
that case explicitly as "hybrid offered; classical key exchange still
accepted". A source scan does not observe KEX or signatures on the wire,
so both axes read "not assessed" and `pqc_ready` is reported the same way
rather than as a verdict.

## What it detects

### TLS endpoints — backed by [`sslyze`](https://pypi.org/project/sslyze/)

| ID       | Detects                                              | Severity | Axis          |
| -------- | ---------------------------------------------------- | -------- | ------------- |
| TLS-001  | TLS 1.0 / 1.1 still supported                        | HIGH     | hygiene       |
| TLS-002  | RSA key exchange (no PFS) — harvest-now-decrypt-later| CRITICAL | confidentiality|
| TLS-003  | RC4 / 3DES / NULL / EXPORT cipher accepted           | CRITICAL | hygiene       |
| TLS-004  | Certificate uses RSA < 2048 bits                     | CRITICAL | hygiene       |
| TLS-005  | Certificate uses ECC                                 | MEDIUM   | authentication|
| TLS-006  | Certificate uses RSA (any size)                      | MEDIUM   | authentication|
| TLS-007  | No standardized hybrid PQC KEX offered               | HIGH     | confidentiality|
| TLS-007  | Standardized hybrid PQC KEX advertised               | INFO ✓   | confidentiality|
| TLS-008  | Certificate expires in < 30 days                     | HIGH     | hygiene       |
| TLS-009  | Certificate signed with MD5 or SHA-1                 | CRITICAL | hygiene       |
| TLS-010  | Ed25519 certificate                                  | MEDIUM   | authentication|
| TLS-011  | Ed448 certificate                                    | MEDIUM   | authentication|
| TLS-012  | DSA certificate                                      | MEDIUM   | authentication|
| TLS-013  | Pre-standard x25519kyber768 only (no ML-KEM hybrid)  | MEDIUM   | confidentiality|

### Source code — AST for Python, regex for config

| ID       | Detects                                                  | Severity | Axis          |
| -------- | -------------------------------------------------------- | -------- | ------------- |
| SRC-001  | `import Crypto` / `from Crypto…` (PyCrypto / PyCryptodome)| HIGH    | undetermined  |
| SRC-002  | `from cryptography.hazmat.primitives.asymmetric import rsa` | HIGH | undetermined  |
| SRC-003  | `RSA.generate(<2048)`                                    | CRITICAL | hygiene       |
| SRC-004  | `ec.generate_private_key` / `EllipticCurvePrivateKey`    | HIGH     | undetermined  |
| SRC-005  | `hashlib.md5(` / `hashlib.sha1(`                         | MEDIUM   | hygiene       |
| SRC-006  | Hardcoded `RSA` / `AES-128-CBC` in config files          | LOW      | hygiene       |
| SRC-007  | `.pem` / `.crt` / `.key` referenced via `open(…)`        | LOW      | undetermined  |

Source findings for bare imports and generic key references land on the
`undetermined` axis because a call like `from ... import rsa` does not reveal
whether RSA is used for signatures (`authentication`) or key transport
(`confidentiality`). Scanners that can see the role (a JWT signing call, an
ECDH exchange) would set `authentication` or `confidentiality` directly.

Skips binary files and files > 1 MB. Prunes `.git`, `.venv`, `node_modules`,
`__pycache__`, `dist`, `build` and friends.

### Certificate files — PEM / DER / CRT / CER / KEY

| ID       | Detects                                                  | Severity | Axis          |
| -------- | -------------------------------------------------------- | -------- | ------------- |
| CERT-004 | RSA key < 2048 bits                                      | CRITICAL | hygiene       |
| CERT-005 | ECC key                                                  | MEDIUM   | authentication|
| CERT-006 | RSA key (any size)                                       | MEDIUM   | authentication|
| CERT-008 | Certificate expires in < 30 days                         | HIGH     | hygiene       |
| CERT-009 | Certificate signed with MD5 or SHA-1                     | CRITICAL | hygiene       |
| CERT-010 | Ed25519 key                                              | MEDIUM   | authentication|
| CERT-011 | Ed448 key                                                | MEDIUM   | authentication|
| CERT-012 | DSA key                                                  | MEDIUM   | authentication|
| CERT-013 | X25519 KEX key                                           | MEDIUM   | confidentiality|
| CERT-014 | X448 KEX key                                             | MEDIUM   | confidentiality|
| CERT-015 | Finite-field DH key                                      | MEDIUM   | confidentiality|

## Sample terminal output

```
pqready · TLS scan · api.example.com:443
────────────────────────────────────────
✗ CRITICAL  TLS-002  RSA key exchange offered (no perfect forward secrecy)
! MEDIUM    TLS-005  ECC certificate (secp256r1) — quantum-vulnerable
! MEDIUM    TLS-006  RSA certificate (2048-bit) — quantum-vulnerable
✗ HIGH      TLS-007  No hybrid PQC key exchange offered
KEX: classical  ·  Auth: classical  ·  Risk by axis — conf:60 auth:20 hygiene:0
Risk score: 60/100  ·  PQC-ready: NO
────────────────────────────────────────
```

The HTML report is **self-contained** (no external CSS / JS, no remote
fetches). Open it in a browser or attach it to a ticket as-is.

## Library usage

```python
from pqready.core.tls import scan_tls
from pqready.core.source import scan_source
from pqready.core.certs import scan_cert_file
from pqready.reporters.html import render_html

tls_result   = scan_tls("api.example.com")
src_results  = scan_source("./services")
cert_result  = scan_cert_file("./api.example.com.pem")

render_html([tls_result, *src_results, cert_result], "report.html")
```

Every scanner returns a `ScanResult`:

```python
@dataclass
class Finding:
    id: str               # e.g. "TLS-002"
    category: FindingCategory
    severity: Severity    # critical | high | medium | low | info
    title: str
    description: str
    location: str         # endpoint URL, file path, or "file:line"
    evidence: str
    remediation: str
    nist_ref: str         # e.g. "FIPS 203 (ML-KEM)"
    axis: Axis            # confidentiality | authentication | hygiene | undetermined
    pqc_ready: bool

@dataclass
class ScanResult:
    target: str
    scan_type: str        # "tls" | "source" | "cert"
    findings: list[Finding]
    scanned_at: str       # ISO 8601
    duration_ms: int
    error: str | None
    kex_status: AxisStatus   # pq | hybrid | classical | unknown | not_applicable
    auth_status: AxisStatus
    risk_by_axis: dict[str, int]   # one score per axis, NOT summed
    risk_score: int              # max across axes (backward compatibility)
    pqc_ready: bool              # kex and auth both pq/hybrid (NA neutral)
```

## MCP server

`pqready` ships an MCP server (`pqready-mcp`) over stdio that exposes four
tools any MCP-capable agent (Claude Code, Cursor, Cline, …) can call:

| Tool                  | Input                          | Returns                       |
| --------------------- | ------------------------------ | ----------------------------- |
| `scan_tls_endpoint`   | `hostname`, `port` (=443)      | `ScanResult` dict             |
| `scan_source_code`    | `path`                         | `{"results": [ScanResult]}`   |
| `scan_cert_file`      | `path`                         | `ScanResult` dict             |
| `generate_html_report`| `results_json`, `output_path`  | `{output_path, targets}`      |

Wire it in by adding to your MCP client config:

```json
{
  "mcpServers": {
    "pqready": { "command": "pqready-mcp" }
  }
}
```

### Remote mode

If you expose `pqready-mcp` behind an HTTP proxy, set `PQREADY_MCP_REMOTE=1`.
In remote mode:

- Only `scan_tls_endpoint` is registered — the source and cert tools (which
  read arbitrary filesystem paths) are dropped.
- Hostnames are resolved and refused if any resolved address is loopback,
  private, link-local, CGNAT, site-local IPv6, or a known cloud metadata
  endpoint (169.254.169.254, fd00:ec2::254).
- Only ports 443 and 8443 are allowed; override with
  `PQREADY_MCP_ALLOWED_PORTS=443,9443`.

This is defense in depth; it does not replace a properly-scoped backend ACL.

## Hosted lookup service

A hosted lookup service is planned at **pqready.app**; its source will live in
a separate repository.

## Interpreting findings

`risk_by_axis` reports one 0–100 score per axis, never summed across axes,
so that many hygiene findings cannot drown out a single critical KEX finding
(and vice versa). `risk_score` is kept as the max across axes for backward
compatibility — read the axes.

`pqc_ready` is intentionally conservative: both KEX and auth axes must be
`pq` or `hybrid` (with `not_applicable` treated as neutral). A source scan
with no findings is `unknown`, which does **not** count as ready — nothing
detected is not the same as nothing there.

## Documentation

| Where                                              | What                                          |
| -------------------------------------------------- | --------------------------------------------- |
| [`skill/SKILL.md`](skill/SKILL.md)                 | Full MCP tool schemas + agent decision tree   |
| [GitHub repo](https://github.com/pqready/pqready)  | Issues, releases, source                      |
| [PyPI project](https://pypi.org/project/pqready/)  | Latest release, install command               |

## Development

```bash
git clone https://github.com/pqready/pqready.git
cd pqready
python -m venv .venv && source .venv/bin/activate   # or .venv\Scripts\activate on Windows
pip install -e ".[dev]"
ruff check .
pytest tests/
pytest -m network tests/   # opt-in: real network scans
```

CI runs ruff + pytest on Python 3.11 and 3.12. Releases are cut by pushing a
`v*` tag.

## Contributing

Bug reports and PRs welcome. For non-trivial changes, please open an issue
first so we can align on scope. Run `ruff check .` and `pytest tests/`
before opening a PR.

## Limitations

- `pqready` assesses *configuration* and *usage*. It does not validate the
  underlying cryptographic implementations.
- TLS scans depend on the handshake `sslyze` observes. Some load balancers
  hide cipher details from external probes.
- The source scanner is pattern-based and will miss findings hidden behind
  dynamic dispatch (e.g. `getattr(crypto_mod, name)`).
- PQC group detection matches OpenSSL-style names. Servers exposing only
  IANA codepoints in custom log formats may report differently.
- `pqready` does not test certificate revocation or CT-log inclusion.
- The source scanner currently understands Python only; multi-language
  support is on the roadmap.

## License

Apache-2.0 — see [LICENSE](LICENSE).
