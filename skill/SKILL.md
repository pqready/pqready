# pqready — PQC Readiness Scanner

## What this tool does

`pqready` assesses a system for post-quantum cryptography (PQC) readiness
across three dimensions:

1. **TLS endpoints** — Detects legacy protocol versions, RSA key exchange,
   weak ciphers, quantum-vulnerable certificates (RSA / ECC / Ed25519 /
   Ed448 / DSA), and whether the server advertises a standardized hybrid
   PQC key-exchange group (X25519MLKEM768 and friends).
2. **Source code** — Flags imports and call sites that use RSA, elliptic-curve
   crypto, or broken hashes (MD5/SHA-1). Uses Python AST for Python files and
   regex for config formats (`.yml`, `.toml`, `.env`, `.conf`). Python only
   today.
3. **Certificate files** — Parses `.pem`, `.crt`, `.cer`, `.key` files and
   reports key algorithm (including Ed25519, Ed448, DSA, X25519, X448, DH),
   key size, expiry, and signature algorithm.

`pqready` assesses *configuration* and *usage*. It does not validate the
underlying cryptographic implementations.

It produces structured `ScanResult` objects, a color-coded terminal summary,
and an optional self-contained HTML report.

## When to invoke it

Use `pqready` whenever the user (or an upstream agent) needs to:

- Triage exposure to "harvest-now-decrypt-later" attacks for a public endpoint.
- Inventory quantum-vulnerable crypto inside a codebase before scoping a PQC
  migration.
- Inspect a single certificate file to decide whether a rotation is urgent.
- Generate an audit-friendly HTML report for a stakeholder.

**Decision tree:**

| Target type                                    | Use this tool          |
| ---------------------------------------------- | ---------------------- |
| Hostname (with or without port), URL           | `scan_tls_endpoint`    |
| Path to a directory or `.py` / `.yml` / etc.   | `scan_source_code`     |
| Path to a `.pem` / `.crt` / `.cer` / `.key`    | `scan_cert_file`       |
| Mixed input or unsure                          | CLI `pqready scan`     |

## Installation

```bash
pip install pqready
```

After install you have two console scripts:

- `pqready`     — the CLI
- `pqready-mcp` — the MCP server (stdio transport)

Requires Python 3.11+.

## Two axes, not one

`pqready` splits readiness into two independent axes because their risk
profiles differ:

- **Confidentiality (key exchange)** — exposed to harvest-now-decrypt-later.
  Recorded handshakes can be decrypted later once a CRQC exists. Urgent axis.
- **Authentication (signatures)** — only matters once a CRQC exists.
  Breaking a signature cannot retroactively affect past handshakes.

Classical hygiene (legacy protocols, broken ciphers, short hashes) is tracked
as a third axis but does not block PQC readiness.

A result is `pqc_ready` only when both the KEX axis and the auth axis are
`pq` or `hybrid` (treating `not_applicable` as neutral).

`kex_status` is the **best** key-exchange primitive offered by the endpoint,
not the floor. When TLS-002 (RSA key transport still accepted) coexists
with `kex_status = hybrid`, the CLI and HTML report surface a
"hybrid offered; classical key exchange still accepted" note. Source scans
leave both axes as "not assessed" because they cannot observe wire
behaviour, and the `pqc_ready` field is reported the same way for those
scans rather than as a YES/NO verdict.

## CLI usage

```bash
# TLS endpoint
pqready tls api.example.com
pqready tls api.example.com --port 8443 --output tls-report.html

# Source tree
pqready source ./my-service
pqready source ./my-service --output src-report.html

# Single cert file
pqready cert /etc/ssl/certs/api.example.com.pem --output cert-report.html

# Auto-detect
pqready scan api.example.com
pqready scan ./my-service
pqready scan ./api.example.com.pem
```

Exit codes:

- `0` — no CRITICAL or HIGH findings
- `1` — at least one CRITICAL or HIGH
- `2` — scan error

## MCP tool usage

Run the server locally (stdio):

```bash
pqready-mcp
```

Or wire it into Claude Code / Cursor / Cline as an MCP server. Each tool
returns a JSON-serialised `ScanResult`.

### Remote mode

If you expose `pqready-mcp` behind an HTTP proxy, set `PQREADY_MCP_REMOTE=1`.
Remote mode registers only `scan_tls_endpoint`, resolves the hostname before
scanning and refuses loopback / private / link-local / CGNAT / metadata
addresses, and allows only ports 443 and 8443 by default
(`PQREADY_MCP_ALLOWED_PORTS=443,9443` to override).

### `scan_tls_endpoint`

```json
// input
{ "hostname": "api.example.com", "port": 443 }

// output (abridged)
{
  "target": "api.example.com:443",
  "scan_type": "tls",
  "findings": [
    {
      "id": "TLS-005",
      "category": "tls_cert",
      "severity": "medium",
      "title": "ECC certificate (secp256r1) — quantum-vulnerable",
      "description": "...",
      "location": "api.example.com:443",
      "evidence": "ECC secp256r1",
      "remediation": "Schedule migration from ECDSA to ML-DSA (FIPS 204).",
      "nist_ref": "FIPS 204 (ML-DSA)",
      "axis": "authentication",
      "pqc_ready": false
    }
  ],
  "scanned_at": "2026-12-06T20:00:00+00:00",
  "duration_ms": 2150,
  "error": null,
  "kex_status": "classical",
  "auth_status": "classical",
  "risk_by_axis": {"confidentiality": 60, "authentication": 20, "hygiene": 0},
  "risk_score": 60,
  "pqc_ready": false
}
```

### `scan_source_code`

```json
// input
{ "path": "./services/payments" }

// output
{
  "results": [
    {
      "target": "services/payments/keys.py",
      "scan_type": "source",
      "findings": [ /* Finding objects */ ],
      "scanned_at": "...",
      "duration_ms": 4,
      "error": null,
      "kex_status": "unknown",
      "auth_status": "unknown"
    }
  ]
}
```

### `scan_cert_file`

```json
// input
{ "path": "/etc/ssl/certs/api.example.com.pem" }

// output: a single ScanResult, same shape as scan_tls_endpoint
```

### `generate_html_report`

Accepts either a single `ScanResult` dict, a list, or a `{"results": [...]}`
wrapper from `scan_source_code`. If `output_path` is empty, a temp file is
created and its path is returned.

```json
// input
{
  "results_json": "{\"results\": [...]}",
  "output_path": "/tmp/pqready-report.html"
}

// output
{ "output_path": "/tmp/pqready-report.html", "targets": 12 }
```

## Output schema

```python
class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH     = "high"
    MEDIUM   = "medium"
    LOW      = "low"
    INFO     = "info"

class FindingCategory(str, Enum):
    TLS_CIPHER    = "tls_cipher"
    TLS_VERSION   = "tls_version"
    TLS_CERT      = "tls_cert"
    TLS_PQC       = "tls_pqc"
    SOURCE_IMPORT = "source_import"
    SOURCE_USAGE  = "source_usage"
    CERT_FILE     = "cert_file"

class Axis(str, Enum):
    CONFIDENTIALITY = "confidentiality"   # KEX / KEM; HNDL
    AUTHENTICATION  = "authentication"    # signatures; only CRQC-era
    HYGIENE         = "hygiene"           # classical best practice
    UNDETERMINED    = "undetermined"      # role ambiguous (source imports)

class AxisStatus(str, Enum):
    PQ             = "pq"
    HYBRID         = "hybrid"
    CLASSICAL      = "classical"
    UNKNOWN        = "unknown"
    NOT_APPLICABLE = "not_applicable"

class Finding:
    id: str
    category: FindingCategory
    severity: Severity
    title: str
    description: str
    location: str
    evidence: str
    remediation: str
    nist_ref: str
    axis: Axis
    pqc_ready: bool

class ScanResult:
    target: str
    scan_type: str
    findings: list[Finding]
    scanned_at: str
    duration_ms: int
    error: str | None
    kex_status: AxisStatus
    auth_status: AxisStatus
    # computed properties
    risk_by_axis: dict[str, int]   # one score per axis, NOT summed across files
    risk_score: int                # max across axes (backward compat)
    pqc_ready: bool                # kex and auth both pq/hybrid (NA neutral)
```

## Interpreting findings

`risk_by_axis` reports one 0–100 score per axis. Scores are the max across
files, never summed — a heavily-flagged hygiene axis cannot drown out one
critical KEX finding. Always report the top CRITICAL/HIGH titles, not just
the numbers.

`pqc_ready` is intentionally conservative: both KEX and auth axes must be
`pq` or `hybrid`, treating `not_applicable` as neutral. A source scan that
produces no findings leaves both axes at `unknown` and is therefore **not**
ready — nothing detected is not the same as nothing there.

## Remediation guidance by finding ID

| ID       | Action                                                                 |
| -------- | ---------------------------------------------------------------------- |
| TLS-001  | Disable TLS 1.0/1.1; require TLS 1.2 minimum (1.3 preferred).          |
| TLS-002  | Remove `TLS_RSA_*` cipher suites; require (EC)DHE and enable X25519MLKEM768. |
| TLS-003  | Restrict to AES-GCM and ChaCha20-Poly1305.                             |
| TLS-004  | Re-issue with RSA ≥ 2048 bits immediately (classical-hygiene floor).   |
| TLS-005  | Plan ECDSA → ML-DSA migration once CA supports it.                     |
| TLS-006  | Plan rotation to ML-DSA; RSA size does not affect the quantum axis.    |
| TLS-007  | Enable X25519MLKEM768 on the TLS terminator.                           |
| TLS-008  | Renew before expiry; upgrade key params while you're at it.            |
| TLS-009  | Re-issue immediately with SHA-256 or stronger.                         |
| TLS-010  | Plan Ed25519 → ML-DSA migration.                                       |
| TLS-011  | Plan Ed448 → ML-DSA migration.                                         |
| TLS-012  | Replace DSA with ML-DSA (and stop using DSA in TLS).                   |
| TLS-013  | Move from pre-standard x25519kyber768 to the standardized ML-KEM hybrid. |
| SRC-001  | Migrate off PyCrypto; use `cryptography` and plan PQC path.            |
| SRC-002  | Audit RSA call sites; scope migration to FIPS 203 / 204.               |
| SRC-003  | Raise RSA size to ≥ 2048; plan PQC migration.                          |
| SRC-004  | Plan ECDSA/ECDH → ML-DSA/ML-KEM migration.                             |
| SRC-005  | Replace MD5/SHA-1 with SHA-256 or SHA-3.                               |
| SRC-006  | Document RSA/AES-128-CBC usage in your PQC plan.                       |
| SRC-007  | Add referenced key material to your inventory for rotation.            |
| CERT-004 | Re-issue with RSA ≥ 2048 immediately.                                  |
| CERT-005 | Plan migration to ML-DSA.                                              |
| CERT-006 | Track CA roadmap for ML-DSA issuance.                                  |
| CERT-008 | Renew before expiry.                                                   |
| CERT-009 | Re-issue immediately.                                                  |
| CERT-010 | Plan Ed25519 → ML-DSA migration.                                       |
| CERT-011 | Plan Ed448 → ML-DSA migration.                                         |
| CERT-012 | Replace DSA with ML-DSA.                                               |
| CERT-013 | Plan X25519 → ML-KEM / hybrid KEX migration.                           |
| CERT-014 | Plan X448 → ML-KEM / hybrid KEX migration.                             |
| CERT-015 | Plan DH → ML-KEM / hybrid KEX migration.                               |

## Integration with CI/CD

Fail the build on any CRITICAL/HIGH finding:

```yaml
- run: pip install pqready
- run: pqready source ./src
- run: pqready tls api.example.com
```

Both commands exit non-zero on findings; the standard exit-code contract
plays cleanly with GitHub Actions, GitLab CI, and CircleCI.

## Limitations

- `pqready` assesses *configuration* and *usage*. It does not validate the
  underlying cryptographic implementations.
- TLS scans depend on `sslyze`'s view of the handshake; some load balancers
  hide cipher details from external scans.
- The source scanner is pattern-based and Python-only today, and will miss
  findings that hide behind dynamic dispatch (e.g. `getattr(crypto_mod, fn_name)`).
- PQC group detection looks for OpenSSL-style names; servers exposing only
  IANA codepoints in custom log formats may report differently.
- `pqready` does not test certificate revocation or CT-log inclusion.
