> **Consolidated into flagship [`remmapai/remmap`](https://github.com/remmapai/remmap) (`v0.10.0+`).**
>
> All rules and capabilities from `remmap-api-audit` (API001-API036, 36 rules) now live in the unified modular flagship CLI (`pip install remmap` / `uvx remmap`) under `remmap api <path>` (module: `infra`).
> This standalone repository is archived for historical reference. Please open issues and pull requests in [`remmapai/remmap`](https://github.com/remmapai/remmap).

---

# remmap-api-audit

Zero-dependency offline OpenAPI 3.0, 3.1, and 3.2 security and AI agent usability auditor.

Checks OpenAPI JSON and YAML specifications against **32 high-signal rules** covering the **OWASP API Security Top 10 (2023)** and **AI agent / MCP tool-calling readiness**, with accurate line numbers, cycle-safe local `$ref` resolution, SARIF 2.1.0 output, standalone HTML/Markdown reports, baselines, git PR diff scoping, a GitHub Action, and a built-in stdio MCP server.

## Features

- **Pure Python 3.10+ stdlib** — zero runtime dependencies, 100% offline.
- **OpenAPI 3.0.x, 3.1.x, and 3.2.x** — built-in YAML (block/flow collections, quoted & multi-line block scalars, anchors/aliases, merge keys) and JSON parsers with JSON Pointer line-number tracking and cycle-safe local `$ref` resolution.
- **OWASP API Security Top 10 (2023)** — authentication & transport hardening, sensitive response exposure, mass assignment / BOPLA, unbounded inputs, SSRF-prone parameters, rate-limit and error response hygiene, CORS, versioning, and deprecation metadata.
- **AI Agent Usability & Readiness** — missing/duplicate `operationId`, thin descriptions, undocumented inputs, missing payload examples, deeply nested schemas, and oversized tool surfaces.
- **Multiple report formats** — `text`, `json`, `markdown`, standalone `html`, and `sarif` (SARIF 2.1.0 with `fixes` metadata).
- **CI/CD workflow ergonomics** — `--baseline`, `--write-baseline`, `--ignore-file`, `--changed-since <git-ref>`, `--only-rules`, `--skip-rules`, and `--fail-on`.
- **MCP stdio server** — expose offline OpenAPI auditing directly to AI coding agents via `remmap-api-audit-mcp` or `remmap-api-audit --mcp`.

## Installation

```bash
pip install remmap-api-audit
```

Or run directly from source with Python 3.10+:

```bash
PYTHONPATH=src python3 -m remmap_api_audit --version
```

## Quick Start

```bash
# Audit a single OpenAPI YAML or JSON file
remmap-api-audit audit openapi.yaml

# Audit all OpenAPI specs in a directory and emit SARIF 2.1.0
remmap-api-audit audit ./specs --format sarif --output api-audit.sarif --fail-on error

# Generate a standalone HTML report
remmap-api-audit audit openapi.yaml --format html --output report.html --fail-on none

# Generate a Markdown summary for PR comments
remmap-api-audit audit openapi.yaml --format markdown

# Audit only OpenAPI files changed since origin/main
remmap-api-audit audit ./specs --changed-since origin/main

# Create and apply a baseline for incremental adoption
remmap-api-audit audit ./specs --write-baseline .api-audit-baseline.json --fail-on none
remmap-api-audit audit ./specs --baseline .api-audit-baseline.json --fail-on warning

# List all 35 rules
remmap-api-audit list-rules
```

## Rule Catalog

### Auth & Transport
| Rule | Severity | OWASP / Category | Summary |
| --- | --- | --- | --- |
| `API001` | error | API2:2023 | Missing global and per-operation `security` requirement |
| `API002` | error | API2:2023 | Empty `security: [{}]` override on mutating endpoint |
| `API003` | error | API8:2023 | Plaintext `http://` server URL |
| `API004` | error | API2:2023 | API key passed in URL query string (`in: query`) |
| `API005` | error | API2:2023 | HTTP Basic authentication without HTTPS-only servers |
| `API006` | error | API2:2023 | Deprecated OAuth 2.0 `implicit` or `password` flow |
| `API007` | warning | API5:2023 | Wildcard or overly broad OAuth 2.0 scope |
| `API008` | error | API2:2023 | Reference to undefined `securitySchemes` entry |
| `API009` | warning | API1:2023 | Unconstrained path identifier parameter |

### Data Exposure & Injection
| Rule | Severity | OWASP / Category | Summary |
| --- | --- | --- | --- |
| `API010` | error | API3:2023 | Sensitive field (`password`, `secret`, `ssn`, `api_key`, `token`, etc.) exposed in response schema |
| `API011` | warning | API3:2023 | Missing response schema on `2xx` response |
| `API012` | warning | API3:2023 | Request object schema missing `additionalProperties: false` (mass assignment / BOPLA) |
| `API013` | error | API3:2023 | Privileged field (`role`, `is_admin`, `permissions`, `balance`, etc.) writable without `readOnly: true` |
| `API014` | warning | API4:2023 | Unbounded string input missing `maxLength` |
| `API015` | warning | API4:2023 | Unbounded array input missing `maxItems` |
| `API016` | warning | API4:2023 | Unbounded numeric input missing `maximum` |
| `API017` | error | API7:2023 | SSRF-prone URL/callback/webhook/redirect parameter without `pattern` or `enum` allowlist |
| `API018` | warning | API4:2023 | Collection `GET` endpoint returning an array without pagination parameters |

### Operational Hardening
| Rule | Severity | OWASP / Category | Summary |
| --- | --- | --- | --- |
| `API019` | warning | API4:2023 | Missing `429` response or rate-limit headers (`Retry-After`, `RateLimit-*`, `X-RateLimit-*`) |
| `API020` | warning | API8:2023 | Missing `401`/`403` error responses on secured operation |
| `API021` | info | API8:2023 | Missing `400`/`422` validation error response on operation with inputs |
| `API022` | warning | API8:2023 | Wildcard CORS hint (`Access-Control-Allow-Origin: *`) |
| `API023` | info | API9:2023 | Unversioned API server URLs and paths |
| `API024` | warning | API9:2023 | Deprecated operation missing `Sunset` header or migration guidance |
| `API025` | warning | API8:2023 | Wildcard `*/*` or missing media type on request/response content |

### AI Agent Usability & Readiness
| Rule | Severity | Category | Summary |
| --- | --- | --- | --- |
| `API026` | warning | AGENT-01 | Missing `operationId` on operation |
| `API027` | error | AGENT-02 | Duplicate `operationId` across operations |
| `API028` | warning | AGENT-03 | Missing or overly thin operation `summary`/`description` |
| `API029` | info | AGENT-04 | Missing parameter or request-property descriptions |
| `API030` | info | AGENT-05 | Missing request or 2xx response `example`/`examples` |
| `API031` | warning | AGENT-06 | Deeply nested schema (> 6 levels) causing agent context bloat |
| `API032` | warning | AGENT-07 | Overly large operation (> 20 params) or spec surface (> 50 ops) |

## GitHub Action

```yaml
- name: Audit OpenAPI specs
  uses: remmapai/remmap-api-audit@v0.2.0
  with:
    path: ./openapi
    fail-on: error
    sarif-file: api-audit.sarif

- name: Upload SARIF to GitHub Code Scanning
  uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: api-audit.sarif
```

## MCP Server

Start the offline JSON-RPC 2.0 stdio MCP server:

```bash
remmap-api-audit-mcp
# or
remmap-api-audit --mcp
```

Exposed MCP tools:
- `audit_openapi_spec` — audit raw OpenAPI JSON or YAML text
- `audit_openapi_file` — audit a local OpenAPI file by path
- `list_rules` — list the full rule catalog

## License

MIT — see [LICENSE](LICENSE).
