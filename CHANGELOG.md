# Changelog

All notable changes to `remmap-api-audit` are documented in this file.

## [0.2.0] - 2026-12-26

### Added
- **Webhooks & Callbacks Auditing:** Full security, auth, schema, SSRF, rate-limit, and agent-usability auditing across OpenAPI 3.1/3.2 top-level `webhooks` and per-operation `callbacks`.
- **Safe Local File `$ref` Resolution & Unresolved `$ref` Warning (`API033`):** Resolves relative local JSON/YAML file `$ref`s with path-traversal containment (confined to spec root directory unless `--allow-parent-refs` is passed) and cycle protection, and emits `API033` whenever a remote, blocked, missing, or broken `$ref` cannot be audited.
- **Path/Operation `servers` & OAuth2/OIDC Plain-HTTP Checks (`API003`, `API034`):** Checks path-item `servers`, operation-level `servers`, literal callback URLs, OAuth2 `authorizationUrl`/`tokenUrl`/`refreshUrl`, and `openIdConnectUrl` for insecure plaintext `http://`.
- **BFLA / Function-Level Authorization Admin Scope Checks (`API035`):** Detects privileged, administrative, internal, bulk, or `DELETE` endpoints using OAuth2/OIDC with empty scopes (`[]`) or lacking explicit privileged scopes (`admin`, `write`, `delete`, `manage`, etc.).
- **Swagger 2.0 Support:** Automatically detects and normalizes `swagger: "2.0"` specs in memory (`host`/`basePath`/`schemes`, `securityDefinitions`, `definitions`, `in: body`/`formData`, response schemas) for full security auditing.
- **Actionable `--fix` / `--fix-out` Patch Mode & `fix_openapi_spec` MCP Tool:** Applies safe deterministic fixes (upgrading non-localhost `http://` URLs to `https://`, adding `429` response stubs, generating unique missing `operationId`s, tightening wildcard CORS) and outputs unified diffs or patched JSON/YAML specs.

## [0.1.0] - 2026-12-26

### Added
- Zero-dependency OpenAPI 3.0.x, 3.1.x, and 3.2.x parser supporting JSON and YAML (with line-number tracking, anchors/aliases, block scalars, flow collections, and cycle-safe local `$ref` resolution).
- 32 static security and AI agent usability rules (`API001`-`API032`) covering OWASP API Security Top 10 (2023) and MCP/tool-calling agent readiness.
- Output formatters: `text`, `json`, `markdown`, standalone `html`, and `sarif` (SARIF 2.1.0 with `fixes` metadata).
- Baseline support (`--baseline`, `--write-baseline`), ignore files (`--ignore-file`), and git diff scoping (`--changed-since <ref>`).
- Offline stdio MCP server (`remmap-api-audit-mcp` and `remmap-api-audit --mcp`).
- Composite GitHub Action (`action.yml`) and PyPI Trusted Publishing workflow.
