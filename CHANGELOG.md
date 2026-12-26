# Changelog

All notable changes to `remmap-api-audit` are documented in this file.

## [0.1.0] - 2026-12-26

### Added
- Zero-dependency OpenAPI 3.0.x, 3.1.x, and 3.2.x parser supporting JSON and YAML (with line-number tracking, anchors/aliases, block scalars, flow collections, and cycle-safe local `$ref` resolution).
- 32 static security and AI agent usability rules (`API001`-`API032`) covering OWASP API Security Top 10 (2023) and MCP/tool-calling agent readiness.
- Output formatters: `text`, `json`, `markdown`, standalone `html`, and `sarif` (SARIF 2.1.0 with `fixes` metadata).
- Baseline support (`--baseline`, `--write-baseline`), ignore files (`--ignore-file`), and git diff scoping (`--changed-since <ref>`).
- Offline stdio MCP server (`remmap-api-audit-mcp` and `remmap-api-audit --mcp`).
- Composite GitHub Action (`action.yml`) and PyPI Trusted Publishing workflow.
