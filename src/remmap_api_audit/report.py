"""Text, JSON, Markdown, standalone HTML, and SARIF 2.1.0 report formatters."""

from __future__ import annotations

import html
import json
from typing import Any

from . import __version__
from .rules import RULES, Finding

TOOL = "remmap-api-audit"
SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}


def summarize(findings: list[Finding]) -> dict[str, int]:
    counts = {"total": len(findings), "error": 0, "warning": 0, "info": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1
    return counts


def format_text(
    findings: list[Finding],
    *,
    files: list[dict[str, Any]] | None = None,
    baseline_suppressed: int = 0,
    ignore_suppressed: int = 0,
) -> str:
    c = summarize(findings)
    header = (
        f"{TOOL} {__version__}: files={len(files or [])}, findings={c['total']}, "
        f"error={c['error']}, warning={c['warning']}, info={c['info']}"
    )
    if baseline_suppressed:
        header += f", baseline_suppressed={baseline_suppressed}"
    if ignore_suppressed:
        header += f", ignore_suppressed={ignore_suppressed}"
    lines = [header]
    for fmeta in files or []:
        lines.append(
            f"  {fmeta['path']}: openapi={fmeta['openapi_version']} ({fmeta['format']}), "
            f"operations={fmeta['operations']}, findings={fmeta['findings']}"
        )
    for f in findings:
        lines.append(f"{f.target}:{f.line}: {f.severity.upper():7s} {f.rule_id} [{f.owasp}] {f.message}")
    if not findings:
        lines.append("  No findings.")
    return "\n".join(lines) + "\n"


def format_json(
    findings: list[Finding],
    *,
    files: list[dict[str, Any]] | None = None,
    baseline_suppressed: int = 0,
    ignore_suppressed: int = 0,
) -> str:
    payload: dict[str, Any] = {
        "tool": TOOL,
        "version": __version__,
        "summary": summarize(findings),
        "files": files or [],
        "findings": [f.to_dict() for f in findings],
    }
    if baseline_suppressed:
        payload["baseline_suppressed"] = baseline_suppressed
    if ignore_suppressed:
        payload["ignore_suppressed"] = ignore_suppressed
    return json.dumps(payload, indent=2) + "\n"


def format_markdown(
    findings: list[Finding],
    *,
    files: list[dict[str, Any]] | None = None,
    baseline_suppressed: int = 0,
    ignore_suppressed: int = 0,
) -> str:
    c = summarize(findings)
    lines = [
        f"# {TOOL} Report (v{__version__})",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Files audited | {len(files or [])} |",
        f"| Total findings | {c['total']} |",
        f"| Errors | {c['error']} |",
        f"| Warnings | {c['warning']} |",
        f"| Info | {c['info']} |",
    ]
    if baseline_suppressed:
        lines.append(f"| Baseline suppressed | {baseline_suppressed} |")
    if ignore_suppressed:
        lines.append(f"| Ignore suppressed | {ignore_suppressed} |")

    if files:
        lines.extend(["", "## Audited Specifications", "", "| File | OpenAPI | Format | Operations | Findings |", "| --- | --- | --- | ---: | ---: |"])
        for fm in files:
            lines.append(
                f"| `{fm['path']}` | {fm['openapi_version']} | {fm['format']} | {fm['operations']} | {fm['findings']} |"
            )

    lines.extend(["", "## Findings", ""])
    if not findings:
        lines.append("No findings.")
    else:
        lines.extend(
            [
                "| Severity | Rule | Location | Category / OWASP | Message |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for f in findings:
            msg = f.message.replace("|", "\\|").replace("\n", " ")
            loc = f"`{f.target}:{f.line}`"
            lines.append(f"| **{f.severity.upper()}** | `{f.rule_id}` | {loc} | {f.owasp} | {msg} |")
    return "\n".join(lines) + "\n"


def format_html(
    findings: list[Finding],
    *,
    files: list[dict[str, Any]] | None = None,
    baseline_suppressed: int = 0,
    ignore_suppressed: int = 0,
) -> str:
    c = summarize(findings)
    file_rows = []
    for fm in files or []:
        file_rows.append(
            "<tr>"
            f"<td><code>{html.escape(str(fm['path']))}</code></td>"
            f"<td>{html.escape(str(fm['openapi_version']))}</td>"
            f"<td>{html.escape(str(fm['format']))}</td>"
            f"<td>{int(fm['operations'])}</td>"
            f"<td>{int(fm['findings'])}</td>"
            "</tr>"
        )

    finding_rows = []
    for f in findings:
        sev = html.escape(f.severity)
        finding_rows.append(
            f"<tr data-severity=\"{sev}\">"
            f"<td><span class=\"badge badge-{sev}\">{sev.upper()}</span></td>"
            f"<td><code>{html.escape(f.rule_id)}</code></td>"
            f"<td><code>{html.escape(f.target)}:{f.line}</code><div class=\"ptr\">{html.escape(f.pointer)}</div></td>"
            f"<td>{html.escape(f.owasp)}<div class=\"cwe\">{html.escape(f.cwe)}</div></td>"
            f"<td><strong>{html.escape(f.title)}</strong><div>{html.escape(f.message)}</div>"
            f"<div class=\"rem\">Remediation: {html.escape(f.remediation)}</div></td>"
            "</tr>"
        )

    suppressed_note = ""
    if baseline_suppressed or ignore_suppressed:
        suppressed_note = (
            f"<p class=\"meta\">Suppressed: baseline={baseline_suppressed}, ignore={ignore_suppressed}</p>"
        )

    findings_table = (
        "<p class=\"empty\">No findings detected.</p>"
        if not finding_rows
        else (
            "<table><thead><tr>"
            "<th>Severity</th><th>Rule</th><th>Location</th><th>OWASP / CWE</th><th>Details &amp; Remediation</th>"
            "</tr></thead><tbody>"
            + "".join(finding_rows)
            + "</tbody></table>"
        )
    )

    files_section = (
        ""
        if not file_rows
        else (
            "<h2>Audited Specifications</h2>"
            "<table><thead><tr><th>File</th><th>OpenAPI</th><th>Format</th><th>Operations</th><th>Findings</th></tr></thead>"
            f"<tbody>{''.join(file_rows)}</tbody></table>"
        )
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{TOOL} Report (v{html.escape(__version__)})</title>
<style>
  :root {{ --bg: #0f172a; --card: #1e293b; --text: #e2e8f0; --muted: #94a3b8; --border: #334155; --err: #ef4444; --warn: #f59e0b; --info: #38bdf8; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 2rem; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  h1, h2 {{ margin-top: 0; }}
  .meta {{ color: var(--muted); font-size: 0.9rem; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 1rem; margin: 1.5rem 0; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 1rem; }}
  .card .label {{ color: var(--muted); font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.05em; }}
  .card .val {{ font-size: 1.8rem; font-weight: 700; margin-top: 0.25rem; }}
  .val-error {{ color: var(--err); }}
  .val-warning {{ color: var(--warn); }}
  .val-info {{ color: var(--info); }}
  table {{ width: 100%; border-collapse: collapse; background: var(--card); border-radius: 8px; overflow: hidden; margin-bottom: 2rem; }}
  th, td {{ text-align: left; padding: 0.75rem 0.9rem; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ background: #162032; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.85rem; }}
  .badge {{ display: inline-block; padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 700; }}
  .badge-error {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
  .badge-warning {{ background: rgba(245,158,11,0.2); color: #fcd34d; }}
  .badge-info {{ background: rgba(56,189,248,0.2); color: #7dd3fc; }}
  .ptr, .cwe, .rem {{ font-size: 0.82rem; color: var(--muted); margin-top: 0.25rem; }}
  .empty {{ padding: 1.5rem; background: var(--card); border: 1px solid var(--border); border-radius: 8px; color: #86efac; }}
</style>
</head>
<body>
  <h1>{TOOL} Report</h1>
  <p class="meta">Version {html.escape(__version__)} &middot; Offline OpenAPI 3.0&ndash;3.2 OWASP API Top 10 &amp; Agent Usability Audit</p>
  {suppressed_note}
  <div class="cards">
    <div class="card"><div class="label">Files</div><div class="val">{len(files or [])}</div></div>
    <div class="card"><div class="label">Total Findings</div><div class="val">{c['total']}</div></div>
    <div class="card"><div class="label">Errors</div><div class="val val-error">{c['error']}</div></div>
    <div class="card"><div class="label">Warnings</div><div class="val val-warning">{c['warning']}</div></div>
    <div class="card"><div class="label">Info</div><div class="val val-info">{c['info']}</div></div>
  </div>
  {files_section}
  <h2>Findings</h2>
  {findings_table}
</body>
</html>
"""


def format_sarif(findings: list[Finding]) -> str:
    used = sorted({f.rule_id for f in findings})
    sarif_rules: list[dict[str, Any]] = []
    for rid in used:
        rule = RULES.get(rid)
        if not rule:
            continue
        sarif_rules.append(
            {
                "id": rule.id,
                "name": rule.id,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": rule.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(rule.severity, "warning")},
                "properties": {
                    "category": rule.category,
                    "owasp": rule.owasp,
                    "cwe": rule.cwe,
                    "tags": ["security", "openapi", rule.category, rule.cwe],
                },
            }
        )

    results: list[dict[str, Any]] = []
    for f in findings:
        uri = f.target.replace("\\", "/")
        start_line = f.line if f.line and f.line >= 1 else 1
        entry: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": start_line},
                    }
                }
            ],
            "properties": {
                "pointer": f.pointer,
                "owasp": f.owasp,
                "cwe": f.cwe,
            },
        }
        fix_desc = f.fix_snippet or f.remediation
        if fix_desc:
            entry["fixes"] = [
                {
                    "description": {"text": fix_desc},
                    "artifactChanges": [
                        {
                            "artifactLocation": {"uri": uri},
                            "replacements": [
                                {
                                    "deletedRegion": {
                                        "startLine": start_line,
                                        "startColumn": 1,
                                        "endLine": start_line,
                                        "endColumn": 1,
                                    }
                                }
                            ],
                        }
                    ],
                }
            ]
        results.append(entry)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL,
                        "version": __version__,
                        "informationUri": "https://github.com/remmapai/remmap-api-audit",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"
