"""Command-line interface for remmap-api-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .baseline import (
    filter_baseline,
    filter_ignores,
    git_changed_files,
    load_baseline,
    load_ignore_file,
    write_baseline,
)
from .engine import audit_file, discover_spec_files
from .fixer import fix_file
from .loader import OpenAPILoadError
from .mcp_server import serve_stdio
from .report import format_html, format_json, format_markdown, format_sarif, format_text
from .rules import RULE_ORDER, RULES, Finding

SEVERITY_RANK = {"info": 1, "warning": 2, "error": 3}


def _should_fail(findings: list[Finding], fail_on: str) -> bool:
    if fail_on in ("none", "never"):
        return False
    threshold = SEVERITY_RANK.get(fail_on, 3)
    return any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings)


def _cmd_list_rules(fmt: str) -> int:
    if fmt == "json":
        print(json.dumps([RULES[rid].to_dict() for rid in RULE_ORDER], indent=2))
        return 0
    for rid in RULE_ORDER:
        r = RULES[rid]
        print(f"{r.id}  {r.severity.upper():7s}  {r.category:15s}  {r.owasp:48s}  {r.title}")
    return 0


def _cmd_fix(spec_files: list[Path], args: argparse.Namespace) -> int:
    fix_out = Path(args.fix_out) if args.fix_out else None
    if fix_out is not None and len(spec_files) > 1 and not fix_out.is_dir():
        if fix_out.exists() and fix_out.is_file():
            print("error: --fix-out must be a directory when fixing multiple files", file=sys.stderr)
            return 2
        fix_out.mkdir(parents=True, exist_ok=True)

    all_diffs: list[str] = []
    for sf in spec_files:
        try:
            fres = fix_file(sf, input_format=args.input_format)
        except OpenAPILoadError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if fix_out is not None:
            dest = (fix_out / sf.name) if fix_out.is_dir() else fix_out
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(fres.patched_text, encoding="utf-8")
        if fres.diff:
            all_diffs.append(fres.diff)

    rendered = "".join(all_diffs)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    elif rendered:
        sys.stdout.write(rendered)
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    raw_paths = [Path(p) for p in args.paths]
    try:
        spec_files = discover_spec_files(raw_paths)
    except OpenAPILoadError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.changed_since:
        try:
            changed = git_changed_files(args.changed_since)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        spec_files = [p for p in spec_files if p.resolve() in changed]

    if args.fix or args.fix_out:
        return _cmd_fix(spec_files, args)

    only_rules = {r.strip().upper() for r in (args.only_rules or "").split(",") if r.strip()}
    skip_rules = {r.strip().upper() for r in (args.skip_rules or "").split(",") if r.strip()}

    all_findings: list[Finding] = []
    file_meta: list[dict[str, Any]] = []

    for sf in spec_files:
        try:
            res = audit_file(
                sf,
                input_format=args.input_format,
                allow_parent_refs=bool(args.allow_parent_refs),
            )
        except OpenAPILoadError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        filtered = res.findings
        if only_rules:
            filtered = [f for f in filtered if f.rule_id in only_rules]
        if skip_rules:
            filtered = [f for f in filtered if f.rule_id not in skip_rules]
        all_findings.extend(filtered)
        file_meta.append(
            {
                "path": str(sf),
                "format": res.fmt,
                "openapi_version": res.openapi_version,
                "title": res.title,
                "operations": res.operation_count,
                "findings": len(filtered),
            }
        )

    ignore_suppressed = 0
    if args.ignore_file:
        try:
            ignores = load_ignore_file(Path(args.ignore_file))
            all_findings, ignore_suppressed = filter_ignores(all_findings, ignores)
        except (OSError, ValueError) as exc:
            print(f"error: failed to load ignore file: {exc}", file=sys.stderr)
            return 2

    if args.write_baseline:
        write_baseline(Path(args.write_baseline), all_findings)

    baseline_suppressed = 0
    if args.baseline:
        try:
            fps = load_baseline(Path(args.baseline))
            all_findings, baseline_suppressed = filter_baseline(all_findings, fps)
        except (OSError, ValueError) as exc:
            print(f"error: failed to load baseline: {exc}", file=sys.stderr)
            return 2

    fmt = args.format
    if fmt == "json":
        rendered = format_json(
            all_findings,
            files=file_meta,
            baseline_suppressed=baseline_suppressed,
            ignore_suppressed=ignore_suppressed,
        )
    elif fmt == "markdown":
        rendered = format_markdown(
            all_findings,
            files=file_meta,
            baseline_suppressed=baseline_suppressed,
            ignore_suppressed=ignore_suppressed,
        )
    elif fmt == "html":
        rendered = format_html(
            all_findings,
            files=file_meta,
            baseline_suppressed=baseline_suppressed,
            ignore_suppressed=ignore_suppressed,
        )
    elif fmt == "sarif":
        rendered = format_sarif(all_findings)
    else:
        rendered = format_text(
            all_findings,
            files=file_meta,
            baseline_suppressed=baseline_suppressed,
            ignore_suppressed=ignore_suppressed,
        )

    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    return 1 if _should_fail(all_findings, args.fail_on) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap-api-audit",
        description="Offline OpenAPI 3.0-3.2 & Swagger 2.0 OWASP API Top 10 & AI Agent Usability auditor.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--mcp", action="store_true", help="Run the offline stdio MCP server")

    sub = parser.add_subparsers(dest="command")

    p_audit = sub.add_parser("audit", help="Audit one or more OpenAPI/Swagger JSON/YAML files or directories")
    p_audit.add_argument("paths", nargs="+", help="OpenAPI/Swagger file(s) or directory(ies) to audit")
    p_audit.add_argument(
        "--format",
        choices=["text", "json", "markdown", "html", "sarif"],
        default="text",
        help="Output report format (default: text)",
    )
    p_audit.add_argument(
        "--input-format",
        choices=["auto", "json", "yaml"],
        default="auto",
        help="Force spec input format (default: auto)",
    )
    p_audit.add_argument("--output", "-o", help="Write report (or diff with --fix) to file instead of stdout")
    p_audit.add_argument(
        "--fail-on",
        choices=["error", "warning", "info", "none", "never"],
        default="error",
        help="Minimum severity that causes a non-zero exit code (default: error)",
    )
    p_audit.add_argument("--baseline", help="Suppress findings present in baseline JSON file")
    p_audit.add_argument("--write-baseline", help="Write current findings to a baseline JSON file")
    p_audit.add_argument("--ignore-file", help="Path to ignore rules file (text or JSON)")
    p_audit.add_argument("--changed-since", help="Only audit OpenAPI files changed since git ref")
    p_audit.add_argument("--only-rules", help="Comma-separated rule IDs to include")
    p_audit.add_argument("--skip-rules", help="Comma-separated rule IDs to exclude")
    p_audit.add_argument(
        "--allow-parent-refs",
        action="store_true",
        help="Allow relative local file $refs that traverse above the spec root directory",
    )
    p_audit.add_argument(
        "--fix",
        action="store_true",
        help="Apply safe deterministic fixes (https:// upgrade, 429 stubs, missing operationIds, CORS wildcards) and print unified diff",
    )
    p_audit.add_argument(
        "--fix-out",
        help="Write patched spec file (or directory for multi-file runs) after applying safe deterministic fixes",
    )

    p_rules = sub.add_parser("list-rules", help="List all audit rules")
    p_rules.add_argument("--format", choices=["text", "json"], default="text")

    sub.add_parser("mcp", help="Run the offline stdio MCP server")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.mcp or args.command == "mcp":
        return serve_stdio()
    if args.command == "list-rules":
        return _cmd_list_rules(args.format)
    if args.command == "audit":
        return _cmd_audit(args)
    parser.print_help()
    return 0
