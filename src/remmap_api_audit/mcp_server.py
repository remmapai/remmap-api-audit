"""Offline stdio MCP server (JSON-RPC 2.0) for remmap-api-audit."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .engine import audit_file, audit_text
from .fixer import apply_fixes
from .report import summarize
from .rules import RULE_ORDER, RULES

TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_openapi_spec",
        "description": (
            "Audit an OpenAPI 3.0-3.2 or Swagger 2.0 specification (JSON or YAML text) offline for OWASP API Security "
            "Top 10 (2023) issues and AI agent usability gaps."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "spec": {"type": "string", "description": "Raw OpenAPI/Swagger JSON or YAML document text"},
                "format": {"type": "string", "enum": ["auto", "json", "yaml"], "default": "auto"},
            },
            "required": ["spec"],
        },
    },
    {
        "name": "audit_openapi_file",
        "description": "Audit a local OpenAPI 3.0-3.2 or Swagger 2.0 JSON or YAML file by path, offline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to a local OpenAPI/Swagger JSON/YAML file"},
                "format": {"type": "string", "enum": ["auto", "json", "yaml"], "default": "auto"},
                "allow_parent_refs": {"type": "boolean", "default": False},
            },
            "required": ["path"],
        },
    },
    {
        "name": "fix_openapi_spec",
        "description": (
            "Apply safe deterministic fixes (https:// upgrade, 429 response stubs, missing operationIds, CORS wildcard "
            "tightening) to an OpenAPI/Swagger spec and return the unified diff and patched text."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "spec": {"type": "string", "description": "Raw OpenAPI/Swagger JSON or YAML document text"},
                "format": {"type": "string", "enum": ["auto", "json", "yaml"], "default": "auto"},
            },
            "required": ["spec"],
        },
    },
    {
        "name": "list_rules",
        "description": "List all remmap-api-audit OWASP API Top 10 and AI agent usability rules.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    fmt = str(args.get("format") or "auto")
    if name == "audit_openapi_spec":
        res = audit_text(str(args.get("spec", "")), target="<spec>", input_format=fmt)
        return {
            "openapi_version": res.openapi_version,
            "format": res.fmt,
            "title": res.title,
            "operations": res.operation_count,
            "summary": summarize(res.findings),
            "findings": [f.to_dict() for f in res.findings],
        }
    if name == "audit_openapi_file":
        p = Path(str(args.get("path", "")))
        if not p.is_file():
            raise ValueError(f"file not found: {p}")
        res = audit_file(p, input_format=fmt, allow_parent_refs=bool(args.get("allow_parent_refs", False)))
        return {
            "path": str(p),
            "openapi_version": res.openapi_version,
            "format": res.fmt,
            "title": res.title,
            "operations": res.operation_count,
            "summary": summarize(res.findings),
            "findings": [f.to_dict() for f in res.findings],
        }
    if name == "fix_openapi_spec":
        fres = apply_fixes(str(args.get("spec", "")), target="<spec>", input_format=fmt)
        return {
            "format": fres.fmt,
            "changes": fres.changes,
            "diff": fres.diff,
            "patched": fres.patched_text,
        }
    if name == "list_rules":
        return {"count": len(RULE_ORDER), "rules": [RULES[rid].to_dict() for rid in RULE_ORDER]}
    raise ValueError(f"unknown tool: {name}")


def handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") if isinstance(req.get("params"), dict) else {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "remmap-api-audit", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        tname = str(params.get("name", ""))
        targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            payload = _call_tool(tname, targs)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                    "isError": True,
                },
            }
    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    for line in sys.stdin:
        s = line.strip()
        if not s:
            continue
        try:
            req = json.loads(s)
        except json.JSONDecodeError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(req, dict):
            continue
        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


def main() -> int:
    return serve_stdio()
