"""Safe deterministic auto-fixer (--fix / --fix-out) for OpenAPI & Swagger specs."""

from __future__ import annotations

import copy
import difflib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .engine import HTTP_METHODS, _LOOPBACK_HTTP_RE
from .json_parser import parse_json_with_lines
from .loader import OpenAPILoadError, detect_format
from .yaml_parser import YAMLParseError, parse_yaml_with_lines

_SAFE_YAML_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_SAFE_YAML_STR_RE = re.compile(r"^[A-Za-z0-9_./:@+-][A-Za-z0-9 _./:@+-]*$")
_YAML_RESERVED = frozenset(
    {"true", "false", "yes", "no", "on", "off", "null", "none", "~"}
)


@dataclass
class FixResult:
    target: str
    fmt: str
    original_text: str
    patched_text: str
    diff: str
    changes: list[str] = field(default_factory=list)


def _yaml_quote_scalar(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    s = str(val)
    if not s:
        return '""'
    if s.lower() in _YAML_RESERVED:
        return json.dumps(s)
    # Quote numbers or strings with special YAML chars / leading/trailing whitespace
    if s[0].isspace() or s[-1].isspace():
        return json.dumps(s)
    try:
        float(s)
        return json.dumps(s)
    except ValueError:
        pass
    if "\n" in s or not _SAFE_YAML_STR_RE.match(s) or ": " in s or s.endswith(":"):
        return json.dumps(s)
    return s


def _yaml_key(key: str) -> str:
    s = str(key)
    if not s or s.lower() in _YAML_RESERVED or not _SAFE_YAML_KEY_RE.match(s):
        return json.dumps(s)
    return s


def dump_yaml(data: Any, indent: int = 0) -> str:
    """Deterministic zero-dependency YAML serializer for OpenAPI documents."""
    pad = " " * indent
    if isinstance(data, dict):
        if not data:
            return "{}"
        lines: list[str] = []
        for k, v in data.items():
            k_str = _yaml_key(str(k))
            if isinstance(v, dict):
                if not v:
                    lines.append(f"{pad}{k_str}: {{}}")
                else:
                    lines.append(f"{pad}{k_str}:")
                    lines.append(dump_yaml(v, indent + 2))
            elif isinstance(v, list):
                if not v:
                    lines.append(f"{pad}{k_str}: []")
                else:
                    lines.append(f"{pad}{k_str}:")
                    lines.append(dump_yaml(v, indent + 2))
            else:
                lines.append(f"{pad}{k_str}: {_yaml_quote_scalar(v)}")
        return "\n".join(lines)
    if isinstance(data, list):
        if not data:
            return "[]"
        lines = []
        for item in data:
            if isinstance(item, dict):
                if not item:
                    lines.append(f"{pad}- {{}}")
                else:
                    nested = dump_yaml(item, indent + 2).splitlines()
                    first = nested[0].lstrip()
                    lines.append(f"{pad}- {first}")
                    lines.extend(nested[1:])
            elif isinstance(item, list):
                if not item:
                    lines.append(f"{pad}- []")
                else:
                    lines.append(f"{pad}-")
                    lines.append(dump_yaml(item, indent + 2))
            else:
                lines.append(f"{pad}- {_yaml_quote_scalar(item)}")
        return "\n".join(lines)
    return f"{pad}{_yaml_quote_scalar(data)}"


def _upgrade_http_url(url: str) -> str | None:
    s = url.strip()
    if s.lower().startswith("http://") and not _LOOPBACK_HTTP_RE.match(s):
        return "https://" + s[len("http://") :]
    return None


def _fix_servers_list(servers: Any, label: str, changes: list[str]) -> None:
    if not isinstance(servers, list):
        return
    for idx, srv in enumerate(servers):
        if not isinstance(srv, dict):
            continue
        url = srv.get("url")
        if isinstance(url, str):
            upgraded = _upgrade_http_url(url)
            if upgraded is not None:
                srv["url"] = upgraded
                changes.append(f"Upgraded {label}servers[{idx}].url from http:// to https:// ({upgraded})")


def _make_operation_id(method: str, path_str: str, used: set[str]) -> str:
    tokens = [t for t in re.split(r"[^a-zA-Z0-9]+", path_str) if t]
    base = f"{method.lower()}_{'_'.join(tokens)}" if tokens else f"{method.lower()}_root"
    candidate = base
    suffix = 2
    while candidate in used:
        candidate = f"{base}_{suffix}"
        suffix += 1
    used.add(candidate)
    return candidate


def _tighten_cors_headers(headers: Any, op_label: str, changes: list[str]) -> None:
    if not isinstance(headers, dict):
        return
    for h_name, h_obj in headers.items():
        if h_name.lower() != "access-control-allow-origin" or not isinstance(h_obj, dict):
            continue
        if h_obj.get("example") == "*":
            h_obj["example"] = "https://app.example.com"
            changes.append(f"Tightened CORS wildcard on {op_label} header '{h_name}.example'")
        schema = h_obj.get("schema")
        if isinstance(schema, dict):
            for field_name in ("default", "example", "const"):
                if schema.get(field_name) == "*":
                    schema[field_name] = "https://app.example.com"
                    changes.append(f"Tightened CORS wildcard on {op_label} header '{h_name}.schema.{field_name}'")
            enum_vals = schema.get("enum")
            if isinstance(enum_vals, list) and "*" in enum_vals:
                schema["enum"] = ["https://app.example.com" if v == "*" else v for v in enum_vals]
                changes.append(f"Tightened CORS wildcard in {op_label} header '{h_name}.schema.enum'")


def _collect_existing_op_ids(data: dict[str, Any]) -> set[str]:
    used: set[str] = set()

    def _scan_item(item: Any) -> None:
        if not isinstance(item, dict):
            return
        for m in HTTP_METHODS:
            op = item.get(m)
            if isinstance(op, dict):
                oid = op.get("operationId")
                if isinstance(oid, str) and oid.strip():
                    used.add(oid.strip())
                cbs = op.get("callbacks")
                if isinstance(cbs, dict):
                    for cb_obj in cbs.values():
                        if isinstance(cb_obj, dict):
                            for cb_item in cb_obj.values():
                                _scan_item(cb_item)
        add_ops = item.get("additionalOperations")
        if isinstance(add_ops, dict):
            for op in add_ops.values():
                if isinstance(op, dict):
                    oid = op.get("operationId")
                    if isinstance(oid, str) and oid.strip():
                        used.add(oid.strip())

    for section in ("paths", "webhooks"):
        sec_obj = data.get(section)
        if isinstance(sec_obj, dict):
            for item in sec_obj.values():
                _scan_item(item)
    return used


def _fix_item(item: Any, path_str: str, used_op_ids: set[str], changes: list[str], is_callback: bool = False) -> None:
    if not isinstance(item, dict):
        return
    _fix_servers_list(item.get("servers"), f"{path_str} ", changes)

    ops_to_fix: list[tuple[str, dict[str, Any]]] = []
    for m in HTTP_METHODS:
        op = item.get(m)
        if isinstance(op, dict):
            ops_to_fix.append((m, op))
    add_ops = item.get("additionalOperations")
    if isinstance(add_ops, dict):
        for cm, op in add_ops.items():
            if isinstance(op, dict):
                ops_to_fix.append((str(cm).lower(), op))

    for method, op in ops_to_fix:
        op_label = f"{method.upper()} {path_str}"
        _fix_servers_list(op.get("servers"), f"{op_label} ", changes)

        # Missing operationId
        oid = op.get("operationId")
        if not isinstance(oid, str) or not oid.strip():
            new_id = _make_operation_id(method, path_str, used_op_ids)
            op["operationId"] = new_id
            changes.append(f"Added operationId '{new_id}' to {op_label}")

        # Responses: 429 stub + CORS wildcard tightening
        responses = op.get("responses")
        if not isinstance(responses, dict):
            responses = {}
            op["responses"] = responses

        has_429_or_rl = False
        for code, resp in responses.items():
            if str(code) == "429":
                has_429_or_rl = True
            if isinstance(resp, dict):
                headers = resp.get("headers")
                if isinstance(headers, dict):
                    for hname in headers:
                        hl = str(hname).lower()
                        if hl.startswith(("ratelimit", "x-ratelimit", "retry-after")):
                            has_429_or_rl = True
                    _tighten_cors_headers(headers, f"{op_label} ({code})", changes)

        if not has_429_or_rl:
            responses["429"] = {"description": "Too Many Requests"}
            changes.append(f"Added '429' Too Many Requests response stub to {op_label}")

        # Recurse into callbacks
        if not is_callback and isinstance(op.get("callbacks"), dict):
            for cb_name, cb_obj in op["callbacks"].items():
                if isinstance(cb_obj, dict):
                    for expr_url, cb_item in cb_obj.items():
                        _fix_item(cb_item, f"callback_{cb_name}", used_op_ids, changes, is_callback=True)


def apply_fixes(
    text: str,
    target: str = "<spec>",
    input_format: str = "auto",
) -> FixResult:
    """Apply safe deterministic security and usability fixes to an OpenAPI/Swagger spec."""
    fmt = detect_format(text, target) if input_format == "auto" else input_format
    try:
        if fmt == "json":
            raw, _ = parse_json_with_lines(text)
        elif fmt == "yaml":
            raw, _ = parse_yaml_with_lines(text)
        else:
            raise OpenAPILoadError(f"unsupported input format: {fmt}")
    except (json.JSONDecodeError, YAMLParseError) as exc:
        raise OpenAPILoadError(f"failed to parse {target} as {fmt}: {exc}") from exc

    if not isinstance(raw, dict):
        raise OpenAPILoadError(f"{target}: top-level OpenAPI document must be a mapping/object")

    data = copy.deepcopy(raw)
    changes: list[str] = []

    # 1. Top-level servers (OpenAPI 3.x) or schemes (Swagger 2.0)
    _fix_servers_list(data.get("servers"), "", changes)
    if data.get("swagger") == "2.0" and isinstance(data.get("schemes"), list):
        new_schemes: list[Any] = []
        upgraded_swg = False
        for sch in data["schemes"]:
            if isinstance(sch, str) and sch.lower() == "http":
                upgraded_swg = True
                if "https" not in new_schemes:
                    new_schemes.append("https")
            else:
                if sch not in new_schemes:
                    new_schemes.append(sch)
        if upgraded_swg:
            data["schemes"] = new_schemes
            changes.append("Upgraded Swagger 2.0 schemes from 'http' to 'https'")

    # 2. Top-level CORS vendor extensions
    for cors_key in ("x-cors", "x-amazon-apigateway-cors"):
        x_cors = data.get(cors_key)
        if isinstance(x_cors, dict):
            for field_name in ("allowOrigins", "origins", "allow_origins"):
                val = x_cors.get(field_name)
                if val == "*":
                    x_cors[field_name] = ["https://app.example.com"]
                    changes.append(f"Tightened wildcard CORS in '{cors_key}.{field_name}'")
                elif isinstance(val, list) and "*" in val:
                    x_cors[field_name] = ["https://app.example.com" if v == "*" else v for v in val]
                    changes.append(f"Tightened wildcard CORS in '{cors_key}.{field_name}'")

    # 3. OAuth2 / OIDC plain-HTTP URLs in securitySchemes / securityDefinitions
    components = data.get("components")
    if isinstance(components, dict) and isinstance(components.get("securitySchemes"), dict):
        for sname, scheme in components["securitySchemes"].items():
            if not isinstance(scheme, dict):
                continue
            stype = str(scheme.get("type") or "").lower()
            if stype == "oauth2" and isinstance(scheme.get("flows"), dict):
                for fname, fobj in scheme["flows"].items():
                    if not isinstance(fobj, dict):
                        continue
                    for ufield in ("authorizationUrl", "tokenUrl", "refreshUrl"):
                        uval = fobj.get(ufield)
                        if isinstance(uval, str):
                            upgraded = _upgrade_http_url(uval)
                            if upgraded is not None:
                                fobj[ufield] = upgraded
                                changes.append(
                                    f"Upgraded securitySchemes.{sname}.flows.{fname}.{ufield} to https://"
                                )
            elif stype == "openidconnect":
                oidc = scheme.get("openIdConnectUrl")
                if isinstance(oidc, str):
                    upgraded = _upgrade_http_url(oidc)
                    if upgraded is not None:
                        scheme["openIdConnectUrl"] = upgraded
                        changes.append(f"Upgraded securitySchemes.{sname}.openIdConnectUrl to https://")

    if isinstance(data.get("securityDefinitions"), dict):
        for sname, sdef in data["securityDefinitions"].items():
            if not isinstance(sdef, dict):
                continue
            for ufield in ("authorizationUrl", "tokenUrl"):
                uval = sdef.get(ufield)
                if isinstance(uval, str):
                    upgraded = _upgrade_http_url(uval)
                    if upgraded is not None:
                        sdef[ufield] = upgraded
                        changes.append(f"Upgraded securityDefinitions.{sname}.{ufield} to https://")

    # 4. Operations across paths & webhooks (and nested callbacks)
    used_op_ids = _collect_existing_op_ids(data)
    if isinstance(data.get("paths"), dict):
        for path_str, item in data["paths"].items():
            _fix_item(item, str(path_str), used_op_ids, changes)
    if isinstance(data.get("webhooks"), dict):
        for wh_name, item in data["webhooks"].items():
            _fix_item(item, f"webhook_{wh_name}", used_op_ids, changes)

    if not changes:
        return FixResult(
            target=target,
            fmt=fmt,
            original_text=text,
            patched_text=text,
            diff="",
            changes=[],
        )

    if fmt == "json":
        patched_text = json.dumps(data, indent=2) + "\n"
    else:
        patched_text = dump_yaml(data) + "\n"

    diff_lines = list(
        difflib.unified_diff(
            text.splitlines(),
            patched_text.splitlines(),
            fromfile=f"a/{target}",
            tofile=f"b/{target}",
            lineterm="",
        )
    )
    diff_text = ("\n".join(diff_lines) + "\n") if diff_lines else ""

    return FixResult(
        target=target,
        fmt=fmt,
        original_text=text,
        patched_text=patched_text,
        diff=diff_text,
        changes=changes,
    )


def fix_file(path: Path, input_format: str = "auto") -> FixResult:
    text = path.read_text(encoding="utf-8")
    return apply_fixes(text, target=str(path), input_format=input_format)
