"""Core OpenAPI 3.0-3.2 & Swagger 2.0 auditing engine implementing API001-API035."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .loader import LoadedSpec, OpenAPILoadError, is_openapi_text, join_pointer, load_spec_file, load_spec_text
from .rules import RULES, Finding

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace", "query")
MUTATING_METHODS = frozenset({"post", "put", "patch", "delete"})

_SENSITIVE_RESPONSE_NAMES = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "password_hash",
        "passwordhash",
        "hashed_password",
        "secret",
        "client_secret",
        "clientsecret",
        "private_key",
        "privatekey",
        "signing_key",
        "ssn",
        "social_security",
        "social_security_number",
        "credit_card",
        "creditcard",
        "card_number",
        "cardnumber",
        "cvv",
        "cvc",
        "api_key",
        "apikey",
        "access_token",
        "accesstoken",
        "refresh_token",
        "refreshtoken",
        "session_token",
        "auth_token",
        "id_token",
        "token",
        "salt",
        "pin",
        "bank_account",
        "routing_number",
    }
)

_PRIVILEGED_WRITE_NAMES = frozenset(
    {
        "role",
        "roles",
        "is_admin",
        "isadmin",
        "admin",
        "is_superuser",
        "superuser",
        "permissions",
        "privilege",
        "privileges",
        "account_balance",
        "balance",
        "verified",
        "is_verified",
        "email_verified",
        "subscription_tier",
        "plan",
        "owner_id",
        "ownerid",
        "tenant_id",
        "tenantid",
        "org_role",
    }
)

_SSRF_PARAM_NAMES = frozenset(
    {
        "url",
        "uri",
        "callback",
        "callback_url",
        "callbackurl",
        "webhook",
        "webhook_url",
        "webhookurl",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "redirecturl",
        "return_url",
        "returnurl",
        "next_url",
        "nexturl",
        "endpoint",
        "target_url",
        "targeturl",
        "fetch_url",
        "fetchurl",
        "proxy_url",
        "proxyurl",
        "image_url",
        "avatar_url",
        "source_url",
        "dest_url",
        "destination_url",
        "link",
    }
)

_PAGINATION_PARAM_NAMES = frozenset(
    {
        "limit",
        "page",
        "page_size",
        "pagesize",
        "per_page",
        "perpage",
        "cursor",
        "offset",
        "after",
        "before",
        "pagetoken",
        "page_token",
        "max_results",
        "maxresults",
        "top",
        "skip",
        "size",
    }
)

_BROAD_OAUTH_SCOPES = frozenset(
    {
        "*",
        "all",
        "admin",
        "root",
        "superuser",
        "full",
        "full_access",
        "full-access",
        "write:*",
        "read:*",
        "manage:*",
        "global",
    }
)

_FIXED_LENGTH_STRING_FORMATS = frozenset(
    {
        "uuid",
        "date",
        "date-time",
        "time",
        "duration",
        "ipv4",
        "ipv6",
        "byte",
        "int32",
        "int64",
    }
)

_VERSION_SEGMENT_RE = re.compile(r"(?:^|/)v[0-9]+(?:\.[0-9]+)?(?:/|$)", re.IGNORECASE)
_LOOPBACK_HTTP_RE = re.compile(r"^http://(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]+)?(?:/|$)", re.IGNORECASE)
_MIGRATION_HINT_RE = re.compile(r"\b(?:sunset|migrat|replac|use\s+/|removed|deprecated\s+in\s+favor|v[0-9]+)\b", re.IGNORECASE)

_ADMIN_PATH_RE = re.compile(
    r"(?:^|/)(?:admin|admins|internal|superuser|superadmin|manage|management|system|staff|roles|permissions|audit[-_]?logs?|bulk|batch|impersonate|org[-_]?settings?)(?:/|$)",
    re.IGNORECASE,
)
_PRIVILEGED_SCOPE_RE = re.compile(
    r"(?:^|[:._/-])(?:admin|write|delete|manage|super|root|staff|internal|owner|operator|security|config|purge|bulk|edit|modify|update|create|all|\*)(?:$|[:._/-])",
    re.IGNORECASE,
)
_PRIVILEGED_OPID_KEYWORDS = ("bulk", "batch", "admin", "purge", "impersonate")


@dataclass
class AuditResult:
    target: str
    fmt: str
    openapi_version: str
    title: str
    operation_count: int
    findings: list[Finding] = field(default_factory=list)


def _norm_name(name: str) -> str:
    return re.sub(r"[-\s]+", "_", name.strip().lower())


def _schema_types(schema: dict[str, Any]) -> set[str]:
    t = schema.get("type")
    if isinstance(t, str):
        return {t}
    if isinstance(t, list):
        return {str(x) for x in t if isinstance(x, str)}
    if "properties" in schema:
        return {"object"}
    if "items" in schema:
        return {"array"}
    return set()


def _make_finding(
    spec: LoadedSpec,
    rule_id: str,
    pointer: str,
    message: str,
    *,
    severity_override: str | None = None,
    fix_snippet: str = "",
) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=severity_override or rule.severity,
        title=rule.title,
        message=message,
        target=spec.target,
        line=spec.line_for(pointer),
        pointer=pointer or "/",
        owasp=rule.owasp,
        cwe=rule.cwe,
        remediation=rule.remediation,
        fix_snippet=fix_snippet,
    )


def _schema_depth(spec: LoadedSpec, schema: Any, seen: frozenset[str] = frozenset(), depth: int = 0) -> int:
    if not isinstance(schema, dict) or depth > 20:
        return depth
    ref = schema.get("$ref")
    if isinstance(ref, str):
        if ref in seen:
            return depth
        seen = seen | {ref}
        resolved = spec.deref({"$ref": ref})
        if isinstance(resolved, dict):
            schema = resolved
    max_d = depth
    props = schema.get("properties")
    if isinstance(props, dict):
        for child in props.values():
            max_d = max(max_d, _schema_depth(spec, child, seen, depth + 1))
    items = schema.get("items")
    if isinstance(items, dict):
        max_d = max(max_d, _schema_depth(spec, items, seen, depth + 1))
    for comb in ("allOf", "oneOf", "anyOf"):
        arr = schema.get(comb)
        if isinstance(arr, list):
            for sub in arr:
                max_d = max(max_d, _schema_depth(spec, sub, seen, depth))
    return max_d


def _has_example(media_obj: dict[str, Any], schema_obj: dict[str, Any] | None) -> bool:
    if "example" in media_obj or "examples" in media_obj:
        return True
    if isinstance(schema_obj, dict):
        if "example" in schema_obj or "examples" in schema_obj:
            return True
        props = schema_obj.get("properties")
        if isinstance(props, dict):
            for prop in props.values():
                if isinstance(prop, dict) and ("example" in prop or "examples" in prop):
                    return True
    return False


def _is_array_schema(spec: LoadedSpec, schema: Any, seen: frozenset[str] = frozenset()) -> bool:
    if not isinstance(schema, dict):
        return False
    ref = schema.get("$ref")
    if isinstance(ref, str):
        if ref in seen:
            return False
        resolved = spec.deref({"$ref": ref})
        if isinstance(resolved, dict):
            return _is_array_schema(spec, resolved, seen | {ref})
    if "array" in _schema_types(schema):
        return True
    # Also check common paginated wrapper or direct items
    if "items" in schema and isinstance(schema.get("items"), dict):
        return True
    return False


def _collect_item_operations(
    spec: LoadedSpec,
    item: dict[str, Any],
    path_str: str,
    item_ptr: str,
    kind: str,
    out: list[tuple[str, str, dict[str, Any], str, list[Any], list[Any], str]],
) -> None:
    path_params = item.get("parameters") if isinstance(item.get("parameters"), list) else []
    path_servers = item.get("servers") if isinstance(item.get("servers"), list) else []

    def _add_op(method_name: str, raw_op: Any, op_ptr: str) -> None:
        op = spec.deref(raw_op)
        if not isinstance(op, dict) or "__cyclic_ref__" in op:
            return
        out.append((path_str, method_name, op, op_ptr, path_params, path_servers, kind))
        # Walk per-operation callbacks (OpenAPI 3.0-3.2)
        callbacks = op.get("callbacks")
        if isinstance(callbacks, dict) and kind != "callback":
            for cb_name, raw_cb in callbacks.items():
                cb_obj = spec.deref(raw_cb)
                if not isinstance(cb_obj, dict) or "__cyclic_ref__" in cb_obj:
                    continue
                cb_base_ptr = join_pointer(op_ptr, "callbacks", cb_name)
                for expr_url, raw_cb_item in cb_obj.items():
                    if str(expr_url).startswith("x-"):
                        continue
                    cb_item = spec.deref(raw_cb_item)
                    if not isinstance(cb_item, dict) or "__cyclic_ref__" in cb_item:
                        continue
                    cb_item_ptr = join_pointer(cb_base_ptr, expr_url)
                    cb_label = f"callback:{cb_name} ({expr_url})"
                    _collect_item_operations(spec, cb_item, cb_label, cb_item_ptr, "callback", out)

    for method in HTTP_METHODS:
        raw_op = item.get(method)
        if isinstance(raw_op, dict):
            _add_op(method, raw_op, join_pointer(item_ptr, method))
    # OpenAPI 3.2 additionalOperations
    add_ops = item.get("additionalOperations")
    if isinstance(add_ops, dict):
        for custom_method, raw_op in add_ops.items():
            if isinstance(raw_op, dict):
                _add_op(
                    str(custom_method).lower(),
                    raw_op,
                    join_pointer(item_ptr, "additionalOperations", custom_method),
                )


def _collect_operations(
    spec: LoadedSpec,
) -> list[tuple[str, str, dict[str, Any], str, list[Any], list[Any], str]]:
    """Return list of (path_str, method, operation_dict, op_pointer, path_level_params, path_level_servers, kind)."""
    out: list[tuple[str, str, dict[str, Any], str, list[Any], list[Any], str]] = []
    paths = spec.raw.get("paths")
    if isinstance(paths, dict):
        for path_str, raw_item in paths.items():
            if str(path_str).startswith("x-"):
                continue
            path_ptr = join_pointer("", "paths", path_str)
            item = spec.deref(raw_item)
            if not isinstance(item, dict) or "__cyclic_ref__" in item:
                continue
            _collect_item_operations(spec, item, path_str, path_ptr, "path", out)

    # OpenAPI 3.1 / 3.2 top-level webhooks
    webhooks = spec.raw.get("webhooks")
    if isinstance(webhooks, dict):
        for wh_name, raw_wh in webhooks.items():
            if str(wh_name).startswith("x-"):
                continue
            wh_ptr = join_pointer("", "webhooks", wh_name)
            wh_item = spec.deref(raw_wh)
            if not isinstance(wh_item, dict) or "__cyclic_ref__" in wh_item:
                continue
            _collect_item_operations(spec, wh_item, f"webhook:{wh_name}", wh_ptr, "webhook", out)

    return out


def _check_unresolved_refs(spec: LoadedSpec, findings: list[Finding]) -> None:
    """Walk the spec (and resolved local file targets) to report unresolved/blocked $refs via API033."""
    reported: set[tuple[str, str]] = set()
    visited_docs: set[tuple[str, str]] = set()

    def _walk(node: Any, pointer: str, current_doc: Any, current_dir: Path | None) -> None:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                target, t_doc, t_dir, err = spec.resolve_ref_detailed(
                    ref, current_doc=current_doc, current_dir=current_dir
                )
                if err is not None:
                    rk = (pointer, ref)
                    if rk not in reported:
                        reported.add(rk)
                        findings.append(
                            _make_finding(
                                spec,
                                "API033",
                                pointer,
                                f"Unresolved $ref '{ref}': {err}",
                                fix_snippet="Bundle referenced files locally inside the spec root directory or fix the broken $ref pointer.",
                            )
                        )
                elif t_doc is not current_doc and isinstance(target, (dict, list)):
                    doc_key = (str(t_dir or ""), ref)
                    if doc_key not in visited_docs:
                        visited_docs.add(doc_key)
                        _walk(target, pointer, t_doc, t_dir)
            for k, v in node.items():
                if k == "$ref":
                    continue
                _walk(v, join_pointer(pointer, k), current_doc, current_dir)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, join_pointer(pointer, idx), current_doc, current_dir)

    _walk(spec.raw, "", spec.raw, spec.base_dir)


def _check_servers_list(
    spec: LoadedSpec,
    servers: Any,
    base_ptr: str,
    context_label: str,
    findings: list[Finding],
) -> tuple[bool, bool]:
    """Audit a 'servers' list (top-level, path-item, or operation-level) for API003 & versioning."""
    has_plaintext = False
    has_versioned = False
    if not isinstance(servers, list):
        return has_plaintext, has_versioned
    prefix = f"{context_label}: " if context_label else ""
    for idx, srv in enumerate(servers):
        if not isinstance(srv, dict):
            continue
        url = str(srv.get("url") or "").strip()
        srv_ptr = join_pointer(base_ptr, "servers", idx, "url")
        if _VERSION_SEGMENT_RE.search(url):
            has_versioned = True
        if url.lower().startswith("http://"):
            has_plaintext = True
            sev = "warning" if _LOOPBACK_HTTP_RE.match(url) else "error"
            findings.append(
                _make_finding(
                    spec,
                    "API003",
                    srv_ptr,
                    f"{prefix}Server URL '{url}' uses plaintext http:// instead of https://",
                    severity_override=sev,
                    fix_snippet=f"url: {url.replace('http://', 'https://', 1)}",
                )
            )
        elif "{scheme}" in url.lower():
            variables = srv.get("variables") if isinstance(srv.get("variables"), dict) else {}
            scheme_var = variables.get("scheme") if isinstance(variables.get("scheme"), dict) else {}
            enum_v = scheme_var.get("enum") if isinstance(scheme_var.get("enum"), list) else []
            if scheme_var.get("default") == "http" or "http" in enum_v:
                has_plaintext = True
                findings.append(
                    _make_finding(
                        spec,
                        "API003",
                        srv_ptr,
                        f"{prefix}Server URL template '{url}' permits plaintext 'http' scheme",
                        fix_snippet="Restrict server scheme variable to 'https'.",
                    )
                )
    return has_plaintext, has_versioned
    for path_str, raw_item in paths.items():
        path_ptr = join_pointer("", "paths", path_str)
        item = spec.deref(raw_item)
        if not isinstance(item, dict):
            continue
        path_params = item.get("parameters") if isinstance(item.get("parameters"), list) else []
        for method in HTTP_METHODS:
            raw_op = item.get(method)
            if isinstance(raw_op, dict):
                out.append((path_str, method, raw_op, join_pointer(path_ptr, method), path_params))
        # OpenAPI 3.2 additionalOperations
        add_ops = item.get("additionalOperations")
        if isinstance(add_ops, dict):
            for custom_method, raw_op in add_ops.items():
                if isinstance(raw_op, dict):
                    out.append(
                        (
                            path_str,
                            str(custom_method).lower(),
                            raw_op,
                            join_pointer(path_ptr, "additionalOperations", custom_method),
                            path_params,
                        )
                    )
    return out


def _check_response_schema_sensitive(
    spec: LoadedSpec,
    schema: Any,
    pointer: str,
    op_label: str,
    findings: list[Finding],
    seen_refs: frozenset[str] = frozenset(),
    reported: set[tuple[str, str]] | None = None,
) -> None:
    if reported is None:
        reported = set()
    if not isinstance(schema, dict):
        return
    ref = schema.get("$ref")
    if isinstance(ref, str):
        if ref in seen_refs:
            return
        resolved = spec.deref({"$ref": ref})
        if isinstance(resolved, dict) and "__cyclic_ref__" not in resolved and resolved.get("$ref") != ref:
            _check_response_schema_sensitive(spec, resolved, pointer, op_label, findings, seen_refs | {ref}, reported)
            return

    props = schema.get("properties")
    if isinstance(props, dict):
        for prop_name, raw_prop in props.items():
            prop = spec.deref(raw_prop)
            if not isinstance(prop, dict):
                continue
            norm = _norm_name(prop_name)
            if norm in _SENSITIVE_RESPONSE_NAMES and not prop.get("writeOnly", False):
                key = (op_label, prop_name)
                if key not in reported:
                    reported.add(key)
                    prop_ptr = join_pointer(pointer, "properties", prop_name)
                    findings.append(
                        _make_finding(
                            spec,
                            "API010",
                            prop_ptr,
                            f"{op_label}: response schema exposes sensitive field '{prop_name}' without writeOnly: true",
                            fix_snippet=f"Remove '{prop_name}' from the response schema or mark it writeOnly: true.",
                        )
                    )
            _check_response_schema_sensitive(
                spec,
                raw_prop,
                join_pointer(pointer, "properties", prop_name),
                op_label,
                findings,
                seen_refs,
                reported,
            )

    items = schema.get("items")
    if isinstance(items, dict):
        _check_response_schema_sensitive(spec, items, join_pointer(pointer, "items"), op_label, findings, seen_refs, reported)

    for comb in ("allOf", "oneOf", "anyOf"):
        arr = schema.get(comb)
        if isinstance(arr, list):
            for idx, sub in enumerate(arr):
                _check_response_schema_sensitive(
                    spec, sub, join_pointer(pointer, comb, idx), op_label, findings, seen_refs, reported
                )


def _check_request_schema(
    spec: LoadedSpec,
    schema: Any,
    pointer: str,
    op_label: str,
    findings: list[Finding],
    *,
    seen_refs: frozenset[str] = frozenset(),
    reported_keys: set[tuple[str, str, str]] | None = None,
    missing_desc_collector: list[str] | None = None,
    is_property: bool = False,
) -> None:
    if reported_keys is None:
        reported_keys = set()
    if not isinstance(schema, dict):
        return
    ref = schema.get("$ref")
    if isinstance(ref, str):
        if ref in seen_refs:
            return
        resolved = spec.deref({"$ref": ref})
        if isinstance(resolved, dict) and "__cyclic_ref__" not in resolved and resolved.get("$ref") != ref:
            _check_request_schema(
                spec,
                resolved,
                pointer,
                op_label,
                findings,
                seen_refs=seen_refs | {ref},
                reported_keys=reported_keys,
                missing_desc_collector=missing_desc_collector,
            )
            return

    types = _schema_types(schema)
    props = schema.get("properties")

    # API012: mass assignment (object schema in requestBody missing additionalProperties: false)
    if ("object" in types or isinstance(props, dict)) and isinstance(props, dict) and props:
        if schema.get("additionalProperties") is not False:
            rk = ("API012", op_label, pointer)
            if rk not in reported_keys:
                reported_keys.add(rk)
                findings.append(
                    _make_finding(
                        spec,
                        "API012",
                        pointer,
                        f"{op_label}: request body object schema does not set additionalProperties: false",
                        fix_snippet="additionalProperties: false",
                    )
                )

    if isinstance(props, dict):
        for prop_name, raw_prop in props.items():
            prop = spec.deref(raw_prop)
            if not isinstance(prop, dict):
                continue
            prop_ptr = join_pointer(pointer, "properties", prop_name)
            norm = _norm_name(prop_name)
            is_read_only = bool(prop.get("readOnly", False))

            if missing_desc_collector is not None and not is_read_only:
                if not str(prop.get("description") or "").strip():
                    missing_desc_collector.append(prop_name)

            # API013: privileged writable field
            if norm in _PRIVILEGED_WRITE_NAMES and not is_read_only:
                rk = ("API013", op_label, prop_name)
                if rk not in reported_keys:
                    reported_keys.add(rk)
                    findings.append(
                        _make_finding(
                            spec,
                            "API013",
                            prop_ptr,
                            f"{op_label}: privileged field '{prop_name}' is writable in request body without readOnly: true",
                            fix_snippet=f"readOnly: true  # on '{prop_name}' or remove from write schema",
                        )
                    )

            if not is_read_only:
                _check_input_constraints(spec, prop, prop_name, prop_ptr, op_label, findings, reported_keys)

            _check_request_schema(
                spec,
                raw_prop,
                prop_ptr,
                op_label,
                findings,
                seen_refs=seen_refs,
                reported_keys=reported_keys,
                missing_desc_collector=None,  # check top-level request props for API029 to stay high-signal
                is_property=True,
            )

    if "array" in types:
        if not is_property and "maxItems" not in schema:
            rk = ("API015", op_label, pointer)
            if rk not in reported_keys:
                reported_keys.add(rk)
                findings.append(
                    _make_finding(
                        spec,
                        "API015",
                        pointer,
                        f"{op_label}: request array schema is missing 'maxItems'",
                        fix_snippet="maxItems: 100",
                    )
                )
        items = schema.get("items")
        if isinstance(items, dict):
            _check_request_schema(
                spec,
                items,
                join_pointer(pointer, "items"),
                op_label,
                findings,
                seen_refs=seen_refs,
                reported_keys=reported_keys,
                missing_desc_collector=None,
            )

    for comb in ("allOf", "oneOf", "anyOf"):
        arr = schema.get(comb)
        if isinstance(arr, list):
            for idx, sub in enumerate(arr):
                _check_request_schema(
                    spec,
                    sub,
                    join_pointer(pointer, comb, idx),
                    op_label,
                    findings,
                    seen_refs=seen_refs,
                    reported_keys=reported_keys,
                    missing_desc_collector=missing_desc_collector,
                )


def _check_input_constraints(
    spec: LoadedSpec,
    schema: dict[str, Any],
    name: str,
    pointer: str,
    op_label: str,
    findings: list[Finding],
    reported_keys: set[tuple[str, str, str]],
) -> None:
    types = _schema_types(schema)
    norm = _norm_name(name)
    fmt = str(schema.get("format") or "").lower()
    has_enum = isinstance(schema.get("enum"), list) and len(schema["enum"]) > 0
    has_const = "const" in schema
    has_pattern = isinstance(schema.get("pattern"), str) and bool(schema["pattern"].strip())

    # API017: SSRF-prone URL/callback input without pattern or enum allowlist
    if norm in _SSRF_PARAM_NAMES or (fmt in ("uri", "url", "iri") and ("url" in norm or "uri" in norm or "hook" in norm or "callback" in norm or "redirect" in norm or "endpoint" in norm)):
        if not has_pattern and not has_enum and not has_const:
            rk = ("API017", op_label, name)
            if rk not in reported_keys:
                reported_keys.add(rk)
                findings.append(
                    _make_finding(
                        spec,
                        "API017",
                        pointer,
                        f"{op_label}: SSRF-prone input '{name}' lacks a 'pattern' or 'enum' allowlist",
                        fix_snippet=f"pattern: '^https://allowed\\.example\\.com/'  # restrict '{name}'",
                    )
                )

    # API014: Unbounded string input
    if "string" in types:
        if "maxLength" not in schema and not has_enum and not has_const and fmt not in _FIXED_LENGTH_STRING_FORMATS:
            rk = ("API014", op_label, name)
            if rk not in reported_keys:
                reported_keys.add(rk)
                findings.append(
                    _make_finding(
                        spec,
                        "API014",
                        pointer,
                        f"{op_label}: string input '{name}' is missing 'maxLength'",
                        fix_snippet="maxLength: 256",
                    )
                )

    # API015: Unbounded array input
    if "array" in types:
        if "maxItems" not in schema:
            rk = ("API015", op_label, name)
            if rk not in reported_keys:
                reported_keys.add(rk)
                findings.append(
                    _make_finding(
                        spec,
                        "API015",
                        pointer,
                        f"{op_label}: array input '{name}' is missing 'maxItems'",
                        fix_snippet="maxItems: 100",
                    )
                )

    # API016: Unbounded numeric input
    if "integer" in types or "number" in types:
        if "maximum" not in schema and "exclusiveMaximum" not in schema and not has_enum and not has_const:
            rk = ("API016", op_label, name)
            if rk not in reported_keys:
                reported_keys.add(rk)
                findings.append(
                    _make_finding(
                        spec,
                        "API016",
                        pointer,
                        f"{op_label}: numeric input '{name}' is missing 'maximum'",
                        fix_snippet="maximum: 1000",
                    )
                )


def _check_cors_headers(
    spec: LoadedSpec,
    headers: Any,
    pointer: str,
    op_label: str,
    findings: list[Finding],
) -> None:
    if not isinstance(headers, dict):
        return
    for h_name, raw_h in headers.items():
        if h_name.lower() != "access-control-allow-origin":
            continue
        h_obj = spec.deref(raw_h)
        if not isinstance(h_obj, dict):
            continue
        h_ptr = join_pointer(pointer, h_name)
        schema = spec.deref(h_obj.get("schema")) if isinstance(h_obj.get("schema"), dict) else {}
        vals = [
            h_obj.get("example"),
            schema.get("default") if isinstance(schema, dict) else None,
            schema.get("example") if isinstance(schema, dict) else None,
            schema.get("const") if isinstance(schema, dict) else None,
        ]
        enum_vals = schema.get("enum") if isinstance(schema, dict) and isinstance(schema.get("enum"), list) else []
        if any(v == "*" for v in vals) or "*" in enum_vals:
            findings.append(
                _make_finding(
                    spec,
                    "API022",
                    h_ptr,
                    f"{op_label}: response header 'Access-Control-Allow-Origin' allows wildcard '*'",
                    fix_snippet="Restrict Access-Control-Allow-Origin to explicit trusted origins.",
                )
            )


def _audit_spec(spec: LoadedSpec) -> AuditResult:
    findings: list[Finding] = []
    raw = spec.raw

    info = raw.get("info") if isinstance(raw.get("info"), dict) else {}
    title = str(info.get("title") or "Untitled API")

    # --- Unresolved / Blocked $ref check (API033) ---
    _check_unresolved_refs(spec, findings)

    # --- Operations (collected early so path/op servers also inform API003 & API005) ---
    operations = _collect_operations(spec)

    # --- Servers & Transport (API003, API023) ---
    servers = raw.get("servers") if isinstance(raw.get("servers"), list) else []
    has_plaintext_server, has_versioned_url = _check_servers_list(spec, servers, "", "", findings)

    # Path-item and operation-level server overrides (including webhooks & callbacks)
    checked_path_server_ptrs: set[str] = set()
    for path_str, method, op, op_ptr, _path_params, path_servers, kind in operations:
        parent_ptr = op_ptr.rsplit("/", 1)[0] if "/" in op_ptr else ""
        if path_servers and parent_ptr not in checked_path_server_ptrs:
            checked_path_server_ptrs.add(parent_ptr)
            pt, ver = _check_servers_list(spec, path_servers, parent_ptr, f"{path_str}", findings)
            has_plaintext_server = has_plaintext_server or pt
            has_versioned_url = has_versioned_url or ver
        op_servers = op.get("servers") if isinstance(op.get("servers"), list) else []
        if op_servers:
            pt, ver = _check_servers_list(spec, op_servers, op_ptr, f"{method.upper()} {path_str}", findings)
            has_plaintext_server = has_plaintext_server or pt
            has_versioned_url = has_versioned_url or ver
        # Literal plaintext http:// callback URL expression
        if kind == "callback" and "(http://" in path_str.lower():
            m_url = re.search(r"\((http://[^)]+)\)", path_str, re.IGNORECASE)
            if m_url:
                cb_url = m_url.group(1)
                has_plaintext_server = True
                sev = "warning" if _LOOPBACK_HTTP_RE.match(cb_url) else "error"
                findings.append(
                    _make_finding(
                        spec,
                        "API003",
                        parent_ptr or op_ptr,
                        f"{method.upper()} {path_str}: callback URL '{cb_url}' uses plaintext http:// instead of https://",
                        severity_override=sev,
                        fix_snippet=cb_url.replace("http://", "https://", 1),
                    )
                )

    # Top-level CORS vendor extensions (e.g. x-cors)
    x_cors = raw.get("x-cors") or raw.get("x-amazon-apigateway-cors")
    if isinstance(x_cors, dict):
        origins = x_cors.get("allowOrigins") or x_cors.get("origins") or x_cors.get("allow_origins")
        if origins == "*" or (isinstance(origins, list) and "*" in origins):
            findings.append(
                _make_finding(
                    spec,
                    "API022",
                    "/x-cors",
                    "Top-level CORS extension permits wildcard origin '*'",
                    fix_snippet="Replace '*' with an explicit list of trusted origins.",
                )
            )

    # --- Security Schemes (API004, API005, API006, API007) ---
    components = raw.get("components") if isinstance(raw.get("components"), dict) else {}
    sec_schemes = components.get("securitySchemes") if isinstance(components.get("securitySchemes"), dict) else {}

    for scheme_name, raw_scheme in sec_schemes.items():
        scheme = spec.deref(raw_scheme)
        if not isinstance(scheme, dict):
            continue
        s_ptr = join_pointer("", "components", "securitySchemes", scheme_name)
        s_type = str(scheme.get("type") or "").lower()

        # API004: apiKey in query
        if s_type == "apikey" and str(scheme.get("in") or "").lower() == "query":
            findings.append(
                _make_finding(
                    spec,
                    "API004",
                    join_pointer(s_ptr, "in"),
                    f"Security scheme '{scheme_name}' passes API key in URL query string ('in: query')",
                    fix_snippet="in: header",
                )
            )

        # API005: HTTP Basic without HTTPS
        if s_type == "http" and str(scheme.get("scheme") or "").lower() == "basic":
            if has_plaintext_server or not servers:
                findings.append(
                    _make_finding(
                        spec,
                        "API005",
                        s_ptr,
                        f"Security scheme '{scheme_name}' uses HTTP Basic authentication without verified HTTPS-only servers",
                        fix_snippet="Enforce https:// servers and prefer OAuth 2.0 / bearer tokens.",
                    )
                )

        # API006 & API007: OAuth2 flows and scopes
        if s_type == "oauth2":
            flows = scheme.get("flows") if isinstance(scheme.get("flows"), dict) else {}
            for flow_name, flow_obj in flows.items():
                f_ptr = join_pointer(s_ptr, "flows", flow_name)
                if flow_name in ("implicit", "password"):
                    findings.append(
                        _make_finding(
                            spec,
                            "API006",
                            f_ptr,
                            f"Security scheme '{scheme_name}' uses deprecated OAuth 2.0 '{flow_name}' flow",
                            fix_snippet="Use 'authorizationCode' with PKCE or 'clientCredentials'.",
                        )
                    )
                if isinstance(flow_obj, dict):
                    for url_field in ("authorizationUrl", "tokenUrl", "refreshUrl"):
                        uval = flow_obj.get(url_field)
                        if isinstance(uval, str) and uval.strip().lower().startswith("http://"):
                            u_clean = uval.strip()
                            sev = "warning" if _LOOPBACK_HTTP_RE.match(u_clean) else "error"
                            findings.append(
                                _make_finding(
                                    spec,
                                    "API034",
                                    join_pointer(f_ptr, url_field),
                                    f"Security scheme '{scheme_name}' OAuth2 '{flow_name}.{url_field}' uses plaintext http:// ({u_clean})",
                                    severity_override=sev,
                                    fix_snippet=f"{url_field}: {u_clean.replace('http://', 'https://', 1)}",
                                )
                            )
                if isinstance(flow_obj, dict) and isinstance(flow_obj.get("scopes"), dict):
                    for scope_name in flow_obj["scopes"]:
                        if str(scope_name).strip().lower() in _BROAD_OAUTH_SCOPES:
                            findings.append(
                                _make_finding(
                                    spec,
                                    "API007",
                                    join_pointer(f_ptr, "scopes", scope_name),
                                    f"Security scheme '{scheme_name}' defines overly broad OAuth2 scope '{scope_name}'",
                                    fix_snippet="Replace broad scope with granular '<resource>:<action>' scopes.",
                                )
                            )

        # API034: OpenID Connect discovery URL over plaintext HTTP
        if s_type == "openidconnect":
            oidc_url = scheme.get("openIdConnectUrl")
            if isinstance(oidc_url, str) and oidc_url.strip().lower().startswith("http://"):
                u_clean = oidc_url.strip()
                sev = "warning" if _LOOPBACK_HTTP_RE.match(u_clean) else "error"
                findings.append(
                    _make_finding(
                        spec,
                        "API034",
                        join_pointer(s_ptr, "openIdConnectUrl"),
                        f"Security scheme '{scheme_name}' openIdConnectUrl uses plaintext http:// ({u_clean})",
                        severity_override=sev,
                        fix_snippet=f"openIdConnectUrl: {u_clean.replace('http://', 'https://', 1)}",
                    )
                )

    # Check global security references (API008)
    global_security = raw.get("security") if isinstance(raw.get("security"), list) else None
    if global_security is not None:
        for idx, req in enumerate(global_security):
            if isinstance(req, dict):
                for sname in req:
                    if sname not in sec_schemes:
                        findings.append(
                            _make_finding(
                                spec,
                                "API008",
                                join_pointer("", "security", idx, sname),
                                f"Global security references undefined securityScheme '{sname}'",
                                fix_snippet=f"Define '{sname}' under components.securitySchemes.",
                            )
                        )

    # --- Operations ---
    if len(operations) > 50:
        findings.append(
            _make_finding(
                spec,
                "API032",
                "/paths",
                f"Specification exposes {len(operations)} operations (> 50), which can degrade AI agent tool selection",
                fix_snippet="Split large APIs into domain-scoped OpenAPI documents.",
            )
        )

    # Check API versioning across paths (API023)
    if operations and not has_versioned_url:
        path_only_ops = [p for p, _, _, _, _, _, k in operations if k == "path"]
        if path_only_ops and not any(_VERSION_SEGMENT_RE.search(p) for p in path_only_ops):
            findings.append(
                _make_finding(
                    spec,
                    "API023",
                    "/paths",
                    "Neither server URLs nor paths include an explicit API version segment (e.g. '/v1')",
                    fix_snippet="Prefix server URLs or paths with '/v1'.",
                )
            )

    seen_op_ids: dict[str, str] = {}

    for path_str, method, op, op_ptr, path_params, _path_servers, kind in operations:
        op_label = f"{method.upper()} {path_str}"
        reported_keys: set[tuple[str, str, str]] = set()

        # --- Auth checks (API001, API002, API008) ---
        op_sec = op.get("security") if "security" in op else None
        effective_sec = op_sec if isinstance(op_sec, list) else global_security

        if isinstance(op_sec, list):
            for idx, req in enumerate(op_sec):
                if isinstance(req, dict):
                    for sname in req:
                        if sname not in sec_schemes:
                            findings.append(
                                _make_finding(
                                    spec,
                                    "API008",
                                    join_pointer(op_ptr, "security", idx, sname),
                                    f"{op_label}: references undefined securityScheme '{sname}'",
                                    fix_snippet=f"Define '{sname}' under components.securitySchemes.",
                                )
                            )

        is_secured = False
        if not effective_sec:
            findings.append(
                _make_finding(
                    spec,
                    "API001",
                    op_ptr,
                    f"{op_label}: missing authentication requirement (no global or operation-level 'security')",
                    fix_snippet="security:\n  - bearerAuth: []",
                )
            )
        else:
            has_empty_override = any(isinstance(r, dict) and len(r) == 0 for r in effective_sec)
            has_non_empty = any(isinstance(r, dict) and len(r) > 0 for r in effective_sec)
            is_secured = has_non_empty and not has_empty_override
            if has_empty_override and method in MUTATING_METHODS:
                findings.append(
                    _make_finding(
                        spec,
                        "API002",
                        join_pointer(op_ptr, "security") if op_sec is not None else "/security",
                        f"{op_label}: mutating endpoint allows unauthenticated access via empty '{{}}' security entry",
                        fix_snippet="Remove '{}' from the security list.",
                    )
                )
            elif not has_non_empty and method not in MUTATING_METHODS:
                # Explicitly empty security: [{}] on read-only endpoint is intentional public read,
                # whereas security: [] with nothing at all was caught above.
                pass

        # --- Function-Level Authorization / BFLA (API035) ---
        op_id_raw = str(op.get("operationId") or "")
        is_privileged_op = (
            bool(_ADMIN_PATH_RE.search(path_str))
            or method == "delete"
            or any(kw in op_id_raw.lower() for kw in _PRIVILEGED_OPID_KEYWORDS)
        )
        if is_privileged_op and effective_sec:
            sec_ptr_base = join_pointer(op_ptr, "security") if op_sec is not None else "/security"
            for s_idx, req in enumerate(effective_sec):
                if not isinstance(req, dict) or not req:
                    continue
                for sname, raw_scopes in req.items():
                    scheme = spec.deref(sec_schemes.get(sname))
                    if not isinstance(scheme, dict):
                        continue
                    s_type = str(scheme.get("type") or "").lower()
                    if s_type not in ("oauth2", "openidconnect"):
                        continue
                    scope_list = (
                        [str(sc).strip() for sc in raw_scopes if isinstance(sc, str) and str(sc).strip()]
                        if isinstance(raw_scopes, list)
                        else []
                    )
                    if not scope_list:
                        findings.append(
                            _make_finding(
                                spec,
                                "API035",
                                join_pointer(sec_ptr_base, s_idx, sname),
                                f"{op_label}: privileged/destructive operation uses OAuth/OIDC scheme '{sname}' with empty scopes '[]' (BFLA risk)",
                                fix_snippet=f"security:\n  - {sname}: ['admin:write']",
                            )
                        )
                    elif not any(_PRIVILEGED_SCOPE_RE.search(sc) for sc in scope_list):
                        findings.append(
                            _make_finding(
                                spec,
                                "API035",
                                join_pointer(sec_ptr_base, s_idx, sname),
                                f"{op_label}: privileged/destructive operation only requires non-privileged scopes {scope_list} on '{sname}' (missing explicit admin/write/delete/manage scope)",
                                fix_snippet=f"Require an explicit privileged scope (e.g. 'admin:write' or 'resource:delete') on '{sname}'.",
                            )
                        )

        # --- Agent Usability: operationId & description (API026, API027, API028) ---
        op_id = op.get("operationId")
        if not isinstance(op_id, str) or not op_id.strip():
            findings.append(
                _make_finding(
                    spec,
                    "API026",
                    op_ptr,
                    f"{op_label}: missing 'operationId'",
                    fix_snippet=f"operationId: {method}_{re.sub(r'[^a-zA-Z0-9]+', '_', path_str).strip('_') or 'root'}",
                )
            )
        else:
            if op_id in seen_op_ids:
                findings.append(
                    _make_finding(
                        spec,
                        "API027",
                        join_pointer(op_ptr, "operationId"),
                        f"{op_label}: duplicate operationId '{op_id}' (already used by {seen_op_ids[op_id]})",
                        fix_snippet="Assign a globally unique operationId.",
                    )
                )
            else:
                seen_op_ids[op_id] = op_label

        summary = str(op.get("summary") or "").strip()
        desc = str(op.get("description") or "").strip()
        combined_desc = f"{summary} {desc}".strip()
        if len(combined_desc) < 15:
            findings.append(
                _make_finding(
                    spec,
                    "API028",
                    op_ptr,
                    f"{op_label}: missing or overly thin summary/description ({len(combined_desc)} chars)",
                    fix_snippet="summary: Describe what this operation does and its side effects.",
                )
            )

        # --- Parameters (API009, API014-API017, API029, API032) ---
        op_params = op.get("parameters") if isinstance(op.get("parameters"), list) else []
        merged_params: list[tuple[dict[str, Any], str]] = []
        param_seen: set[tuple[str, str]] = set()
        for idx, raw_p in enumerate(op_params):
            p = spec.deref(raw_p)
            if isinstance(p, dict):
                key = (str(p.get("name") or ""), str(p.get("in") or ""))
                param_seen.add(key)
                merged_params.append((p, join_pointer(op_ptr, "parameters", idx)))
        for idx, raw_p in enumerate(path_params):
            p = spec.deref(raw_p)
            if isinstance(p, dict):
                key = (str(p.get("name") or ""), str(p.get("in") or ""))
                if key not in param_seen:
                    merged_params.append((p, join_pointer("", "paths", path_str, "parameters", idx)))

        if len(merged_params) > 20:
            findings.append(
                _make_finding(
                    spec,
                    "API032",
                    join_pointer(op_ptr, "parameters"),
                    f"{op_label}: exposes {len(merged_params)} parameters (> 20), hurting agent tool-call accuracy",
                    fix_snippet="Consolidate optional parameters into a structured filter object.",
                )
            )

        missing_descriptions: list[str] = []
        param_names_norm: set[str] = set()
        has_inputs = bool(merged_params)

        for p, p_ptr in merged_params:
            pname = str(p.get("name") or "")
            pin = str(p.get("in") or "").lower()
            param_names_norm.add(_norm_name(pname))
            if not str(p.get("description") or "").strip():
                missing_descriptions.append(pname or "<unnamed>")

            p_schema = spec.deref(p.get("schema")) if isinstance(p.get("schema"), dict) else {}
            if not isinstance(p_schema, dict):
                p_schema = {}

            # API009: Unconstrained path identifier
            if pin == "path":
                ptypes = _schema_types(p_schema)
                pfmt = str(p_schema.get("format") or "").lower()
                has_constraint = (
                    bool(p_schema.get("pattern"))
                    or bool(p_schema.get("enum"))
                    or pfmt in ("uuid", "int32", "int64")
                    or "integer" in ptypes
                )
                if not has_constraint:
                    findings.append(
                        _make_finding(
                            spec,
                            "API009",
                            p_ptr,
                            f"{op_label}: path parameter '{pname}' lacks strict format (uuid), pattern, enum, or integer type",
                            fix_snippet="format: uuid  # or pattern: '^[a-zA-Z0-9_-]{1,64}$'",
                        )
                    )

            _check_input_constraints(spec, p_schema, pname, p_ptr, op_label, findings, reported_keys)

            # API031: deep parameter schema
            if _schema_depth(spec, p_schema) > 6:
                findings.append(
                    _make_finding(
                        spec,
                        "API031",
                        p_ptr,
                        f"{op_label}: parameter '{pname}' schema exceeds 6 levels of nesting",
                        fix_snippet="Flatten nested parameter schema.",
                    )
                )

        # --- Request Body (API012-API017, API025, API029, API030, API031) ---
        raw_rb = op.get("requestBody")
        rb = spec.deref(raw_rb) if isinstance(raw_rb, dict) else None
        rb_ptr = join_pointer(op_ptr, "requestBody")
        rb_missing_example = False
        if isinstance(rb, dict):
            has_inputs = True
            rb_content = rb.get("content")
            if not isinstance(rb_content, dict) or not rb_content:
                findings.append(
                    _make_finding(
                        spec,
                        "API025",
                        rb_ptr,
                        f"{op_label}: requestBody has missing or empty 'content'",
                        fix_snippet="content:\n  application/json:\n    schema: ...",
                    )
                )
            else:
                any_rb_example = False
                for mt, raw_media in rb_content.items():
                    mt_ptr = join_pointer(rb_ptr, "content", mt)
                    if mt.strip() == "*/*":
                        findings.append(
                            _make_finding(
                                spec,
                                "API025",
                                mt_ptr,
                                f"{op_label}: requestBody uses wildcard media type '*/*'",
                                fix_snippet="Use an explicit media type such as 'application/json'.",
                            )
                        )
                    media = spec.deref(raw_media) if isinstance(raw_media, dict) else {}
                    if not isinstance(media, dict):
                        continue
                    schema_raw = media.get("schema")
                    schema = spec.deref(schema_raw) if isinstance(schema_raw, dict) else None
                    if _has_example(media, schema):
                        any_rb_example = True
                    if isinstance(schema_raw, dict):
                        schema_ptr = join_pointer(mt_ptr, "schema")
                        _check_request_schema(
                            spec,
                            schema_raw,
                            schema_ptr,
                            op_label,
                            findings,
                            reported_keys=reported_keys,
                            missing_desc_collector=missing_descriptions,
                        )
                        if _schema_depth(spec, schema_raw) > 6:
                            findings.append(
                                _make_finding(
                                    spec,
                                    "API031",
                                    schema_ptr,
                                    f"{op_label}: requestBody schema exceeds 6 levels of nesting",
                                    fix_snippet="Flatten deeply nested requestBody schema.",
                                )
                            )
                if not any_rb_example:
                    rb_missing_example = True

        # API029: emit one consolidated finding per operation if params/body props lack descriptions
        if missing_descriptions:
            sample = ", ".join(missing_descriptions[:5])
            extra = f" (+{len(missing_descriptions) - 5} more)" if len(missing_descriptions) > 5 else ""
            findings.append(
                _make_finding(
                    spec,
                    "API029",
                    op_ptr,
                    f"{op_label}: missing 'description' on input(s): {sample}{extra}",
                    fix_snippet="Add concise 'description' fields to parameters and request properties.",
                )
            )

        # --- Responses (API010, API011, API018, API019, API020, API021, API022, API024, API025, API030, API031) ---
        responses = op.get("responses") if isinstance(op.get("responses"), dict) else {}
        resp_codes = {str(k) for k in responses.keys()}

        has_429_or_rl_header = "429" in resp_codes
        has_sunset_header = False
        returns_collection_array = False
        resp_2xx_missing_example = False
        has_2xx_with_body = False

        for code_raw, raw_resp in responses.items():
            code = str(code_raw)
            resp = spec.deref(raw_resp)
            if not isinstance(resp, dict):
                continue
            r_ptr = join_pointer(op_ptr, "responses", code)

            headers = resp.get("headers") if isinstance(resp.get("headers"), dict) else {}
            if headers:
                _check_cors_headers(spec, headers, join_pointer(r_ptr, "headers"), op_label, findings)
                for hname in headers:
                    hl = hname.lower()
                    if hl in ("retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "ratelimit-limit", "ratelimit-remaining", "ratelimit"):
                        has_429_or_rl_header = True
                    if hl == "sunset":
                        has_sunset_header = True

            content = resp.get("content") if isinstance(resp.get("content"), dict) else {}
            is_2xx = code.startswith("2") or code == "2XX"
            expects_body = is_2xx and code not in ("204", "202", "205")

            if expects_body and not content:
                findings.append(
                    _make_finding(
                        spec,
                        "API011",
                        r_ptr,
                        f"{op_label}: {code} response has no content/schema defined",
                        fix_snippet="content:\n  application/json:\n    schema:\n      type: object",
                    )
                )

            if content:
                any_resp_example = False
                for mt, raw_media in content.items():
                    mt_ptr = join_pointer(r_ptr, "content", mt)
                    if mt.strip() == "*/*":
                        findings.append(
                            _make_finding(
                                spec,
                                "API025",
                                mt_ptr,
                                f"{op_label}: {code} response uses wildcard media type '*/*'",
                                fix_snippet="Use an explicit media type such as 'application/json'.",
                            )
                        )
                    media = spec.deref(raw_media) if isinstance(raw_media, dict) else {}
                    if not isinstance(media, dict):
                        continue
                    schema_raw = media.get("schema")
                    schema = spec.deref(schema_raw) if isinstance(schema_raw, dict) else None
                    if expects_body and not isinstance(schema_raw, dict):
                        findings.append(
                            _make_finding(
                                spec,
                                "API011",
                                mt_ptr,
                                f"{op_label}: {code} response media type '{mt}' is missing a schema",
                                fix_snippet="schema:\n  type: object",
                            )
                        )
                    if is_2xx and expects_body:
                        has_2xx_with_body = True
                        if _has_example(media, schema):
                            any_resp_example = True
                        if method == "get" and isinstance(schema_raw, dict) and _is_array_schema(spec, schema_raw):
                            returns_collection_array = True
                    if isinstance(schema_raw, dict):
                        schema_ptr = join_pointer(mt_ptr, "schema")
                        _check_response_schema_sensitive(spec, schema_raw, schema_ptr, op_label, findings)
                        if _schema_depth(spec, schema_raw) > 6:
                            findings.append(
                                _make_finding(
                                    spec,
                                    "API031",
                                    schema_ptr,
                                    f"{op_label}: {code} response schema exceeds 6 levels of nesting",
                                    fix_snippet="Flatten deeply nested response schema.",
                                )
                            )
                if is_2xx and expects_body and not any_resp_example:
                    resp_2xx_missing_example = True

        # API018: Collection GET without pagination
        if returns_collection_array and not (param_names_norm & _PAGINATION_PARAM_NAMES):
            findings.append(
                _make_finding(
                    spec,
                    "API018",
                    op_ptr,
                    f"{op_label}: returns an array without pagination parameters (limit/cursor/page/offset)",
                    fix_snippet="Add bounded 'limit' (with maximum) and 'cursor' or 'page' query parameters.",
                )
            )

        # API019: Rate limit documentation
        if not has_429_or_rl_header:
            findings.append(
                _make_finding(
                    spec,
                    "API019",
                    join_pointer(op_ptr, "responses"),
                    f"{op_label}: missing '429' Too Many Requests response or rate-limit headers",
                    fix_snippet="'429':\n  description: Too Many Requests",
                )
            )

        # API020: Missing 401/403 on secured operation
        if is_secured and not ({"401", "403", "4XX"} & resp_codes):
            findings.append(
                _make_finding(
                    spec,
                    "API020",
                    join_pointer(op_ptr, "responses"),
                    f"{op_label}: secured operation does not document '401' or '403' responses",
                    fix_snippet="'401':\n  description: Unauthorized\n'403':\n  description: Forbidden",
                )
            )

        # API021: Missing 400/422 on operation with inputs
        if has_inputs and not ({"400", "422", "4XX"} & resp_codes):
            findings.append(
                _make_finding(
                    spec,
                    "API021",
                    join_pointer(op_ptr, "responses"),
                    f"{op_label}: accepts inputs but does not document a '400' or '422' validation error response",
                    fix_snippet="'400':\n  description: Bad Request",
                )
            )

        # API024: Deprecated operation missing Sunset header or migration guidance
        if op.get("deprecated") is True:
            if not has_sunset_header and not _MIGRATION_HINT_RE.search(combined_desc):
                findings.append(
                    _make_finding(
                        spec,
                        "API024",
                        join_pointer(op_ptr, "deprecated"),
                        f"{op_label}: deprecated operation lacks a 'Sunset' response header or migration guidance",
                        fix_snippet="Add a 'Sunset' header and document the replacement endpoint in 'description'.",
                    )
                )

        # API030: Missing examples
        if rb_missing_example or (has_2xx_with_body and resp_2xx_missing_example):
            missing_parts = []
            if rb_missing_example:
                missing_parts.append("requestBody")
            if has_2xx_with_body and resp_2xx_missing_example:
                missing_parts.append("2xx response")
            findings.append(
                _make_finding(
                    spec,
                    "API030",
                    op_ptr,
                    f"{op_label}: missing 'example'/'examples' on {' and '.join(missing_parts)}",
                    fix_snippet="Add 'example' or 'examples' to request/response media types.",
                )
            )

    # Sort findings deterministically by line, rule_id, pointer
    findings.sort(key=lambda f: (f.line, f.rule_id, f.pointer, f.message))

    return AuditResult(
        target=spec.target,
        fmt=spec.fmt,
        openapi_version=spec.openapi_version,
        title=title,
        operation_count=len(operations),
        findings=findings,
    )


def audit_text(
    text: str,
    target: str = "<spec>",
    input_format: str = "auto",
    base_dir: Path | None = None,
    allow_parent_refs: bool = False,
) -> AuditResult:
    """Audit OpenAPI/Swagger JSON/YAML text offline."""
    spec = load_spec_text(
        text,
        target=target,
        input_format=input_format,
        base_dir=base_dir,
        allow_parent_refs=allow_parent_refs,
    )
    return _audit_spec(spec)


def audit_file(
    path: Path,
    input_format: str = "auto",
    allow_parent_refs: bool = False,
) -> AuditResult:
    """Audit a local OpenAPI/Swagger JSON/YAML file offline."""
    spec = load_spec_file(path, input_format=input_format, allow_parent_refs=allow_parent_refs)
    return _audit_spec(spec)


def discover_spec_files(paths: list[Path]) -> list[Path]:
    """Expand files and directories into candidate OpenAPI spec files."""
    found: list[Path] = []
    seen: set[Path] = set()
    for raw_p in paths:
        p = raw_p.resolve()
        if p.is_file():
            if p not in seen:
                seen.add(p)
                found.append(raw_p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if not child.is_file():
                    continue
                if child.suffix.lower() not in (".json", ".yaml", ".yml"):
                    continue
                if any(part.startswith(".") or part in ("node_modules", "__pycache__", "dist", "build") for part in child.parts):
                    continue
                try:
                    txt = child.read_text(encoding="utf-8")
                except OSError:
                    continue
                if is_openapi_text(txt, child.name):
                    rc = child.resolve()
                    if rc not in seen:
                        seen.add(rc)
                        found.append(child)
        else:
            raise OpenAPILoadError(f"path not found: {raw_p}")
    return found
