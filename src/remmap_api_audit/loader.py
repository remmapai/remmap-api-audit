"""OpenAPI 3.0-3.2 and Swagger 2.0 spec loader and cycle-safe local/file $ref resolver."""

from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .json_parser import parse_json_with_lines
from .yaml_parser import YAMLParseError, parse_yaml_with_lines

_REMOTE_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def escape_pointer(token: str) -> str:
    return str(token).replace("~", "~0").replace("/", "~1")


def unescape_pointer(token: str) -> str:
    return token.replace("~1", "/").replace("~0", "~")


def join_pointer(base: str, *tokens: str | int) -> str:
    out = base
    for tok in tokens:
        out = f"{out}/{escape_pointer(str(tok))}"
    return out


class OpenAPILoadError(ValueError):
    """Raised when an OpenAPI/Swagger document cannot be loaded or is unsupported."""


def _resolve_pointer_in_doc(doc: Any, fragment: str) -> tuple[bool, Any]:
    """Resolve a JSON Pointer fragment ('' or '/a/b') within a parsed document."""
    if not fragment or fragment == "/":
        return True, doc
    if fragment.startswith("#"):
        fragment = fragment[1:]
    if not fragment or fragment == "/":
        return True, doc
    if not fragment.startswith("/"):
        return False, None
    parts = [unescape_pointer(p) for p in fragment[1:].split("/")]
    cur: Any = doc
    for part in parts:
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return False, None
        else:
            return False, None
    return True, cur


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _rewrite_swagger_refs(obj: Any) -> Any:
    """Recursively rewrite Swagger 2.0 local $ref pointers to OpenAPI 3.0 component pointers."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k == "$ref" and isinstance(v, str):
                if v.startswith("#/definitions/"):
                    out[k] = "#/components/schemas/" + v[len("#/definitions/") :]
                elif v.startswith("#/parameters/"):
                    out[k] = "#/components/parameters/" + v[len("#/parameters/") :]
                elif v.startswith("#/responses/"):
                    out[k] = "#/components/responses/" + v[len("#/responses/") :]
                else:
                    out[k] = v
            else:
                out[k] = _rewrite_swagger_refs(v)
        return out
    if isinstance(obj, list):
        return [_rewrite_swagger_refs(item) for item in obj]
    return obj


def _convert_swagger_param_schema(param: dict[str, Any]) -> dict[str, Any]:
    """Convert a Swagger 2.0 non-body parameter into OpenAPI 3.0 parameter with nested 'schema'."""
    if "schema" in param:
        return param
    schema_keys = (
        "type",
        "format",
        "items",
        "enum",
        "pattern",
        "maxLength",
        "minLength",
        "maximum",
        "minimum",
        "exclusiveMaximum",
        "exclusiveMinimum",
        "maxItems",
        "minItems",
        "uniqueItems",
        "multipleOf",
        "default",
        "collectionFormat",
    )
    new_p = {k: v for k, v in param.items() if k not in schema_keys}
    schema = {k: param[k] for k in schema_keys if k in param}
    if schema:
        new_p["schema"] = schema
    return new_p


def _normalize_swagger_20(
    raw: dict[str, Any], line_map: dict[str, int]
) -> tuple[dict[str, Any], dict[str, int]]:
    """Normalize a Swagger 2.0 document in memory to an OpenAPI 3.0-compatible structure."""
    data = copy.deepcopy(raw)
    new_lines = dict(line_map)

    # 1. schemes + host + basePath -> servers
    host = str(data.get("host") or "").strip()
    base_path = str(data.get("basePath") or "").strip()
    raw_schemes = data.get("schemes")
    schemes = [str(s).strip() for s in raw_schemes if isinstance(s, str) and str(s).strip()] if isinstance(raw_schemes, list) else []

    servers: list[dict[str, Any]] = []
    if host:
        if schemes:
            for idx, sch in enumerate(schemes):
                servers.append({"url": f"{sch}://{host}{base_path}"})
                srv_line = line_map.get(f"/schemes/{idx}") or line_map.get("/schemes") or line_map.get("/host", 1)
                new_lines[f"/servers/{idx}/url"] = srv_line
                new_lines[f"/servers/{idx}"] = srv_line
        else:
            # Swagger 2.0 without schemes defaults to the transport used to load it (often plaintext HTTP)
            servers.append({"url": f"http://{host}{base_path}"})
            srv_line = line_map.get("/host", 1)
            new_lines["/servers/0/url"] = srv_line
            new_lines["/servers/0"] = srv_line
    elif base_path:
        servers.append({"url": base_path})
        new_lines["/servers/0/url"] = line_map.get("/basePath", 1)

    if servers:
        data["servers"] = servers

    # 2. components (definitions, parameters, responses, securityDefinitions)
    components: dict[str, Any] = {}
    if isinstance(data.get("definitions"), dict):
        components["schemas"] = data["definitions"]
        for k, v in list(line_map.items()):
            if k.startswith("/definitions"):
                new_lines["/components/schemas" + k[len("/definitions") :]] = v

    if isinstance(data.get("parameters"), dict):
        converted_params: dict[str, Any] = {}
        for pname, pval in data["parameters"].items():
            if isinstance(pval, dict) and pval.get("in") != "body":
                converted_params[pname] = _convert_swagger_param_schema(pval)
            else:
                converted_params[pname] = pval
        components["parameters"] = converted_params
        for k, v in list(line_map.items()):
            if k.startswith("/parameters"):
                new_lines["/components/parameters" + k[len("/parameters") :]] = v

    if isinstance(data.get("responses"), dict):
        components["responses"] = data["responses"]
        for k, v in list(line_map.items()):
            if k.startswith("/responses"):
                new_lines["/components/responses" + k[len("/responses") :]] = v

    if isinstance(data.get("securityDefinitions"), dict):
        sec_schemes: dict[str, Any] = {}
        flow_map = {
            "implicit": "implicit",
            "password": "password",
            "application": "clientCredentials",
            "accessCode": "authorizationCode",
        }
        for sname, sdef in data["securityDefinitions"].items():
            if not isinstance(sdef, dict):
                continue
            stype = str(sdef.get("type") or "").lower()
            s_ptr_old = join_pointer("", "securityDefinitions", sname)
            s_ptr_new = join_pointer("", "components", "securitySchemes", sname)
            s_line = line_map.get(s_ptr_old, 1)
            new_lines[s_ptr_new] = s_line
            if stype == "basic":
                sec_schemes[sname] = {"type": "http", "scheme": "basic"}
                if "description" in sdef:
                    sec_schemes[sname]["description"] = sdef["description"]
            elif stype == "apikey":
                sec_schemes[sname] = dict(sdef)
                if join_pointer(s_ptr_old, "in") in line_map:
                    new_lines[join_pointer(s_ptr_new, "in")] = line_map[join_pointer(s_ptr_old, "in")]
            elif stype == "oauth2":
                raw_flow = str(sdef.get("flow") or "").strip()
                oas3_flow = flow_map.get(raw_flow, raw_flow or "implicit")
                flow_obj: dict[str, Any] = {}
                if "authorizationUrl" in sdef:
                    flow_obj["authorizationUrl"] = sdef["authorizationUrl"]
                if "tokenUrl" in sdef:
                    flow_obj["tokenUrl"] = sdef["tokenUrl"]
                flow_obj["scopes"] = sdef.get("scopes") if isinstance(sdef.get("scopes"), dict) else {}
                sec_schemes[sname] = {"type": "oauth2", "flows": {oas3_flow: flow_obj}}
                f_ptr_new = join_pointer(s_ptr_new, "flows", oas3_flow)
                new_lines[f_ptr_new] = line_map.get(join_pointer(s_ptr_old, "flow"), s_line)
                for url_key in ("authorizationUrl", "tokenUrl"):
                    if join_pointer(s_ptr_old, url_key) in line_map:
                        new_lines[join_pointer(f_ptr_new, url_key)] = line_map[join_pointer(s_ptr_old, url_key)]
                if isinstance(flow_obj.get("scopes"), dict):
                    for sc in flow_obj["scopes"]:
                        old_sc = join_pointer(s_ptr_old, "scopes", sc)
                        new_lines[join_pointer(f_ptr_new, "scopes", sc)] = line_map.get(old_sc, s_line)
            else:
                sec_schemes[sname] = dict(sdef)
        components["securitySchemes"] = sec_schemes

    if components:
        data["components"] = components

    # 3. Normalize operations inside paths (consumes/produces, in:body/formData -> requestBody, response.schema -> content)
    global_consumes = data.get("consumes") if isinstance(data.get("consumes"), list) and data.get("consumes") else ["application/json"]
    global_produces = data.get("produces") if isinstance(data.get("produces"), list) and data.get("produces") else ["application/json"]

    paths = data.get("paths")
    if isinstance(paths, dict):
        for path_str, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue
            if isinstance(path_item.get("parameters"), list):
                path_item["parameters"] = [
                    _convert_swagger_param_schema(p) if isinstance(p, dict) and p.get("in") != "body" else p
                    for p in path_item["parameters"]
                ]
            for method in ("get", "put", "post", "delete", "options", "head", "patch"):
                op = path_item.get(method)
                if not isinstance(op, dict):
                    continue
                op_ptr = join_pointer("", "paths", path_str, method)
                op_consumes = op.get("consumes") if isinstance(op.get("consumes"), list) and op.get("consumes") else global_consumes
                op_produces = op.get("produces") if isinstance(op.get("produces"), list) and op.get("produces") else global_produces

                if isinstance(op.get("parameters"), list):
                    remaining_params: list[Any] = []
                    form_props: dict[str, Any] = {}
                    form_required: list[str] = []
                    for idx, p in enumerate(op["parameters"]):
                        if not isinstance(p, dict):
                            remaining_params.append(p)
                            continue
                        p_in = str(p.get("in") or "").lower()
                        if p_in == "body" and "requestBody" not in op:
                            rb_schema = p.get("schema") if isinstance(p.get("schema"), dict) else {}
                            content = {str(mt): {"schema": copy.deepcopy(rb_schema)} for mt in op_consumes}
                            op["requestBody"] = {
                                "required": bool(p.get("required", False)),
                                "description": str(p.get("description") or ""),
                                "content": content,
                            }
                            p_line = line_map.get(join_pointer(op_ptr, "parameters", idx), line_map.get(op_ptr, 1))
                            new_lines[join_pointer(op_ptr, "requestBody")] = p_line
                        elif p_in == "formdata":
                            fname = str(p.get("name") or f"field_{idx}")
                            fschema = _convert_swagger_param_schema(p).get("schema", {"type": "string"})
                            if "description" in p:
                                fschema["description"] = p["description"]
                            form_props[fname] = fschema
                            if p.get("required"):
                                form_required.append(fname)
                        else:
                            remaining_params.append(_convert_swagger_param_schema(p))
                    if form_props and "requestBody" not in op:
                        mt = "multipart/form-data" if any(
                            isinstance(v, dict) and v.get("type") == "file" for v in form_props.values()
                        ) else "application/x-www-form-urlencoded"
                        form_schema: dict[str, Any] = {"type": "object", "properties": form_props}
                        if form_required:
                            form_schema["required"] = form_required
                        op["requestBody"] = {"content": {mt: {"schema": form_schema}}}
                    op["parameters"] = remaining_params

                responses = op.get("responses")
                if isinstance(responses, dict):
                    for code, resp in responses.items():
                        if not isinstance(resp, dict):
                            continue
                        if "schema" in resp and "content" not in resp:
                            r_schema = resp.pop("schema")
                            r_examples = resp.get("examples") if isinstance(resp.get("examples"), dict) else {}
                            content_map: dict[str, Any] = {}
                            for mt in op_produces:
                                mt_s = str(mt)
                                mt_entry: dict[str, Any] = {"schema": copy.deepcopy(r_schema)}
                                if mt_s in r_examples:
                                    mt_entry["example"] = r_examples[mt_s]
                                content_map[mt_s] = mt_entry
                            resp["content"] = content_map
                        if isinstance(resp.get("headers"), dict):
                            for hname, hobj in resp["headers"].items():
                                if isinstance(hobj, dict) and "schema" not in hobj:
                                    resp["headers"][hname] = _convert_swagger_param_schema(hobj)

    data = _rewrite_swagger_refs(data)
    return data, new_lines


@dataclass
class LoadedSpec:
    target: str
    fmt: str  # "json" | "yaml"
    openapi_version: str
    raw: dict[str, Any]
    line_map: dict[str, int] = field(default_factory=dict)
    base_dir: Path | None = None
    allow_parent_refs: bool = False
    is_swagger_20: bool = False
    _file_cache: dict[Path, Any] = field(default_factory=dict, repr=False)

    def line_for(self, pointer: str, fallback: int = 1) -> int:
        if pointer in self.line_map:
            return self.line_map[pointer]
        # Walk up parent pointers until a line is found
        cur = pointer
        while "/" in cur:
            cur = cur.rsplit("/", 1)[0]
            if cur in self.line_map:
                return self.line_map[cur]
        return fallback

    def _load_external_file(self, resolved_path: Path) -> tuple[Any | None, str | None]:
        """Load and cache a local JSON/YAML file safely."""
        if resolved_path in self._file_cache:
            cached = self._file_cache[resolved_path]
            if isinstance(cached, tuple) and len(cached) == 2 and cached[0] == "__error__":
                return None, str(cached[1])
            return cached, None
        try:
            text = resolved_path.read_text(encoding="utf-8")
        except OSError as exc:
            err = f"cannot read local $ref file '{resolved_path.name}': {exc}"
            self._file_cache[resolved_path] = ("__error__", err)
            return None, err
        fmt = detect_format(text, resolved_path.name)
        try:
            if fmt == "json":
                doc, _ = parse_json_with_lines(text)
            else:
                doc, _ = parse_yaml_with_lines(text)
        except (json.JSONDecodeError, YAMLParseError) as exc:
            err = f"failed to parse local $ref file '{resolved_path.name}': {exc}"
            self._file_cache[resolved_path] = ("__error__", err)
            return None, err
        self._file_cache[resolved_path] = doc
        return doc, None

    def resolve_ref_detailed(
        self,
        ref: str,
        current_doc: Any | None = None,
        current_dir: Path | None = None,
    ) -> tuple[Any | None, Any | None, Path | None, str | None]:
        """Resolve a local JSON Pointer or relative local file $ref.

        Returns (target_obj, target_doc, target_dir, error_reason).
        """
        if not isinstance(ref, str) or not ref.strip():
            return None, None, None, "empty $ref"

        doc = self.raw if current_doc is None else current_doc
        cdir = self.base_dir if current_dir is None else current_dir

        # Remote / external URI schemes cannot be fetched offline
        if _REMOTE_SCHEME_RE.match(ref):
            return None, None, None, f"remote/external $ref '{ref}' cannot be resolved offline"

        # Same-document JSON Pointer
        if ref.startswith("#"):
            found, val = _resolve_pointer_in_doc(doc, ref)
            if not found:
                return None, None, None, f"unresolved local $ref pointer '{ref}'"
            return val, doc, cdir, None

        # Relative local file $ref (e.g. './paths/admin.yaml' or '../schemas/user.json#/components/schemas/User')
        if "#" in ref:
            file_part, fragment = ref.split("#", 1)
            fragment = "#" + fragment
        else:
            file_part, fragment = ref, ""

        if not file_part:
            found, val = _resolve_pointer_in_doc(doc, fragment)
            if not found:
                return None, None, None, f"unresolved local $ref pointer '{ref}'"
            return val, doc, cdir, None

        if cdir is None:
            return None, None, None, f"cannot resolve relative file $ref '{ref}' without a base directory"

        # Reject absolute paths outright for safety
        p_raw = Path(file_part)
        if p_raw.is_absolute():
            return None, None, None, f"absolute file $ref '{ref}' is blocked for security"

        candidate = (cdir / p_raw).resolve()
        root_dir = self.base_dir.resolve() if self.base_dir is not None else cdir.resolve()

        if not self.allow_parent_refs and not _is_within(candidate, root_dir):
            return (
                None,
                None,
                None,
                f"external file $ref '{ref}' escapes spec root directory and was blocked (pass --allow-parent-refs for trusted multi-dir layouts)",
            )

        if not candidate.is_file():
            return None, None, None, f"local file $ref '{ref}' not found"

        ext_doc, load_err = self._load_external_file(candidate)
        if load_err is not None:
            return None, None, None, load_err

        if fragment:
            found, val = _resolve_pointer_in_doc(ext_doc, fragment)
            if not found:
                return None, None, None, f"unresolved fragment '{fragment}' in local $ref '{ref}'"
            return val, ext_doc, candidate.parent, None

        return ext_doc, ext_doc, candidate.parent, None

    def resolve_ref(self, ref: str) -> Any | None:
        """Resolve a local JSON Pointer or safe relative local file $ref."""
        val, _, _, err = self.resolve_ref_detailed(ref)
        return None if err is not None else val

    def _materialize_external(
        self,
        obj: Any,
        current_doc: Any,
        current_dir: Path | None,
        seen: frozenset[tuple[str, str]],
    ) -> Any:
        """Recursively resolve nested $refs inside an externally loaded object with cycle protection."""
        if isinstance(obj, dict):
            ref = obj.get("$ref")
            if isinstance(ref, str):
                ref_key = (str(current_dir or ""), ref)
                if ref_key in seen:
                    return {"__cyclic_ref__": ref}
                target, t_doc, t_dir, err = self.resolve_ref_detailed(ref, current_doc=current_doc, current_dir=current_dir)
                if err is not None or not isinstance(target, dict):
                    return obj
                resolved = self._materialize_external(target, t_doc, t_dir, seen | {ref_key})
                if not isinstance(resolved, dict):
                    return resolved
                if len(obj) > 1:
                    merged = copy.copy(resolved)
                    for k, v in obj.items():
                        if k != "$ref":
                            merged[k] = self._materialize_external(v, current_doc, current_dir, seen)
                    return merged
                return resolved
            return {
                k: self._materialize_external(v, current_doc, current_dir, seen)
                for k, v in obj.items()
            }
        if isinstance(obj, list):
            return [self._materialize_external(item, current_doc, current_dir, seen) for item in obj]
        return obj

    def deref(self, obj: Any, _seen: frozenset[str] = frozenset()) -> Any:
        """Resolve local JSON Pointer or safe local file $ref on an object dict with cycle protection."""
        if not isinstance(obj, dict):
            return obj
        ref = obj.get("$ref")
        if not isinstance(ref, str):
            return obj
        if ref in _seen:
            return {"__cyclic_ref__": ref}
        target, t_doc, t_dir, err = self.resolve_ref_detailed(ref)
        if err is not None or not isinstance(target, dict):
            return obj
        if t_doc is not self.raw:
            # External file target: materialize any nested refs relative to that file
            resolved = self._materialize_external(target, t_doc, t_dir, frozenset({(str(self.base_dir or ""), ref)}))
        else:
            resolved = self.deref(target, _seen | {ref})
        if not isinstance(resolved, dict):
            return resolved
        # In OpenAPI 3.1/3.2, sibling keywords alongside $ref override/augment target
        if len(obj) > 1:
            merged = copy.copy(resolved)
            for k, v in obj.items():
                if k != "$ref":
                    merged[k] = v
            return merged
        return resolved


def detect_format(text: str, filename: str = "") -> str:
    lower = filename.lower()
    if lower.endswith(".json"):
        return "json"
    if lower.endswith((".yaml", ".yml")):
        return "yaml"
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return "json"
    return "yaml"


def is_openapi_text(text: str, filename: str = "") -> bool:
    """Fast heuristic to check if a JSON/YAML file looks like an OpenAPI 3.x or Swagger 2.0 document."""
    fmt = detect_format(text, filename)
    try:
        if fmt == "json":
            data = json.loads(text)
        else:
            if "openapi" not in text and "swagger" not in text:
                return False
            data, _ = parse_yaml_with_lines(text)
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
    oas = data.get("openapi")
    if isinstance(oas, str) and oas.startswith("3."):
        return True
    swg = data.get("swagger")
    if isinstance(swg, str) and swg == "2.0":
        return True
    return False


def load_spec_text(
    text: str,
    target: str = "<spec>",
    input_format: str = "auto",
    base_dir: Path | None = None,
    allow_parent_refs: bool = False,
) -> LoadedSpec:
    fmt = detect_format(text, target) if input_format == "auto" else input_format
    try:
        if fmt == "json":
            data, line_map = parse_json_with_lines(text)
        elif fmt == "yaml":
            data, line_map = parse_yaml_with_lines(text)
        else:
            raise OpenAPILoadError(f"unsupported input format: {fmt}")
    except (json.JSONDecodeError, YAMLParseError) as exc:
        raise OpenAPILoadError(f"failed to parse {target} as {fmt}: {exc}") from exc

    if not isinstance(data, dict):
        raise OpenAPILoadError(f"{target}: top-level OpenAPI document must be a mapping/object")

    if "swagger" in data and "openapi" not in data:
        swg_ver = str(data.get("swagger") or "")
        if swg_ver == "2.0":
            norm_data, norm_lines = _normalize_swagger_20(data, line_map)
            return LoadedSpec(
                target=target,
                fmt=fmt,
                openapi_version="2.0",
                raw=norm_data,
                line_map=norm_lines,
                base_dir=base_dir,
                allow_parent_refs=allow_parent_refs,
                is_swagger_20=True,
            )
        raise OpenAPILoadError(
            f"{target}: Swagger {swg_ver!r} detected; remmap-api-audit supports Swagger 2.0 and OpenAPI 3.0.x, 3.1.x, and 3.2.x"
        )

    version = data.get("openapi")
    if not isinstance(version, str) or not (
        version.startswith("3.0") or version.startswith("3.1") or version.startswith("3.2")
    ):
        raise OpenAPILoadError(
            f"{target}: missing or unsupported 'openapi' version ({version!r}); expected Swagger 2.0 or OpenAPI 3.0.x, 3.1.x, or 3.2.x"
        )

    return LoadedSpec(
        target=target,
        fmt=fmt,
        openapi_version=version,
        raw=data,
        line_map=line_map,
        base_dir=base_dir,
        allow_parent_refs=allow_parent_refs,
        is_swagger_20=False,
    )


def load_spec_file(
    path: Path,
    input_format: str = "auto",
    allow_parent_refs: bool = False,
) -> LoadedSpec:
    resolved = path.resolve()
    text = resolved.read_text(encoding="utf-8")
    return load_spec_text(
        text,
        target=str(path),
        input_format=input_format,
        base_dir=resolved.parent,
        allow_parent_refs=allow_parent_refs,
    )
