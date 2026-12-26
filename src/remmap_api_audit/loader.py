"""OpenAPI 3.0-3.2 spec loader and cycle-safe local $ref resolver."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .json_parser import parse_json_with_lines
from .yaml_parser import YAMLParseError, parse_yaml_with_lines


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
    """Raised when an OpenAPI document cannot be loaded or is unsupported."""


@dataclass
class LoadedSpec:
    target: str
    fmt: str  # "json" | "yaml"
    openapi_version: str
    raw: dict[str, Any]
    line_map: dict[str, int] = field(default_factory=dict)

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

    def resolve_ref(self, ref: str) -> Any | None:
        """Resolve a local JSON Pointer $ref (e.g. '#/components/schemas/User')."""
        if not isinstance(ref, str) or not ref.startswith("#/"):
            return None
        parts = [unescape_pointer(p) for p in ref[2:].split("/")]
        cur: Any = self.raw
        for part in parts:
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            elif isinstance(cur, list):
                try:
                    cur = cur[int(part)]
                except (ValueError, IndexError):
                    return None
            else:
                return None
        return cur

    def deref(self, obj: Any, _seen: frozenset[str] = frozenset()) -> Any:
        """Resolve local $ref on an object dict with cycle protection."""
        if not isinstance(obj, dict):
            return obj
        ref = obj.get("$ref")
        if not isinstance(ref, str) or not ref.startswith("#/"):
            return obj
        if ref in _seen:
            # Cycle detected; return a minimal sentinel preserving ref metadata
            return {"__cyclic_ref__": ref}
        target = self.resolve_ref(ref)
        if not isinstance(target, dict):
            return obj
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
    """Fast heuristic to check if a JSON/YAML file looks like an OpenAPI 3.x document."""
    fmt = detect_format(text, filename)
    try:
        if fmt == "json":
            data = json.loads(text)
        else:
            if "openapi" not in text:
                return False
            data, _ = parse_yaml_with_lines(text)
    except Exception:
        return False
    return isinstance(data, dict) and isinstance(data.get("openapi"), str) and data["openapi"].startswith("3.")


def load_spec_text(text: str, target: str = "<spec>", input_format: str = "auto") -> LoadedSpec:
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
        raise OpenAPILoadError(
            f"{target}: Swagger {data.get('swagger')} detected; remmap-api-audit supports OpenAPI 3.0.x, 3.1.x, and 3.2.x"
        )

    version = data.get("openapi")
    if not isinstance(version, str) or not (
        version.startswith("3.0") or version.startswith("3.1") or version.startswith("3.2")
    ):
        raise OpenAPILoadError(
            f"{target}: missing or unsupported 'openapi' version ({version!r}); expected 3.0.x, 3.1.x, or 3.2.x"
        )

    return LoadedSpec(
        target=target,
        fmt=fmt,
        openapi_version=version,
        raw=data,
        line_map=line_map,
    )


def load_spec_file(path: Path, input_format: str = "auto") -> LoadedSpec:
    text = path.read_text(encoding="utf-8")
    return load_spec_text(text, target=str(path), input_format=input_format)
