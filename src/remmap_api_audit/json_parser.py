"""JSON loader with JSON Pointer -> 1-based line number tracking."""

from __future__ import annotations

import json
from typing import Any


def _escape_ptr(token: str) -> str:
    return str(token).replace("~", "~0").replace("/", "~1")


def _join_ptr(base: str, token: str | int) -> str:
    return f"{base}/{_escape_ptr(str(token))}"


def _build_json_line_map(text: str) -> dict[str, int]:
    """Scan valid JSON text and record 1-based line numbers for object keys and array items."""
    line_map: dict[str, int] = {}
    n = len(text)
    i = 0
    line = 1

    def skip_ws() -> None:
        nonlocal i, line
        while i < n:
            ch = text[i]
            if ch == "\n":
                line += 1
                i += 1
            elif ch in " \t\r":
                i += 1
            else:
                break

    def read_string() -> str:
        nonlocal i, line
        start = i
        i += 1  # opening quote
        while i < n:
            ch = text[i]
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                i += 1
                return json.loads(text[start:i])
            if ch == "\n":
                line += 1
            i += 1
        return ""

    def scan_value(ptr: str) -> None:
        nonlocal i, line
        skip_ws()
        if i >= n:
            return
        ch = text[i]
        if ptr and ptr not in line_map:
            line_map[ptr] = line
        if ch == "{":
            i += 1
            skip_ws()
            if i < n and text[i] == "}":
                i += 1
                return
            while i < n:
                skip_ws()
                if i >= n or text[i] != '"':
                    break
                key_line = line
                key = read_string()
                key_ptr = _join_ptr(ptr, key)
                line_map[key_ptr] = key_line
                skip_ws()
                if i < n and text[i] == ":":
                    i += 1
                scan_value(key_ptr)
                skip_ws()
                if i < n and text[i] == ",":
                    i += 1
                    continue
                if i < n and text[i] == "}":
                    i += 1
                    break
                break
        elif ch == "[":
            i += 1
            skip_ws()
            if i < n and text[i] == "]":
                i += 1
                return
            idx = 0
            while i < n:
                skip_ws()
                item_ptr = _join_ptr(ptr, idx)
                line_map[item_ptr] = line
                scan_value(item_ptr)
                idx += 1
                skip_ws()
                if i < n and text[i] == ",":
                    i += 1
                    continue
                if i < n and text[i] == "]":
                    i += 1
                    break
                break
        elif ch == '"':
            read_string()
        else:
            while i < n and text[i] not in ",}] \t\r\n":
                i += 1

    scan_value("")
    return line_map


def parse_json_with_lines(text: str) -> tuple[Any, dict[str, int]]:
    """Parse JSON text and return (data, pointer_to_line_map)."""
    data = json.loads(text)
    line_map = _build_json_line_map(text)
    return data, line_map
