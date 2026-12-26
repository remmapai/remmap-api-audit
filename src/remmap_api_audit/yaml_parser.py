"""Pure-Python stdlib YAML 1.2 parser with line-number tracking for OpenAPI specs.

Supports:
- Block mappings and sequences (including compact '- key: val' items)
- Flow mappings ({...}) and flow sequences ([...]), including multi-line flow collections
- Single- and double-quoted strings with escapes
- Block scalars (|, |-, |+, >, >-, >+ with optional indent indicators)
- Anchors (&name), aliases (*name), and merge keys (<<: *name or <<: [*a, *b])
- Comments, blank lines, document markers (---, ...), and %YAML directives
- JSON Pointer -> 1-based line number map
"""

from __future__ import annotations

import copy
import re
from typing import Any


class YAMLParseError(ValueError):
    """Raised when YAML input cannot be parsed."""

    def __init__(self, message: str, line: int | None = None) -> None:
        self.line = line
        prefix = f"YAML parse error at line {line}: " if line is not None else "YAML parse error: "
        super().__init__(prefix + message)


def _escape_ptr(token: str) -> str:
    return str(token).replace("~", "~0").replace("/", "~1")


def _join_ptr(base: str, token: str | int) -> str:
    return f"{base}/{_escape_ptr(str(token))}"


_INT_RE = re.compile(r"^[+-]?(?:0|[1-9][0-9]*)$")
_HEX_RE = re.compile(r"^0x[0-9a-fA-F]+$")
_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$|^[+-]?[0-9]+[eE][+-]?[0-9]+$")
_ANCHOR_PREFIX_RE = re.compile(r"^&([A-Za-z0-9_.\-]+)(?:\s+(.*))?$")
_ALIAS_RE = re.compile(r"^\*([A-Za-z0-9_.\-]+)$")
_BLOCK_SCALAR_RE = re.compile(r"^([|>])([+-]?)([1-9]?)([+-]?)$")
_TAG_PREFIX_RE = re.compile(r"^![A-Za-z0-9_!/:.\-]+\s*(.*)$")


def _strip_comment(text: str) -> str:
    """Strip an unquoted trailing '# ...' comment (must be preceded by whitespace or start)."""
    in_single = False
    in_double = False
    escaped = False
    for i, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "#" and (i == 0 or text[i - 1].isspace()):
            return text[:i].rstrip()
    return text.rstrip()


def _unescape_double_quoted(raw: str) -> str:
    out: list[str] = []
    i = 0
    n = len(raw)
    escapes = {
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "\\": "\\",
        '"': '"',
        "/": "/",
        "b": "\b",
        "f": "\f",
        "0": "\0",
        " ": " ",
    }
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
            if nxt == "u" and i + 5 < n:
                try:
                    out.append(chr(int(raw[i + 2 : i + 6], 16)))
                    i += 6
                    continue
                except ValueError:
                    pass
            if nxt == "x" and i + 3 < n:
                try:
                    out.append(chr(int(raw[i + 2 : i + 4], 16)))
                    i += 4
                    continue
                except ValueError:
                    pass
            out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _parse_scalar(raw: str, *, force_str: bool = False) -> Any:
    s = raw.strip()
    if not s:
        return None
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return _unescape_double_quoted(s[1:-1])
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if force_str:
        return s
    low = s.lower()
    if low in ("null", "~"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if _INT_RE.match(s):
        try:
            return int(s)
        except ValueError:
            return s
    if _HEX_RE.match(s):
        try:
            return int(s, 16)
        except ValueError:
            return s
    if _FLOAT_RE.match(s):
        try:
            return float(s)
        except ValueError:
            return s
    return s


def _find_mapping_colon(text: str) -> int:
    """Return index of the key/value separating ':' outside quotes and flow brackets, or -1."""
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    n = len(text)
    for i, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    escaped = True
                else:
                    in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth = max(0, depth - 1)
        elif ch == ":" and depth == 0:
            if i + 1 == n or text[i + 1].isspace():
                return i
    return -1


def _split_flow_items(text: str) -> list[str]:
    """Split comma-separated items inside a flow sequence or mapping."""
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    n = len(text)
    for i, ch in enumerate(text):
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            buf.append(ch)
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    escaped = True
                else:
                    in_single = False
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
        elif ch == "'":
            in_single = True
            buf.append(ch)
        elif ch in "[{":
            depth += 1
            buf.append(ch)
        elif ch in "]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            items.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _flow_balanced(text: str) -> bool:
    """Return True if all flow brackets/braces in text are closed."""
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    n = len(text)
    for i, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    escaped = True
                else:
                    in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
    return depth <= 0 and not in_single and not in_double


class _YAMLParser:
    def __init__(self, text: str) -> None:
        self.raw_lines = text.splitlines()
        self.n = len(self.raw_lines)
        self.idx = 0
        self.anchors: dict[str, Any] = {}
        self.line_map: dict[str, int] = {}

    def _peek_significant(self) -> tuple[int, int, str] | None:
        """Return (line_idx, indent, stripped_content_without_comment) for next significant line."""
        j = self.idx
        while j < self.n:
            raw = self.raw_lines[j]
            stripped = raw.lstrip(" ")
            if not stripped or stripped.startswith("#"):
                j += 1
                continue
            if stripped.startswith("%YAML") or stripped.startswith("%TAG"):
                j += 1
                continue
            if stripped == "---" or stripped.startswith("--- "):
                j += 1
                continue
            if stripped == "...":
                return None
            indent = len(raw) - len(stripped)
            content = _strip_comment(stripped)
            if not content:
                j += 1
                continue
            return (j, indent, content)
        return None

    def _skip_insignificant(self) -> None:
        while self.idx < self.n:
            raw = self.raw_lines[self.idx]
            stripped = raw.lstrip(" ")
            if not stripped or stripped.startswith("#") or stripped.startswith("%YAML") or stripped.startswith("%TAG"):
                self.idx += 1
                continue
            if stripped == "---" or stripped.startswith("--- "):
                self.idx += 1
                continue
            break

    def _collect_flow(self, first_text: str, start_line: int) -> str:
        buf = [first_text]
        while not _flow_balanced(" ".join(buf)):
            if self.idx >= self.n:
                raise YAMLParseError("unterminated flow collection", start_line)
            nxt = _strip_comment(self.raw_lines[self.idx].strip())
            self.idx += 1
            if nxt:
                buf.append(nxt)
        return " ".join(buf)

    def _parse_flow(self, text: str, line_no: int, ptr: str) -> Any:
        s = text.strip()
        anchor: str | None = None
        m = _ANCHOR_PREFIX_RE.match(s)
        if m:
            anchor = m.group(1)
            s = (m.group(2) or "").strip()
        if s.startswith("!"):
            tm = _TAG_PREFIX_RE.match(s)
            if tm:
                s = tm.group(1).strip()
        am = _ALIAS_RE.match(s)
        if am:
            name = am.group(1)
            if name not in self.anchors:
                raise YAMLParseError(f"undefined alias *{name}", line_no)
            return copy.deepcopy(self.anchors[name])

        if s.startswith("[") and s.endswith("]"):
            inner = s[1:-1].strip()
            res_list: list[Any] = []
            if inner:
                for i, item in enumerate(_split_flow_items(inner)):
                    item_ptr = _join_ptr(ptr, i)
                    self.line_map[item_ptr] = line_no
                    res_list.append(self._parse_flow(item, line_no, item_ptr))
            if anchor:
                self.anchors[anchor] = copy.deepcopy(res_list)
            return res_list

        if s.startswith("{") and s.endswith("}"):
            inner = s[1:-1].strip()
            res_dict: dict[str, Any] = {}
            if inner:
                for item in _split_flow_items(inner):
                    ci = _find_mapping_colon(item)
                    if ci < 0:
                        raise YAMLParseError(f"expected ':' in flow mapping entry {item!r}", line_no)
                    k_raw = item[:ci].strip()
                    v_raw = item[ci + 1 :].strip()
                    key = str(_parse_scalar(k_raw, force_str=True))
                    val_ptr = _join_ptr(ptr, key)
                    self.line_map[val_ptr] = line_no
                    val = self._parse_flow(v_raw, line_no, val_ptr) if v_raw else None
                    if key == "<<":
                        self._apply_merge(res_dict, val)
                    else:
                        res_dict[key] = val
            if anchor:
                self.anchors[anchor] = copy.deepcopy(res_dict)
            return res_dict

        val = _parse_scalar(s)
        if anchor:
            self.anchors[anchor] = copy.deepcopy(val)
        return val

    def _apply_merge(self, target: dict[str, Any], value: Any) -> None:
        if isinstance(value, dict):
            for k, v in value.items():
                if k not in target:
                    target[k] = copy.deepcopy(v)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    for k, v in item.items():
                        if k not in target:
                            target[k] = copy.deepcopy(v)

    def _parse_block_scalar(self, header: str, parent_indent: int) -> str:
        m = _BLOCK_SCALAR_RE.match(header.strip())
        if not m:
            return header
        style = m.group(1)
        chomp = m.group(2) or m.group(4) or ""
        explicit_indent = int(m.group(3)) if m.group(3) else None

        collected: list[str] = []
        block_indent: int | None = (parent_indent + explicit_indent) if explicit_indent else None

        while self.idx < self.n:
            raw = self.raw_lines[self.idx]
            if not raw.strip():
                collected.append("")
                self.idx += 1
                continue
            ind = len(raw) - len(raw.lstrip(" "))
            if block_indent is None:
                if ind <= parent_indent:
                    break
                block_indent = ind
            elif ind < block_indent:
                break
            collected.append(raw[block_indent:])
            self.idx += 1

        # Trim trailing blank lines for chomping calculation
        trailing_empty = 0
        while collected and collected[-1] == "":
            collected.pop()
            trailing_empty += 1

        if style == "|":
            body = "\n".join(collected)
        else:
            # Folded scalar '>'
            parts: list[str] = []
            for i, line in enumerate(collected):
                if i == 0:
                    parts.append(line)
                elif line == "":
                    parts.append("\n")
                elif collected[i - 1] == "":
                    parts.append(line)
                elif line.startswith(" ") or collected[i - 1].startswith(" "):
                    parts.append("\n" + line)
                else:
                    parts.append(" " + line)
            body = "".join(parts)

        if chomp == "-":
            return body
        if chomp == "+":
            return body + ("\n" * (trailing_empty + (1 if collected else 0)))
        return body + ("\n" if collected else "")

    def _parse_value_inline_or_nested(
        self,
        val_raw: str,
        line_no: int,
        parent_indent: int,
        ptr: str,
    ) -> Any:
        s = val_raw.strip()
        anchor: str | None = None
        m = _ANCHOR_PREFIX_RE.match(s)
        if m:
            anchor = m.group(1)
            s = (m.group(2) or "").strip()
        if s.startswith("!"):
            tm = _TAG_PREFIX_RE.match(s)
            if tm:
                s = tm.group(1).strip()

        if not s:
            nxt = self._peek_significant()
            if nxt is None:
                val = None
            else:
                _, nxt_indent, nxt_content = nxt
                is_seq = nxt_content == "-" or nxt_content.startswith("- ")
                if nxt_indent > parent_indent or (is_seq and nxt_indent == parent_indent):
                    val = self.parse_node(nxt_indent, ptr)
                else:
                    val = None
            if anchor:
                self.anchors[anchor] = copy.deepcopy(val)
            return val

        am = _ALIAS_RE.match(s)
        if am:
            name = am.group(1)
            if name not in self.anchors:
                raise YAMLParseError(f"undefined alias *{name}", line_no)
            val = copy.deepcopy(self.anchors[name])
            if anchor:
                self.anchors[anchor] = copy.deepcopy(val)
            return val

        if _BLOCK_SCALAR_RE.match(s):
            val = self._parse_block_scalar(s, parent_indent)
            if anchor:
                self.anchors[anchor] = copy.deepcopy(val)
            return val

        if s[0] in "[{":
            flow_text = self._collect_flow(s, line_no)
            val = self._parse_flow(flow_text, line_no, ptr)
            if anchor:
                self.anchors[anchor] = copy.deepcopy(val)
            return val

        val = _parse_scalar(s)
        if anchor:
            self.anchors[anchor] = copy.deepcopy(val)
        return val

    def parse_node(self, min_indent: int, ptr: str) -> Any:
        peek = self._peek_significant()
        if peek is None:
            return None
        line_idx, indent, content = peek
        if indent < min_indent:
            return None
        if content == "-" or content.startswith("- "):
            return self._parse_sequence(indent, ptr)
        if content[0] in "[{":
            self.idx = line_idx + 1
            flow_text = self._collect_flow(content, line_idx + 1)
            return self._parse_flow(flow_text, line_idx + 1, ptr)
        if _find_mapping_colon(content) >= 0:
            return self._parse_mapping(indent, ptr)
        self.idx = line_idx + 1
        return _parse_scalar(content)

    def _parse_sequence(self, seq_indent: int, ptr: str) -> list[Any]:
        items: list[Any] = []
        while True:
            peek = self._peek_significant()
            if peek is None:
                break
            line_idx, indent, content = peek
            if indent != seq_indent or not (content == "-" or content.startswith("- ")):
                break
            self.idx = line_idx + 1
            line_no = line_idx + 1
            item_ptr = _join_ptr(ptr, len(items))
            self.line_map[item_ptr] = line_no

            rest = content[1:].lstrip(" ") if len(content) > 1 else ""
            if not rest:
                nxt = self._peek_significant()
                if nxt is not None and nxt[1] > seq_indent:
                    items.append(self.parse_node(nxt[1], item_ptr))
                else:
                    items.append(None)
                continue

            # Check for compact mapping inside sequence item: '- key: val'
            ci = _find_mapping_colon(rest)
            if ci >= 0 and not rest.startswith("{") and not rest.startswith("["):
                item_indent = seq_indent + (len(content) - len(rest))
                k_raw = rest[:ci].strip()
                v_raw = rest[ci + 1 :].strip()
                key = str(_parse_scalar(k_raw, force_str=True))
                entry: dict[str, Any] = {}
                key_ptr = _join_ptr(item_ptr, key)
                self.line_map[key_ptr] = line_no
                val = self._parse_value_inline_or_nested(v_raw, line_no, item_indent, key_ptr)
                if key == "<<":
                    self._apply_merge(entry, val)
                else:
                    entry[key] = val
                # Continue reading additional keys at item_indent
                self._parse_mapping_into(entry, item_indent, item_ptr)
                items.append(entry)
                continue

            # Check for nested sequence on same line: '- - foo'
            if rest == "-" or rest.startswith("- "):
                # Rare inline nested sequence
                sub_val = self._parse_value_inline_or_nested(rest[1:].strip(), line_no, seq_indent + 2, _join_ptr(item_ptr, 0))
                items.append([sub_val])
                continue

            val = self._parse_value_inline_or_nested(rest, line_no, seq_indent, item_ptr)
            items.append(val)
        return items

    def _parse_mapping(self, map_indent: int, ptr: str) -> dict[str, Any]:
        result: dict[str, Any] = {}
        self._parse_mapping_into(result, map_indent, ptr)
        return result

    def _parse_mapping_into(self, result: dict[str, Any], map_indent: int, ptr: str) -> None:
        while True:
            peek = self._peek_significant()
            if peek is None:
                break
            line_idx, indent, content = peek
            if indent != map_indent:
                break
            if content == "-" or content.startswith("- "):
                break
            ci = _find_mapping_colon(content)
            if ci < 0:
                break
            self.idx = line_idx + 1
            line_no = line_idx + 1
            k_raw = content[:ci].strip()
            v_raw = content[ci + 1 :].strip()
            key = str(_parse_scalar(k_raw, force_str=True))
            key_ptr = _join_ptr(ptr, key)
            self.line_map[key_ptr] = line_no
            val = self._parse_value_inline_or_nested(v_raw, line_no, map_indent, key_ptr)
            if key == "<<":
                self._apply_merge(result, val)
            else:
                result[key] = val


def parse_yaml_with_lines(text: str) -> tuple[Any, dict[str, int]]:
    """Parse YAML text and return (data, pointer_to_line_map)."""
    parser = _YAMLParser(text)
    parser._skip_insignificant()
    data = parser.parse_node(0, "")
    return data, parser.line_map


def parse_yaml(text: str) -> Any:
    """Parse YAML text into Python objects."""
    data, _ = parse_yaml_with_lines(text)
    return data
