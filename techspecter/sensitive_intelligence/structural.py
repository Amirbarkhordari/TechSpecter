"""Lightweight JavaScript/JSON structural extraction (SI-R3).

Intentionally not a full JavaScript AST. Supports balanced object extraction and
nested string-property walking with bounded depth/size. Unsupported syntax fails
safely without inventing confirmed findings.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

MAX_OBJECT_CHARS = 500_000
MAX_NESTING_DEPTH = 32
MAX_WALK_NODES = 8_000
MAX_SNIPPETS = 200

_LHS_MARKERS: tuple[re.Pattern[str], ...] = (
    re.compile(r"window\.__NEXT_DATA__\s*=\s*\{", re.S),
    re.compile(r"window\.__INITIAL_STATE__\s*=\s*\{", re.S),
    re.compile(r"window\.__ENV__\s*=\s*\{", re.S),
    re.compile(r"window\.config\s*=\s*\{", re.S),
    re.compile(r"runtimeConfig\s*=\s*\{", re.S),
    re.compile(r"(?<![\w.])__NEXT_DATA__\s*=\s*\{", re.S),
    re.compile(r"(?:const|let|var)\s+\w+\s*=\s*\{", re.S),
)

_NEXT_DATA_SCRIPT = re.compile(
    r"""<script[^>]*\bid\s*=\s*['"]__NEXT_DATA__['"][^>]*>(.*?)</script>""",
    re.I | re.S,
)

_SENSITIVE_KEY = re.compile(
    r"(?:token|secret|password|passwd|pwd|api[_-]?key|credential|auth|"
    r"client[_-]?id|client[_-]?secret|username|private[_-]?key|access[_-]?key)",
    re.I,
)

_DESTRUCTURE = re.compile(
    r"""(?:const|let|var)\s*\{\s*([A-Za-z0-9_$,\s]+)\s*\}\s*=\s*([A-Za-z_$][\w.$]*)""",
    re.S,
)


@dataclass(frozen=True, slots=True)
class StructuralProperty:
    """A string property discovered inside a nested object literal."""

    key_path: str
    key: str
    value: str
    depth: int


@dataclass(frozen=True, slots=True)
class DestructureBinding:
    """Supported destructuring pattern (names only — no unresolved values)."""

    names: tuple[str, ...]
    source_name: str
    span: str


def extract_balanced_object(content: str, open_brace_index: int) -> str | None:
    """Extract a ``{...}`` span starting at ``open_brace_index`` with string awareness."""
    if open_brace_index < 0 or open_brace_index >= len(content) or content[open_brace_index] != "{":
        return None

    depth = 0
    i = open_brace_index
    n = len(content)
    in_single = False
    in_double = False
    in_template = False
    in_line_comment = False
    in_block_comment = False
    escape = False

    while i < n:
        if i - open_brace_index > MAX_OBJECT_CHARS:
            return None
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue

        if in_single or in_double or in_template:
            if escape:
                escape = False
                i += 1
                continue
            if ch == "\\":
                escape = True
                i += 1
                continue
            if in_single and ch == "'":
                in_single = False
            elif in_double and ch == '"':
                in_double = False
            elif in_template and ch == "`":
                in_template = False
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "`":
            in_template = True
            i += 1
            continue

        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return content[open_brace_index : i + 1]
        i += 1
    return None


def find_assignment_objects(content: str) -> list[str]:
    """Find object literals assigned to known config / local LHS markers."""
    results: list[str] = []
    seen: set[str] = set()
    for pattern in _LHS_MARKERS:
        for match in pattern.finditer(content):
            brace_at = match.end() - 1
            obj = extract_balanced_object(content, brace_at)
            if not obj or obj in seen:
                continue
            seen.add(obj)
            results.append(obj)
            if len(results) >= MAX_SNIPPETS:
                return results
    return results


def extract_next_data_script_json(content: str) -> list[str]:
    """Extract JSON payloads from ``<script id="__NEXT_DATA__">`` tags."""
    payloads: list[str] = []
    for match in _NEXT_DATA_SCRIPT.finditer(content):
        raw = match.group(1).strip()
        if not raw or len(raw) > MAX_OBJECT_CHARS:
            continue
        payloads.append(raw)
        if len(payloads) >= MAX_SNIPPETS:
            break
    return payloads


def walk_json_sensitive_values(raw: str) -> list[str]:
    """Flatten JSON object values into inspectable strings (bounded)."""
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return []
    out: list[str] = []
    nodes = 0

    def walk(value: object, path: str, depth: int) -> None:
        nonlocal nodes
        if nodes >= MAX_WALK_NODES or depth > MAX_NESTING_DEPTH:
            return
        nodes += 1
        if isinstance(value, dict):
            for key, nested in value.items():
                key_path = f"{path}.{key}" if path else str(key)
                if isinstance(nested, (dict, list)):
                    walk(nested, key_path, depth + 1)
                elif _SENSITIVE_KEY.search(str(key)):
                    out.append(f"{key_path}={nested!r}")
                elif isinstance(nested, str) and len(nested) >= 8:
                    out.append(str(nested))
        elif isinstance(value, list):
            for index, nested in enumerate(value):
                walk(nested, f"{path}[{index}]", depth + 1)
        elif isinstance(value, str) and _SENSITIVE_KEY.search(path):
            out.append(str(value))

    try:
        walk(parsed, "", 0)
    except RecursionError:
        return out
    return out


def extract_js_string_properties(object_text: str) -> list[StructuralProperty]:
    """Extract nested string properties from a JS/JSON object literal.

    Handles quoted and bare keys with quoted string values. Does not evaluate
    expressions, template interpolations, or unresolved identifiers.
    """
    if not object_text or object_text[0] != "{":
        return []

    props: list[StructuralProperty] = []
    stack: list[str] = []
    i = 0
    n = min(len(object_text), MAX_OBJECT_CHARS)
    nodes = 0

    def skip_ws(pos: int) -> int:
        while pos < n and object_text[pos] in " \t\r\n":
            pos += 1
        return pos

    def read_string(pos: int) -> tuple[str, int] | None:
        if pos >= n or object_text[pos] not in "'\"`":
            return None
        quote = object_text[pos]
        pos += 1
        chars: list[str] = []
        escape = False
        while pos < n:
            ch = object_text[pos]
            if escape:
                chars.append(ch)
                escape = False
                pos += 1
                continue
            if ch == "\\":
                escape = True
                pos += 1
                continue
            if ch == quote:
                return "".join(chars), pos + 1
            # Do not treat interpolated template segments as resolved secrets.
            if quote == "`" and ch == "$" and pos + 1 < n and object_text[pos + 1] == "{":
                return None
            chars.append(ch)
            pos += 1
        return None

    def read_ident(pos: int) -> tuple[str, int] | None:
        if pos >= n or not (object_text[pos].isalpha() or object_text[pos] in "_$"):
            return None
        start = pos
        pos += 1
        while pos < n and (object_text[pos].isalnum() or object_text[pos] in "_$"):
            pos += 1
        return object_text[start:pos], pos

    while i < n and nodes < MAX_WALK_NODES:
        i = skip_ws(i)
        if i >= n:
            break
        ch = object_text[i]
        if ch == "{":
            if not stack:
                stack.append("$")
            i += 1
            continue
        if ch == "}":
            if stack:
                stack.pop()
            i += 1
            continue
        if ch == "[":
            # Skip arrays lightly (bracket-balanced) without associating keys.
            depth = 1
            i += 1
            in_str = False
            quote = ""
            escape = False
            while i < n and depth:
                c = object_text[i]
                if in_str:
                    if escape:
                        escape = False
                    elif c == "\\":
                        escape = True
                    elif c == quote:
                        in_str = False
                    i += 1
                    continue
                if c in "'\"`":
                    in_str = True
                    quote = c
                    i += 1
                    continue
                if c == "[":
                    depth += 1
                elif c == "]":
                    depth -= 1
                i += 1
            continue
        if ch == ",":
            i += 1
            continue

        key: str | None = None
        str_key = read_string(i)
        if str_key is not None:
            key, i = str_key
        else:
            ident = read_ident(i)
            if ident is not None:
                key, i = ident
            else:
                i += 1
                continue

        i = skip_ws(i)
        if i >= n or object_text[i] != ":":
            continue
        i += 1
        i = skip_ws(i)
        if i >= n:
            break

        if object_text[i] == "{":
            stack.append(key)
            nodes += 1
            if len(stack) > MAX_NESTING_DEPTH:
                return props
            continue

        value_str = read_string(i)
        if value_str is not None:
            value, i = value_str
            path_parts = [part for part in stack if part != "$"] + [key]
            props.append(
                StructuralProperty(
                    key_path=".".join(path_parts),
                    key=key,
                    value=value,
                    depth=max(0, len(path_parts) - 1),
                )
            )
            nodes += 1
            continue

        # Skip unresolved expressions / identifiers (not confirmed values).
        while i < n and object_text[i] not in ",}":
            if object_text[i] in "'\"`":
                skipped = read_string(i)
                if skipped is None:
                    i += 1
                else:
                    i = skipped[1]
            else:
                i += 1
    return props


def find_destructure_bindings(content: str) -> list[DestructureBinding]:
    """Recognize simple ``const { a, b } = source`` patterns (names only)."""
    bindings: list[DestructureBinding] = []
    for match in _DESTRUCTURE.finditer(content):
        names = tuple(
            part.strip()
            for part in match.group(1).split(",")
            if part.strip() and re.fullmatch(r"[A-Za-z_$][\w$]*", part.strip())
        )
        if not names:
            continue
        bindings.append(
            DestructureBinding(
                names=names,
                source_name=match.group(2),
                span=match.group(0)[:200],
            )
        )
        if len(bindings) >= MAX_SNIPPETS:
            break
    return bindings


def structural_snippets_from_object(object_text: str) -> list[str]:
    """Build detector-facing snippets from a balanced object literal."""
    snippets: list[str] = []
    # Prefer JSON walk when valid.
    snippets.extend(walk_json_sensitive_values(object_text))
    # Always attempt JS-like property walk for unquoted keys / minified objects.
    for prop in extract_js_string_properties(object_text):
        if _SENSITIVE_KEY.search(prop.key) or _SENSITIVE_KEY.search(prop.key_path):
            snippets.append(f'{prop.key_path}: "{prop.value}"')
        elif len(prop.value) >= 8:
            snippets.append(prop.value)
    # Keep a truncated raw object for regex detectors when small enough.
    if len(object_text) <= 8_000:
        snippets.append(object_text)
    return snippets
