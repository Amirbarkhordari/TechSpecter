"""Conservative local dataflow-light secret recovery (SI-R6, experimental).

Resolves only unambiguous same-function / same-block literal aliases and
literal+alias concatenations. Does not execute JavaScript, track across
functions/assets, or invent runtime values.

Recovered values are evidence only when they match a known secret shape.
Candidate validation remains mandatory.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum

from techspecter.sensitive_intelligence.known_shapes import (
    MAX_CONCAT_COMBINED_CHARS,
    MAX_CONCAT_FRAGMENTS,
    KnownSecretShape,
    match_known_secret_shape,
)

# ---------------------------------------------------------------------------
# Hard bounds (documented in SI docs)
# ---------------------------------------------------------------------------
MAX_ASSET_CHARS = 500_000
MAX_DECLARATIONS_PER_SCOPE = 200
MAX_ALIAS_CHAIN_DEPTH = 4
MAX_SCOPE_NESTING = 16
MAX_FUNCTION_SPANS = 64
MAX_RECOVERIES = 100

_IDENT = r"[A-Za-z_$][\w$]*"

_FUNCTION_HEAD = re.compile(
    rf"""(?:
        function\s+(?:{_IDENT}\s*)?\([^)]*\)\s*\{{
        | (?:const|let|var)\s+{_IDENT}\s*=\s*(?:async\s*)?function\s*\([^)]*\)\s*\{{
        | (?:const|let|var)\s+{_IDENT}\s*=\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{{
        | (?:async\s+)?\([^)]*\)\s*=>\s*\{{
    )""",
    re.VERBOSE,
)

_DECL = re.compile(
    rf"""\b(?P<kind>const|let|var)\s+(?P<name>{_IDENT})\s*=\s*(?P<rhs>[^;\n]+)""",
)

_SENSITIVE_LHS = re.compile(
    r"""\b(?P<lhs>password|passwd|pwd|token|secret|api[_-]?key|apikey|client_secret|
         access_key|secret_key|authorization|sid|aws_secret_access_key)\b
         \s*[:=]\s*(?P<rhs>[^;\n,}]+)""",
    re.I | re.VERBOSE,
)

_RUNTIME_RHS = re.compile(
    r"""^(?:
        process\.env\b |
        import\.meta\.env\b |
        window\.[A-Za-z_$][\w.$]* |
        globalThis\.[A-Za-z_$][\w.$]* |
        this\.[A-Za-z_$][\w.$]* |
        [A-Za-z_$][\w.$]*\([^)]*\) |
        `[^`]*\$\{{
    )""",
    re.I | re.VERBOSE,
)

_LITERAL = re.compile(r"""^(['\"])((?:\\.|[^\\])*?)\1$""")
_IDENT_ONLY = re.compile(rf"^{_IDENT}$")
_REASSIGN = re.compile(rf"({_IDENT})\s*=(?!=)")


class RecoveryKind(StrEnum):
    """How a value was recovered."""

    LOCAL_LITERAL_ALIAS = "local_literal_alias"
    LOCAL_ALIAS_CONCAT = "local_alias_concat"


@dataclass(frozen=True, slots=True)
class DataflowRecovery:
    """A bounded local recovery that matches a known secret shape."""

    kind: RecoveryKind
    resolved_value: str
    shape: KnownSecretShape
    use_start: int
    use_end: int
    declaration_offsets: tuple[int, ...]
    evidence: str
    binding_name: str


@dataclass(slots=True)
class _Binding:
    name: str
    kind: str  # const|let|var
    offset: int
    rhs_raw: str
    scope_id: int
    invalidated: bool = False


@dataclass(slots=True)
class _ScopeFrame:
    scope_id: int
    bindings: dict[str, _Binding] = field(default_factory=dict)


def find_dataflow_known_secrets(content: str) -> list[DataflowRecovery]:
    """Recover known-shape secrets via conservative local alias/concat analysis."""
    if not content or len(content) > MAX_ASSET_CHARS:
        return []

    recoveries: list[DataflowRecovery] = []
    seen: set[tuple[str, int]] = set()

    for span_start, span_end in _iter_analysis_spans(content):
        if len(recoveries) >= MAX_RECOVERIES:
            break
        segment = content[span_start:span_end]
        for item in _analyze_span(segment, base_offset=span_start):
            key = (item.resolved_value, item.use_start)
            if key in seen:
                continue
            seen.add(key)
            recoveries.append(item)
            if len(recoveries) >= MAX_RECOVERIES:
                break
    return recoveries


def _iter_analysis_spans(content: str) -> list[tuple[int, int]]:
    """Yield (start, end) spans for top-level and function bodies."""
    spans: list[tuple[int, int]] = [(0, len(content))]

    for match in _FUNCTION_HEAD.finditer(content):
        if len(spans) > MAX_FUNCTION_SPANS:
            break
        brace = content.find("{", match.start())
        if brace < 0:
            continue
        body = _extract_balanced(content, brace)
        if body is None:
            continue
        inner_start = brace + 1
        inner_end = brace + len(body) - 1
        if inner_end > inner_start:
            spans.append((inner_start, inner_end))
    return spans


def _analyze_span(segment: str, *, base_offset: int) -> list[DataflowRecovery]:
    frames: list[_ScopeFrame] = [_ScopeFrame(scope_id=0)]
    next_scope = 1
    function_bindings: dict[str, _Binding] = {}
    decl_count = 0
    recoveries: list[DataflowRecovery] = []

    i = 0
    n = len(segment)
    while i < n and decl_count <= MAX_DECLARATIONS_PER_SCOPE:
        ch = segment[i]
        if ch == "{":
            if len(frames) < MAX_SCOPE_NESTING:
                frames.append(_ScopeFrame(scope_id=next_scope))
                next_scope += 1
            i += 1
            continue
        if ch == "}":
            if len(frames) > 1:
                frames.pop()
            i += 1
            continue

        decl = _DECL.match(segment, i)
        if decl is not None:
            name = decl.group("name")
            kind = decl.group("kind")
            rhs = decl.group("rhs").strip().rstrip(",").strip()
            binding = _Binding(
                name=name,
                kind=kind,
                offset=base_offset + decl.start(),
                rhs_raw=rhs,
                scope_id=frames[-1].scope_id,
            )
            if kind == "var":
                existing = function_bindings.get(name)
                if existing is not None and not existing.invalidated:
                    existing.invalidated = True
                else:
                    function_bindings[name] = binding
            else:
                current = frames[-1].bindings
                existing = current.get(name)
                if existing is not None and not existing.invalidated:
                    existing.invalidated = True
                else:
                    current[name] = binding
            # Resolve secretish declarations immediately (block frames may pop later).
            if _secretish_name(name) and not binding.invalidated:
                recovered = _recover_binding(
                    binding,
                    frames=frames,
                    function_bindings=function_bindings,
                    content_segment=segment,
                    base_offset=base_offset,
                )
                if recovered is not None:
                    recoveries.append(recovered)
            decl_count += 1
            i = decl.end()
            continue

        # Reassignment invalidates let/var/const bindings for safety.
        if _looks_like_reassignment(segment, i):
            reassign = _REASSIGN.match(segment, i)
            if reassign is not None:
                name = reassign.group(1)
                existing = _lookup(name, frames, function_bindings)
                if existing is not None:
                    existing.invalidated = True
                # Skip past the identifier so we do not re-match endlessly.
                i += len(name)
                continue

        use = _SENSITIVE_LHS.match(segment, i)
        if use is not None:
            rhs = use.group("rhs").strip().rstrip(",").strip()
            recovered = _recover_rhs(
                rhs,
                frames=frames,
                function_bindings=function_bindings,
                use_offset=base_offset + use.start(),
                use_end=base_offset + use.end(),
                content_segment=segment,
                base_offset=base_offset,
                binding_hint=use.group("lhs"),
            )
            if recovered is not None:
                recoveries.append(recovered)
            i = use.end()
            continue

        i += 1

    return recoveries


def _recover_binding(
    binding: _Binding,
    *,
    frames: list[_ScopeFrame],
    function_bindings: dict[str, _Binding],
    content_segment: str,
    base_offset: int,
) -> DataflowRecovery | None:
    resolved, kind, decl_offs = _resolve_expression(
        binding.rhs_raw,
        frames=frames,
        function_bindings=function_bindings,
        depth=0,
        seen=set(),
        require_before_offset=binding.offset + 1,
    )
    if resolved is None or kind is None:
        return None
    shape = match_known_secret_shape(resolved)
    if shape is None:
        return None
    start = binding.offset - base_offset
    end = min(len(content_segment), start + len(binding.name) + len(binding.rhs_raw) + 16)
    evidence = content_segment[max(0, start - 20) : min(len(content_segment), end + 20)]
    return DataflowRecovery(
        kind=kind,
        resolved_value=resolved,
        shape=shape,
        use_start=binding.offset,
        use_end=base_offset + end,
        declaration_offsets=tuple(sorted({binding.offset, *decl_offs})),
        evidence=evidence,
        binding_name=binding.name,
    )


def _looks_like_reassignment(segment: str, index: int) -> bool:
    prev = segment[max(0, index - 6) : index]
    if re.search(r"\b(?:const|let|var)\s*$", prev):
        return False
    return _REASSIGN.match(segment, index) is not None


def _recover_rhs(
    rhs: str,
    *,
    frames: list[_ScopeFrame],
    function_bindings: dict[str, _Binding],
    use_offset: int,
    use_end: int,
    content_segment: str,
    base_offset: int,
    binding_hint: str,
) -> DataflowRecovery | None:
    resolved, kind, decl_offs = _resolve_expression(
        rhs,
        frames=frames,
        function_bindings=function_bindings,
        depth=0,
        seen=set(),
        require_before_offset=use_offset,
    )
    if resolved is None or kind is None:
        return None
    shape = match_known_secret_shape(resolved)
    if shape is None:
        return None
    local_start = max(0, use_offset - base_offset - 20)
    local_end = min(len(content_segment), use_end - base_offset + 20)
    return DataflowRecovery(
        kind=kind,
        resolved_value=resolved,
        shape=shape,
        use_start=use_offset,
        use_end=use_end,
        declaration_offsets=tuple(sorted(decl_offs)),
        evidence=content_segment[local_start:local_end],
        binding_name=binding_hint,
    )


def _resolve_expression(
    rhs: str,
    *,
    frames: list[_ScopeFrame],
    function_bindings: dict[str, _Binding],
    depth: int,
    seen: set[str],
    require_before_offset: int,
) -> tuple[str | None, RecoveryKind | None, list[int]]:
    text = rhs.strip().rstrip(";,").strip()
    if not text or depth > MAX_ALIAS_CHAIN_DEPTH:
        return None, None, []

    if _RUNTIME_RHS.match(text):
        return None, None, []

    lit = _LITERAL.match(text)
    if lit is not None:
        return _unescape(lit.group(2)), RecoveryKind.LOCAL_LITERAL_ALIAS, []

    if _IDENT_ONLY.match(text):
        if text in seen:
            return None, None, []
        binding = _lookup(text, frames, function_bindings)
        if binding is None or binding.invalidated:
            return None, None, []
        if binding.offset >= require_before_offset:
            return None, None, []
        seen.add(text)
        value, kind, offs = _resolve_expression(
            binding.rhs_raw,
            frames=frames,
            function_bindings=function_bindings,
            depth=depth + 1,
            seen=seen,
            require_before_offset=binding.offset + 1,
        )
        if value is None:
            return None, None, []
        return value, RecoveryKind.LOCAL_LITERAL_ALIAS, [binding.offset, *offs]

    if "+" not in text:
        return None, None, []

    parts = [part.strip() for part in _split_concat(text)]
    if len(parts) < 2 or len(parts) > MAX_CONCAT_FRAGMENTS:
        return None, None, []

    fragments: list[str] = []
    offsets: list[int] = []
    used_alias = False
    for part in parts:
        if _RUNTIME_RHS.match(part):
            return None, None, []
        lit_part = _LITERAL.match(part)
        if lit_part is not None:
            fragments.append(_unescape(lit_part.group(2)))
            continue
        if _IDENT_ONLY.match(part):
            used_alias = True
            if part in seen:
                return None, None, []
            binding = _lookup(part, frames, function_bindings)
            if binding is None or binding.invalidated:
                return None, None, []
            if binding.offset >= require_before_offset:
                return None, None, []
            seen2 = set(seen)
            seen2.add(part)
            value, _, offs = _resolve_expression(
                binding.rhs_raw,
                frames=frames,
                function_bindings=function_bindings,
                depth=depth + 1,
                seen=seen2,
                require_before_offset=binding.offset + 1,
            )
            if value is None:
                return None, None, []
            fragments.append(value)
            offsets.extend([binding.offset, *offs])
            continue
        return None, None, []

    # Pure literal concat is SI-R4's responsibility (avoid duplicates).
    if not used_alias:
        return None, None, []

    combined = "".join(fragments)
    if not combined or len(combined) > MAX_CONCAT_COMBINED_CHARS:
        return None, None, []
    if combined.endswith(("_", "-", ".")) and len(combined) < 12:
        return None, None, []
    return combined, RecoveryKind.LOCAL_ALIAS_CONCAT, offsets


def _split_concat(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(text)
    in_str: str | None = None
    escape = False
    while i < n:
        ch = text[i]
        if in_str:
            buf.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in "'\"":
            in_str = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "+":
            part = "".join(buf).strip()
            if part:
                parts.append(part)
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    part = "".join(buf).strip()
    if part:
        parts.append(part)
    return parts


def _lookup(
    name: str,
    frames: list[_ScopeFrame],
    function_bindings: dict[str, _Binding],
) -> _Binding | None:
    for frame in reversed(frames):
        if name in frame.bindings:
            return frame.bindings[name]
    return function_bindings.get(name)


def _secretish_name(name: str) -> bool:
    lowered = name.lower()
    return any(
        token in lowered
        for token in (
            "token",
            "secret",
            "password",
            "passwd",
            "apikey",
            "api_key",
            "accesskey",
            "auth",
            "credential",
            "private",
        )
    )


def _extract_balanced(content: str, open_brace: int) -> str | None:
    if open_brace < 0 or open_brace >= len(content) or content[open_brace] != "{":
        return None
    depth = 0
    i = open_brace
    n = min(len(content), open_brace + MAX_ASSET_CHARS)
    in_single = in_double = in_template = False
    escape = False
    while i < n:
        ch = content[i]
        if in_single or in_double or in_template:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif in_single and ch == "'":
                in_single = False
            elif in_double and ch == '"':
                in_double = False
            elif in_template and ch == "`":
                in_template = False
            i += 1
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "`":
            in_template = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return content[open_brace : i + 1]
        i += 1
    return None


def _unescape(value: str) -> str:
    try:
        return bytes(value, "utf-8").decode("unicode_escape")
    except (UnicodeDecodeError, ValueError, OverflowError):
        return value
