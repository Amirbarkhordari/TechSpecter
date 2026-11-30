"""Conservative same-expression string-literal concatenation (SI-R4).

Only joins adjacent quoted string literals in one expression. Does not track
variables, process.env, or cross-object fragments (deferred to SI-R6).
Joined values are evidence only when they match a known provider/token shape.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from techspecter.sensitive_intelligence.known_shapes import (
    MAX_CONCAT_COMBINED_CHARS,
    MAX_CONCAT_FRAGMENTS,
    KnownSecretShape,
    match_known_secret_shape,
)

# Same-expression adjacent literals: "a" + "b" (+ "c")...
_CONCAT_EXPR = re.compile(
    r"""(?P<expr>(['\"])([^'\"\\]|\\.)*\2(?:\s*\+\s*(['\"])([^'\"\\]|\\.)*\4){1,3})""",
    re.S,
)
_ONE_LITERAL = re.compile(r"""(['\"])((?:\\.|[^\\])*?)\1""")


@dataclass(frozen=True, slots=True)
class ConcatenatedSecretCandidate:
    """A joined literal expression that matches a known secret shape."""

    expression: str
    combined_value: str
    fragments: tuple[str, ...]
    shape: KnownSecretShape
    match_start: int
    match_end: int
    evidence: str


def find_concatenated_known_secrets(content: str) -> list[ConcatenatedSecretCandidate]:
    """Find same-expression concatenations that form a known secret shape."""
    results: list[ConcatenatedSecretCandidate] = []
    seen: set[str] = set()
    for match in _CONCAT_EXPR.finditer(content):
        expr = match.group("expr")
        fragments = tuple(_unescape(item.group(2)) for item in _ONE_LITERAL.finditer(expr))
        if len(fragments) < 2 or len(fragments) > MAX_CONCAT_FRAGMENTS:
            continue
        if any(not part for part in fragments):
            continue
        combined = "".join(fragments)
        if len(combined) > MAX_CONCAT_COMBINED_CHARS:
            continue
        shape = match_known_secret_shape(combined)
        if shape is None or combined in seen:
            continue
        # Reject joins that are only incomplete prefixes without body.
        if combined.endswith(("_", "-", ".")) and len(combined) < 12:
            continue
        seen.add(combined)
        start = max(0, match.start() - 40)
        end = min(len(content), match.end() + 40)
        results.append(
            ConcatenatedSecretCandidate(
                expression=expr[:200],
                combined_value=combined,
                fragments=fragments,
                shape=shape,
                match_start=match.start(),
                match_end=match.end(),
                evidence=content[start:end],
            )
        )
    return results


def _unescape(value: str) -> str:
    try:
        return bytes(value, "utf-8").decode("unicode_escape")
    except (UnicodeDecodeError, ValueError, OverflowError):
        return value
