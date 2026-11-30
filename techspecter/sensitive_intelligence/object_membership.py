"""Object-span membership indexing for SI-R5 structural correlation.

Reuses SI-R3 balanced-object extraction. Candidates inside the same brace block
(and same parent path) may correlate even when line distance exceeds ±8.
Sibling nested objects remain isolated.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from techspecter.sensitive_intelligence.candidates.models import SensitiveCandidate
from techspecter.sensitive_intelligence.structural import (
    MAX_OBJECT_CHARS,
    MAX_SNIPPETS,
    extract_balanced_object,
    extract_js_string_properties,
    find_assignment_objects,
)

# Bound how many object spans we index per asset content blob.
MAX_OBJECT_SPANS = 64


@dataclass(frozen=True, slots=True)
class ObjectSpan:
    """A bounded object literal with membership metadata."""

    span_id: str
    start: int
    end: int
    # value -> list of parent paths (path without the leaf key)
    value_parents: tuple[tuple[str, str], ...]  # (value, parent_path)


def build_object_spans(content: str) -> list[ObjectSpan]:
    """Extract assignment object spans and their string-property membership."""
    if not content:
        return []
    spans: list[ObjectSpan] = []
    seen_ranges: set[tuple[int, int]] = set()

    for object_text in find_assignment_objects(content):
        if len(spans) >= MAX_OBJECT_SPANS:
            break
        # Locate this object occurrence in content (first unused match).
        start = _find_unseen(content, object_text, seen_ranges)
        if start is None:
            continue
        end = start + len(object_text)
        seen_ranges.add((start, end))
        spans.append(_span_from_text(object_text, start, end))

    # Also index top-level balanced objects referenced without assignment markers
    # when content itself is a JSON/object blob.
    stripped = content.lstrip()
    if stripped.startswith("{") and len(spans) < MAX_OBJECT_SPANS:
        offset = len(content) - len(stripped)
        obj = extract_balanced_object(content, offset)
        if obj and (offset, offset + len(obj)) not in seen_ranges:
            spans.append(_span_from_text(obj, offset, offset + len(obj)))

    return spans


def stamp_object_membership(
    candidates: list[SensitiveCandidate],
    content: str,
) -> None:
    """Annotate candidates with ``object_span_id`` / ``object_parent_path`` in place."""
    if not candidates or not content:
        return
    spans = build_object_spans(content)
    if not spans:
        return

    for candidate in candidates:
        raw_offset = candidate.match.byte_offset if candidate.match else 0
        offset = int(raw_offset or 0)
        value = (candidate.analysis_value or "").strip()
        matched = _select_span(spans, offset=offset, value=value, evidence=candidate.evidence)
        if matched is None:
            continue
        span, parent = matched
        candidate.object_span_id = span.span_id
        candidate.object_parent_path = parent


def same_object_membership(left: SensitiveCandidate, right: SensitiveCandidate) -> bool:
    """True when both candidates share the same object span and parent path."""
    if not left.object_span_id or not right.object_span_id:
        return False
    if left.object_span_id != right.object_span_id:
        return False
    # Nested sibling objects: require equal parent paths ("" for top-level props).
    left_parent = left.object_parent_path or ""
    right_parent = right.object_parent_path or ""
    return left_parent == right_parent


def _span_from_text(object_text: str, start: int, end: int) -> ObjectSpan:
    digest = hashlib.sha256(
        f"{start}:{end}:{object_text[:64]}".encode("utf-8", errors="replace"),
    ).hexdigest()[:16]
    parents: list[tuple[str, str]] = []
    for prop in extract_js_string_properties(object_text)[: MAX_SNIPPETS * 2]:
        parent = _parent_path(prop.key_path)
        parents.append((prop.value, parent))
    # Cap membership table size.
    if len(object_text) > MAX_OBJECT_CHARS:
        parents = parents[:200]
    return ObjectSpan(
        span_id=f"obj-{digest}",
        start=start,
        end=end,
        value_parents=tuple(parents),
    )


def _parent_path(key_path: str) -> str:
    if not key_path:
        return ""
    if "." not in key_path:
        return ""
    return key_path.rsplit(".", 1)[0]


def _find_unseen(
    content: str,
    object_text: str,
    seen: set[tuple[int, int]],
) -> int | None:
    start = 0
    while True:
        idx = content.find(object_text, start)
        if idx < 0:
            return None
        end = idx + len(object_text)
        if (idx, end) not in seen:
            return idx
        start = idx + 1


def _select_span(
    spans: list[ObjectSpan],
    *,
    offset: int,
    value: str,
    evidence: str | None,
) -> tuple[ObjectSpan, str] | None:
    # Prefer span containing the match byte offset.
    containing = [span for span in spans if span.start <= offset < span.end]
    ordered = containing or spans

    for span in ordered:
        parent = _parent_for_value(span, value)
        if parent is not None:
            return span, parent
        if evidence and any(val and val in evidence for val, _ in span.value_parents) and (
            span.start <= offset < span.end or _evidence_in_span(evidence, span)
        ):
            return span, ""
    return None


def _parent_for_value(span: ObjectSpan, value: str) -> str | None:
    if not value:
        return None
    for prop_value, parent in span.value_parents:
        if prop_value == value:
            return parent
    return None


_EVIDENCE_KEY = re.compile(r"[\w.-]{2,}")


def _evidence_in_span(evidence: str, span: ObjectSpan) -> bool:
    snippet = evidence[:120]
    return any(val and val[:40] in snippet for val, _ in span.value_parents)
