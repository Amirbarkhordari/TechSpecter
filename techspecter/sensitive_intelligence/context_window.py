"""Bounded evidence-window extraction for Sensitive Intelligence (SI-R3).

Expands beyond the historical ±30/±40 character detector snippets while remaining
deterministic and size-bounded. Wider context feeds the existing ContextAnalyzer;
it never confirms findings by itself.
"""

from __future__ import annotations

from dataclasses import dataclass

# Defaults chosen to capture assignment keys on minified lines without scanning
# unbounded asset content into every match.
DEFAULT_RADIUS_CHARS = 160
DEFAULT_MAX_SNIPPET_CHARS = 480
DEFAULT_SURROUNDING_LINES = 1
MAX_ASSET_SCAN_CHARS = 2_000_000


@dataclass(frozen=True, slots=True)
class EvidenceWindow:
    """Deterministic evidence snippet around a match."""

    snippet: str
    start: int
    end: int
    line_number: int
    column_number: int
    byte_offset: int


def build_evidence_window(
    content: str,
    match_start: int,
    match_end: int,
    *,
    radius_chars: int = DEFAULT_RADIUS_CHARS,
    max_snippet_chars: int = DEFAULT_MAX_SNIPPET_CHARS,
    surrounding_lines: int = DEFAULT_SURROUNDING_LINES,
) -> EvidenceWindow:
    """Build a bounded evidence snippet around ``[match_start, match_end)``.

    Strategy (deterministic):
    1. Prefer the containing line(s) when the match fits within ``max_snippet_chars``.
    2. Otherwise use a character radius around the match, still capped.
    3. Never grow beyond asset bounds; preserve exact match offsets separately.
    """
    if not content:
        return EvidenceWindow(
            snippet="",
            start=0,
            end=0,
            line_number=1,
            column_number=1,
            byte_offset=max(0, match_start),
        )

    text = content if len(content) <= MAX_ASSET_SCAN_CHARS else content[:MAX_ASSET_SCAN_CHARS]
    start = max(0, min(match_start, len(text)))
    end = max(start, min(match_end, len(text)))

    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end < 0:
        line_end = len(text)

    # Expand to surrounding lines when configured.
    expanded_start = line_start
    expanded_end = line_end
    for _ in range(max(0, surrounding_lines)):
        prev = text.rfind("\n", 0, expanded_start - 1) if expanded_start > 0 else -1
        if prev < 0:
            expanded_start = 0
            break
        expanded_start = prev + 1
    for _ in range(max(0, surrounding_lines)):
        nxt = text.find("\n", expanded_end + 1) if expanded_end < len(text) else -1
        if nxt < 0:
            expanded_end = len(text)
            break
        expanded_end = nxt

    line_span = text[expanded_start:expanded_end]
    if 0 < len(line_span) <= max_snippet_chars:
        snippet_start, snippet_end = expanded_start, expanded_end
    else:
        # Character radius fallback for very long / minified single lines.
        snippet_start = max(0, start - radius_chars)
        snippet_end = min(len(text), end + radius_chars)
        if snippet_end - snippet_start > max_snippet_chars:
            # Keep the match centered within the cap.
            half = max_snippet_chars // 2
            snippet_start = max(0, start - half)
            snippet_end = min(len(text), snippet_start + max_snippet_chars)
            if end > snippet_end:
                snippet_end = min(len(text), end + radius_chars // 4)
                snippet_start = max(0, snippet_end - max_snippet_chars)

    snippet = text[snippet_start:snippet_end]
    line_number = text.count("\n", 0, start) + 1
    column_number = start - line_start + 1
    return EvidenceWindow(
        snippet=snippet,
        start=snippet_start,
        end=snippet_end,
        line_number=line_number,
        column_number=column_number,
        byte_offset=start,
    )
