"""SI-R7 size guards and scan-completeness diagnostics.

Limits are explicit and fail-safe: oversized content is truncated or skipped with
non-sensitive diagnostics. Partial scans are never represented as complete.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

# Align with SI-R3 evidence-window asset bound; SI-R6 dataflow uses 500k for analysis.
MAX_SCAN_TARGET_CHARS = 2_000_000
MAX_SCAN_TARGETS_PER_ASSET = 64
# Soft cap for snippet list after digest dedupe (structural already caps at 200).
MAX_UNIQUE_SNIPPETS_PER_ASSET = 96


class ScanCompleteness(StrEnum):
    """Whether the SI pass scanned all eligible content completely."""

    COMPLETE = "complete"
    PARTIAL = "partial"


@dataclass(slots=True)
class ScanBoundsState:
    """Mutable, non-sensitive scan diagnostics for one engine build()."""

    completeness: ScanCompleteness = ScanCompleteness.COMPLETE
    assets_analyzed: int = 0
    assets_truncated: int = 0
    assets_skipped: int = 0
    snippets_deduped: int = 0
    scan_targets_skipped_duplicate: int = 0
    detector_invocations: int = 0
    detector_cache_hits: int = 0
    diagnostics: list[str] = field(default_factory=list)

    def note(self, message: str) -> None:
        """Record a non-sensitive diagnostic (no raw content / secrets)."""
        text = message.strip()
        if text and text not in self.diagnostics and len(self.diagnostics) < 64:
            self.diagnostics.append(text[:240])

    def mark_partial(self, message: str) -> None:
        self.completeness = ScanCompleteness.PARTIAL
        self.note(message)


def prepare_scan_content(
    content: str,
    *,
    asset_label: str,
    state: ScanBoundsState,
) -> str | None:
    """Return content safe to scan, or None when the asset should be skipped.

    Oversized content is truncated to ``MAX_SCAN_TARGET_CHARS`` and marked partial.
    Empty content returns None.
    """
    if not content or not content.strip():
        return None
    if len(content) <= MAX_SCAN_TARGET_CHARS:
        return content
    state.assets_truncated += 1
    state.mark_partial(
        f"truncated asset content to {MAX_SCAN_TARGET_CHARS} chars ({asset_label})",
    )
    return content[:MAX_SCAN_TARGET_CHARS]
