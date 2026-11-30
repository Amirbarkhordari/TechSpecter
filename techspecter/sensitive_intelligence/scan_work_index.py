"""Per-asset scan work index (SI-R7).

Caches ``detector.detect(content)`` results keyed by ``(detector_id, content_digest)``
for the duration of a single asset's scan-target loop. Never shared across assets,
targets, or engine builds — avoids cross-boundary contamination and stale config reuse.

Also tracks content digests already scanned so identical body/snippet blobs are not
re-processed within the same asset.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from techspecter.sensitive_intelligence.detectors.base import BaseSensitiveDetector, DetectorMatch
from techspecter.sensitive_intelligence.scan_bounds import ScanBoundsState


def content_digest(content: str) -> str:
    """Stable short digest for scan-target identity (not a secret fingerprint)."""
    return hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()[:16]


@dataclass(slots=True)
class ScanWorkIndex:
    """Asset-scoped detect cache and digest bookkeeping."""

    state: ScanBoundsState
    _detect_cache: dict[tuple[str, str], tuple[DetectorMatch, ...]] = field(default_factory=dict)
    _scanned_digests: set[str] = field(default_factory=set)

    def already_scanned(self, digest: str) -> bool:
        return digest in self._scanned_digests

    def mark_scanned(self, digest: str) -> None:
        self._scanned_digests.add(digest)

    def detect(
        self,
        detector: BaseSensitiveDetector,
        content: str,
        *,
        digest: str,
    ) -> list[DetectorMatch]:
        """Run ``detector.detect`` with per-asset content-digest caching."""
        key = (detector.detector_id, digest)
        cached = self._detect_cache.get(key)
        if cached is not None:
            self.state.detector_cache_hits += 1
            return list(cached)
        self.state.detector_invocations += 1
        matches = tuple(detector.detect(content))
        self._detect_cache[key] = matches
        return list(matches)

    def reset_for_next_asset(self) -> None:
        """Clear caches between assets (required for location/provenance isolation)."""
        self._detect_cache.clear()
        self._scanned_digests.clear()
