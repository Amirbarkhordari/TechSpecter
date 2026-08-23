"""Astro version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class AstroVersionExtractor(PatternVersionExtractor):
    """Extract Astro versions from JavaScript resources."""

    technology_id = "astro"
    content_markers = frozenset({"astro"})
    patterns = (
        ExtractionPattern(
            re.compile(r"astro@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "astro package path",
        ),
        ExtractionPattern(
            re.compile(r'generator["\']?\s*[:=]\s*["\']?Astro\s+v?([\d.]+(?:[-+][\w.-]+)?)'),
            VersionEvidenceType.METADATA,
            "Astro generator metadata",
        ),
        ExtractionPattern(
            re.compile(r"[Aa]stro\s+v([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Astro banner comment",
        ),
    )
