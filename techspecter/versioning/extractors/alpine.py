"""Alpine.js version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class AlpineVersionExtractor(PatternVersionExtractor):
    """Extract Alpine.js versions from JavaScript resources."""

    technology_id = "alpine"
    aliases = frozenset({"alpinejs", "alpine-js"})
    content_markers = frozenset({"Alpine", "alpinejs", "x-data"})
    patterns = (
        ExtractionPattern(
            re.compile(r'Alpine\.version\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "Alpine.version runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"alpinejs@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "alpinejs package path",
        ),
        ExtractionPattern(
            re.compile(r"@alpinejs/[\w-]+@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "alpinejs plugin package path",
        ),
        ExtractionPattern(
            re.compile(r"Alpine\.js\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Alpine.js banner comment",
        ),
    )
