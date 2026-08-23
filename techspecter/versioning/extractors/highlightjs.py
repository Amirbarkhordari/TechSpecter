"""Highlight.js version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class HighlightJsVersionExtractor(PatternVersionExtractor):
    """Extract Highlight.js versions from JavaScript resources."""

    technology_id = "highlightjs"
    aliases = frozenset({"highlight-js", "hljs"})
    content_markers = frozenset({"hljs", "highlight"})
    patterns = (
        ExtractionPattern(
            re.compile(r'highlight\.js/([\d.]+(?:[-+][\w.-]+)?)'),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "highlight.js CDN path",
        ),
        ExtractionPattern(
            re.compile(r"highlight\.js@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "highlight.js package path",
        ),
        ExtractionPattern(
            re.compile(r"highlight\.js\s+v([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Highlight.js banner comment",
        ),
    )
