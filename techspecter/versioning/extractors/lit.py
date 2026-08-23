"""Lit version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class LitVersionExtractor(PatternVersionExtractor):
    """Extract Lit versions from JavaScript resources."""

    technology_id = "lit"
    content_markers = frozenset({"lit", "LitElement"})
    patterns = (
        ExtractionPattern(
            re.compile(r'lit@([\d.]+(?:[-+][\w.-]+)?)'),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "lit package path",
        ),
        ExtractionPattern(
            re.compile(r"@lit/[\w-]+@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "@lit scoped package path",
        ),
        ExtractionPattern(
            re.compile(r"lit-html@?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "lit-html package path",
        ),
        ExtractionPattern(
            re.compile(r"\bLit\s+v([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Lit banner comment",
        ),
    )
