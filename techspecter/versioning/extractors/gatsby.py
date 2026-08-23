"""Gatsby version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class GatsbyVersionExtractor(PatternVersionExtractor):
    """Extract Gatsby versions from JavaScript resources."""

    technology_id = "gatsby"
    content_markers = frozenset({"gatsby"})
    patterns = (
        ExtractionPattern(
            re.compile(r"gatsby@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "gatsby package path",
        ),
        ExtractionPattern(
            re.compile(r"gatsby-[\w-]+@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "gatsby plugin package path",
        ),
        ExtractionPattern(
            re.compile(r"[Gg]atsby\s+v([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Gatsby banner comment",
        ),
    )
