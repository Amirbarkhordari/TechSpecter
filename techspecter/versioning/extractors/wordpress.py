"""WordPress version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class WordPressVersionExtractor(PatternVersionExtractor):
    """Extract WordPress versions from JavaScript resources."""

    technology_id = "wordpress"
    content_markers = frozenset({"wp-", "wordpress"})
    patterns = (
        ExtractionPattern(
            re.compile(r"wp-includes/js/wp-emoji(?:-release)?\.js\?ver=([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "wp-includes script query version",
        ),
        ExtractionPattern(
            re.compile(r"/wp-content/[^\"\']*\?ver=([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "wp-content asset query version",
        ),
        ExtractionPattern(
            re.compile(r"[Ww]ord[Pp]ress\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "WordPress banner comment",
        ),
    )
