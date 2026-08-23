"""Bulma version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class BulmaVersionExtractor(PatternVersionExtractor):
    """Extract Bulma versions from CSS and JavaScript resources."""

    technology_id = "bulma"
    content_markers = frozenset({"bulma"})
    patterns = (
        ExtractionPattern(
            re.compile(r"bulma@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "bulma package path",
        ),
        ExtractionPattern(
            re.compile(r"[Bb]ulma\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Bulma banner comment",
        ),
    )
