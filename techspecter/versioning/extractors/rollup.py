"""Rollup version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class RollupVersionExtractor(PatternVersionExtractor):
    """Extract Rollup versions from JavaScript resources."""

    technology_id = "rollup"
    content_markers = frozenset({"rollup"})
    patterns = (
        ExtractionPattern(
            re.compile(r"rollup@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "rollup package path",
        ),
        ExtractionPattern(
            re.compile(r"Rollup\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Rollup banner comment",
        ),
    )
