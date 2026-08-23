"""Snowpack version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class SnowpackVersionExtractor(PatternVersionExtractor):
    """Extract Snowpack versions from JavaScript resources."""

    technology_id = "snowpack"
    content_markers = frozenset({"snowpack"})
    patterns = (
        ExtractionPattern(
            re.compile(r"snowpack@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "snowpack package path",
        ),
        ExtractionPattern(
            re.compile(r"[Ss]nowpack\s+v([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Snowpack banner comment",
        ),
    )
