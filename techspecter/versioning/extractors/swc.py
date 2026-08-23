"""SWC version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class SwcVersionExtractor(PatternVersionExtractor):
    """Extract SWC (Speedy Web Compiler) versions from JavaScript resources."""

    technology_id = "swc"
    content_markers = frozenset({"swc", "@swc"})
    patterns = (
        ExtractionPattern(
            re.compile(r"@swc/[\w-]+@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "@swc scoped package path",
        ),
        ExtractionPattern(
            re.compile(r"swc@(\d+\.\d+\.\d+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "swc package path",
        ),
        ExtractionPattern(
            re.compile(r"\bSWC\s+v?(\d+\.\d+\.\d+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "SWC banner comment",
        ),
    )
