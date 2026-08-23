"""esbuild version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class EsbuildVersionExtractor(PatternVersionExtractor):
    """Extract esbuild versions from JavaScript resources."""

    technology_id = "esbuild"
    content_markers = frozenset({"esbuild"})
    patterns = (
        ExtractionPattern(
            re.compile(r"esbuild@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "esbuild package path",
        ),
        ExtractionPattern(
            re.compile(r"esbuild\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "esbuild banner comment",
        ),
    )
