"""D3.js version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class D3VersionExtractor(PatternVersionExtractor):
    """Extract D3.js versions from JavaScript resources."""

    technology_id = "d3"
    aliases = frozenset({"d3js"})
    content_markers = frozenset({"d3", "D3"})
    patterns = (
        ExtractionPattern(
            re.compile(r'd3\.version\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "d3.version runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"d3@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "d3 package path",
        ),
        ExtractionPattern(
            re.compile(r"[Dd]3(?:\.js)?\s+v([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "D3 banner comment",
        ),
    )
