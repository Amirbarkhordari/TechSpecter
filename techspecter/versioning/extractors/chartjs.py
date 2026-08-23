"""Chart.js version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class ChartJsVersionExtractor(PatternVersionExtractor):
    """Extract Chart.js versions from JavaScript resources."""

    technology_id = "chartjs"
    aliases = frozenset({"chart-js", "chart-dot-js"})
    content_markers = frozenset({"Chart", "chartjs"})
    patterns = (
        ExtractionPattern(
            re.compile(r'Chart\.version\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "Chart.version runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"chart\.js@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "chart.js package path",
        ),
        ExtractionPattern(
            re.compile(r"chartjs@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "chartjs package path",
        ),
        ExtractionPattern(
            re.compile(r"Chart\.js\s+v([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Chart.js banner comment",
        ),
    )
