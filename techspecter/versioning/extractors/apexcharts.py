"""ApexCharts version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class ApexChartsVersionExtractor(PatternVersionExtractor):
    """Extract ApexCharts versions from JavaScript resources."""

    technology_id = "apexcharts"
    aliases = frozenset({"apex-charts"})
    content_markers = frozenset({"ApexCharts", "apexcharts"})
    patterns = (
        ExtractionPattern(
            re.compile(r'ApexCharts\.version\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "ApexCharts.version runtime constant",
        ),
        ExtractionPattern(
            re.compile(r'version\s*[:=]\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\'][^}]{0,60}?ApexCharts'),
            VersionEvidenceType.FRAMEWORK_OBJECT,
            "ApexCharts version object",
        ),
        ExtractionPattern(
            re.compile(r"apexcharts@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "apexcharts package path",
        ),
        ExtractionPattern(
            re.compile(r"[Aa]pex[Cc]harts?\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "ApexCharts banner comment",
        ),
    )
