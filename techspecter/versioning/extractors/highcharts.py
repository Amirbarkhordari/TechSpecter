"""Highcharts version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class HighchartsVersionExtractor(PatternVersionExtractor):
    """Extract Highcharts versions from JavaScript resources."""

    technology_id = "highcharts"
    content_markers = frozenset({"Highcharts", "highcharts"})
    patterns = (
        ExtractionPattern(
            re.compile(r'Highcharts\.version\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "Highcharts.version runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"highcharts@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "highcharts package path",
        ),
        ExtractionPattern(
            re.compile(r"[Hh]ighcharts\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Highcharts banner comment",
        ),
    )
