"""ECharts version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class EChartsVersionExtractor(PatternVersionExtractor):
    """Extract Apache ECharts versions from JavaScript resources."""

    technology_id = "echarts"
    aliases = frozenset({"echarts-js", "apache-echarts"})
    content_markers = frozenset({"echarts"})
    patterns = (
        ExtractionPattern(
            re.compile(r'echarts\.version\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "echarts.version runtime constant",
        ),
        ExtractionPattern(
            re.compile(r'version\s*:\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\'][^}]{0,80}?[\w$]+\s*=\s*echarts'),
            VersionEvidenceType.FRAMEWORK_OBJECT,
            "echarts export object",
        ),
        ExtractionPattern(
            re.compile(r"echarts@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "echarts package path",
        ),
        ExtractionPattern(
            re.compile(r"[Ee]Charts?\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "ECharts banner comment",
        ),
    )
