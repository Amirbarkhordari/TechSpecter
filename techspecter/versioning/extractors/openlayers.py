"""OpenLayers version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class OpenLayersVersionExtractor(PatternVersionExtractor):
    """Extract OpenLayers versions from JavaScript resources."""

    technology_id = "openlayers"
    aliases = frozenset({"ol"})
    content_markers = frozenset({"openlayers", "ol."})
    patterns = (
        ExtractionPattern(
            re.compile(r'ol\.VERSION\s*=\s*["\']?([\d.]+(?:[-+][\w.-]+)?)'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "ol.VERSION runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"openlayers@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "openlayers package path",
        ),
        ExtractionPattern(
            re.compile(r"\bol@(\d+\.\d+\.\d+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "ol package path",
        ),
    )
