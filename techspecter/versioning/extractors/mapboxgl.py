"""Mapbox GL JS version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class MapboxGlVersionExtractor(PatternVersionExtractor):
    """Extract Mapbox GL JS versions from JavaScript resources."""

    technology_id = "mapbox-gl"
    aliases = frozenset({"mapbox", "mapbox-gl-js"})
    content_markers = frozenset({"mapbox"})
    patterns = (
        ExtractionPattern(
            re.compile(r'mapbox-gl@([\d.]+(?:[-+][\w.-]+)?)'),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "mapbox-gl package path",
        ),
        ExtractionPattern(
            re.compile(r'version\s*[:=]\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\'][^}]{0,80}?mapbox'),
            VersionEvidenceType.FRAMEWORK_OBJECT,
            "mapbox-gl version object",
        ),
        ExtractionPattern(
            re.compile(r"Mapbox\s+GL\s+JS\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Mapbox GL JS banner comment",
        ),
    )
