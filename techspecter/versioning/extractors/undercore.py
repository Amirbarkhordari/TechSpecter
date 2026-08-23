"""Underscore.js version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class UnderscoreVersionExtractor(PatternVersionExtractor):
    """Extract Underscore.js versions from JavaScript resources."""

    technology_id = "underscore"
    aliases = frozenset({"underscorejs", "underscore-js"})
    content_markers = frozenset({"_.VERSION", "underscore"})
    patterns = (
        ExtractionPattern(
            re.compile(r'_\.VERSION\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "_.VERSION runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"underscore@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "underscore package path",
        ),
        ExtractionPattern(
            re.compile(r"Underscore\.js\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Underscore.js banner comment",
        ),
    )
