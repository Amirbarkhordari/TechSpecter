"""Prism version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class PrismVersionExtractor(PatternVersionExtractor):
    """Extract Prism.js versions from JavaScript resources."""

    technology_id = "prism"
    aliases = frozenset({"prismjs"})
    content_markers = frozenset({"Prism", "prism"})
    patterns = (
        ExtractionPattern(
            re.compile(r'Prism\.manual\s*=\s*\w[\s\S]{0,400}?version\s*[:=]\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.FRAMEWORK_OBJECT,
            "Prism core object",
        ),
        ExtractionPattern(
            re.compile(r'Prism\.version\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "Prism.version runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"prismjs@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "prismjs package path",
        ),
        ExtractionPattern(
            re.compile(r"Prism(?:\.js)?\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Prism banner comment",
        ),
    )
