"""Preact version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class PreactVersionExtractor(PatternVersionExtractor):
    """Extract Preact versions from JavaScript resources."""

    technology_id = "preact"
    content_markers = frozenset({"preact"})
    patterns = (
        ExtractionPattern(
            re.compile(r'preact\.VERSION\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "preact.VERSION runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"preact@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "preact package path",
        ),
        ExtractionPattern(
            re.compile(r"[Pp]react\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Preact banner comment",
        ),
    )
