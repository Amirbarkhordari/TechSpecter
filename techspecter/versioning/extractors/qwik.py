"""Qwik version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class QwikVersionExtractor(PatternVersionExtractor):
    """Extract Qwik versions from JavaScript resources."""

    technology_id = "qwik"
    content_markers = frozenset({"qwik", "QWIK"})
    patterns = (
        ExtractionPattern(
            re.compile(r'qwikVersion\s*[:=]\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "qwikVersion runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"@builder\.io/qwik@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "@builder.io/qwik package path",
        ),
    )
