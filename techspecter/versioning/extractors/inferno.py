"""Inferno version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class InfernoVersionExtractor(PatternVersionExtractor):
    """Extract Inferno versions from JavaScript resources."""

    technology_id = "inferno"
    content_markers = frozenset({"Inferno", "inferno"})
    patterns = (
        ExtractionPattern(
            re.compile(r'Inferno\.version\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "Inferno.version runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"inferno@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "inferno package path",
        ),
        ExtractionPattern(
            re.compile(r"[Ii]nferno(?:\.js)?\s+v([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Inferno banner comment",
        ),
    )
