"""Foundation version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class FoundationVersionExtractor(PatternVersionExtractor):
    """Extract Foundation (Zurb) versions from JavaScript resources."""

    technology_id = "foundation"
    content_markers = frozenset({"foundation", "Foundation"})
    patterns = (
        ExtractionPattern(
            re.compile(r'Foundation\.version\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "Foundation.version runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"foundation-sites@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "foundation-sites package path",
        ),
        ExtractionPattern(
            re.compile(r"[Ff]oundation(?:\s+Sites)?\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Foundation banner comment",
        ),
    )
