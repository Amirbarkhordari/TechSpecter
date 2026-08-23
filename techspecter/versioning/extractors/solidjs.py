"""SolidJS version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class SolidJsVersionExtractor(PatternVersionExtractor):
    """Extract SolidJS versions from JavaScript resources."""

    technology_id = "solidjs"
    aliases = frozenset({"solid", "solid-js"})
    content_markers = frozenset({"solid-js", "createSignal"})
    patterns = (
        ExtractionPattern(
            re.compile(r'solid-js@([\d.]+(?:[-+][\w.-]+)?)'),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "solid-js package path",
        ),
        ExtractionPattern(
            re.compile(r'[Ss]olid(?:JS)?\s+v([\d.]+(?:[-+][\w.-]+)?)'),
            VersionEvidenceType.BANNER,
            "SolidJS banner comment",
        ),
    )
