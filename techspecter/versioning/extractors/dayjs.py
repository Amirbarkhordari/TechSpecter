"""Day.js version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class DayJsVersionExtractor(PatternVersionExtractor):
    """Extract Day.js versions from JavaScript resources."""

    technology_id = "dayjs"
    aliases = frozenset({"day-js"})
    content_markers = frozenset({"dayjs"})
    patterns = (
        ExtractionPattern(
            re.compile(r'dayjs\.VERSION\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "dayjs.VERSION runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"dayjs@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "dayjs package path",
        ),
        ExtractionPattern(
            re.compile(r"Day\.js\s+([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Day.js banner comment",
        ),
    )
