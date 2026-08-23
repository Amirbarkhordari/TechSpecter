"""core-js version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class CoreJsVersionExtractor(PatternVersionExtractor):
    """Extract core-js versions from JavaScript resources."""

    technology_id = "corejs"
    aliases = frozenset({"core-js"})
    content_markers = frozenset({"core-js", "core-js-pure"})
    patterns = (
        ExtractionPattern(
            re.compile(r"core-js(?:-pure)?@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "core-js package path",
        ),
        ExtractionPattern(
            re.compile(r'[\Wn]?version\s*[:=]\s*["\']([\d.]+)["\'][^;]{0,40}core-js', re.I),
            VersionEvidenceType.FRAMEWORK_OBJECT,
            "core-js version object",
        ),
    )
