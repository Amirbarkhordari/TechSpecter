"""Zone.js version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class ZoneJsVersionExtractor(PatternVersionExtractor):
    """Extract Zone.js versions from JavaScript resources."""

    technology_id = "zonejs"
    aliases = frozenset({"zone-js", "zone.js"})
    content_markers = frozenset({"Zone", "zone.js"})
    patterns = (
        ExtractionPattern(
            re.compile(r'Zone\.__load_patch[^;]{0,200}?version\s*[:=]\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.FRAMEWORK_OBJECT,
            "Zone patch version object",
        ),
        ExtractionPattern(
            re.compile(r"zone\.js@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "zone.js package path",
        ),
        ExtractionPattern(
            re.compile(r"zone-js-bundle@?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "zone-js-bundle package path",
        ),
        ExtractionPattern(
            re.compile(r"Zone\.js\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Zone.js banner comment",
        ),
    )
