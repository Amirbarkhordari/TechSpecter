"""Three.js version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class ThreeJsVersionExtractor(PatternVersionExtractor):
    """Extract Three.js versions from JavaScript resources.

    ``THREE.REVISION`` is a bare number (e.g. ``160``) that maps to the npm
    minor line (r160 ≈ 0.160.0), so only unambiguous package identifiers and
    banners are used here.
    """

    technology_id = "threejs"
    aliases = frozenset({"three", "three-js"})
    content_markers = frozenset({"THREE", "three.js", "three@", "WebGLRenderer"})
    patterns = (
        ExtractionPattern(
            re.compile(r"three@(\d+\.\d+\.\d+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "three package path",
        ),
        ExtractionPattern(
            re.compile(r"three\.module@?(\d+\.\d+\.\d+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "three.module package path",
        ),
        ExtractionPattern(
            re.compile(r"three\.js\s+r(\d{2,3})"),
            VersionEvidenceType.BANNER,
            "Three.js revision banner",
        ),
    )
