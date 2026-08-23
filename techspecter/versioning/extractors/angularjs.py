"""AngularJS version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class AngularJsVersionExtractor(PatternVersionExtractor):
    """Extract AngularJS (1.x) versions from JavaScript resources."""

    technology_id = "angularjs"
    aliases = frozenset({"angular-js", "angular1"})
    content_markers = frozenset({"angular"})
    patterns = (
        ExtractionPattern(
            re.compile(r'angular\.version\s*=\s*\{[^}]*?full\s*:\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "angular.version.full runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"angular@(\d+\.\d+\.\d+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "angular 1.x package path",
        ),
        ExtractionPattern(
            re.compile(r"AngularJS\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "AngularJS banner comment",
        ),
    )
