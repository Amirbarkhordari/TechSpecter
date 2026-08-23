"""Moment.js version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class MomentVersionExtractor(PatternVersionExtractor):
    """Extract Moment.js versions from JavaScript resources."""

    technology_id = "moment"
    aliases = frozenset({"momentjs"})
    content_markers = frozenset({"moment"})
    patterns = (
        ExtractionPattern(
            re.compile(r'moment\.version\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "moment.version runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"moment@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "moment package path",
        ),
        ExtractionPattern(
            re.compile(r"[Mm]oment(?:\.js)?\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Moment.js banner comment",
        ),
    )
