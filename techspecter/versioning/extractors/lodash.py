"""Lodash version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class LodashVersionExtractor(PatternVersionExtractor):
    """Extract Lodash versions from JavaScript resources."""

    technology_id = "lodash"
    content_markers = frozenset({"lodash", "LODASH", "_.mixin"})
    patterns = (
        ExtractionPattern(
            re.compile(r'LODASH_VERSION\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "Lodash build constant",
        ),
        ExtractionPattern(
            re.compile(r"lodash@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "lodash package path",
        ),
        ExtractionPattern(
            re.compile(r"lodash\.core@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "lodash.core package path",
        ),
        ExtractionPattern(
            re.compile(r'[Ll]odash\s+v?([\d.]+(?:[-+][\w.-]+)?)'),
            VersionEvidenceType.BANNER,
            "Lodash banner comment",
        ),
    )
