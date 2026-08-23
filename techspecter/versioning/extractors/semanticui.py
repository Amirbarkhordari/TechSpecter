"""Semantic UI version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class SemanticUiVersionExtractor(PatternVersionExtractor):
    """Extract Semantic UI versions from JavaScript resources."""

    technology_id = "semantic-ui"
    aliases = frozenset({"semanticui", "semantic"})
    content_markers = frozenset({"semantic-ui", "Semantic"})
    patterns = (
        ExtractionPattern(
            re.compile(r'\.fn\s*\.\s*site\s*=\s*\{[^}]*?version\s*:\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.FRAMEWORK_OBJECT,
            "Semantic UI jQuery site object",
        ),
        ExtractionPattern(
            re.compile(r"semantic-ui@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "semantic-ui package path",
        ),
        ExtractionPattern(
            re.compile(r"Semantic\s+UI\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Semantic UI banner comment",
        ),
    )
