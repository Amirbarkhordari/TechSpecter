"""Monaco Editor version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class MonacoVersionExtractor(PatternVersionExtractor):
    """Extract Monaco Editor versions from JavaScript resources."""

    technology_id = "monaco"
    aliases = frozenset({"monaco-editor"})
    content_markers = frozenset({"monaco", "MonacoEnvironment"})
    patterns = (
        ExtractionPattern(
            re.compile(r"monaco-editor@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "monaco-editor package path",
        ),
        ExtractionPattern(
            re.compile(r"monaco-editor(?:/min)?/v?s?([\d.]+)(?:/)?"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "monaco editor loader path",
        ),
        ExtractionPattern(
            re.compile(r"Monaco\s+Editor\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Monaco Editor banner comment",
        ),
    )
