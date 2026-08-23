"""CodeMirror version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class CodeMirrorVersionExtractor(PatternVersionExtractor):
    """Extract CodeMirror versions from JavaScript resources."""

    technology_id = "codemirror"
    aliases = frozenset({"code-mirror"})
    content_markers = frozenset({"CodeMirror", "codemirror"})
    patterns = (
        ExtractionPattern(
            re.compile(r'CodeMirror\.version\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "CodeMirror.version runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"codemirror@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "codemirror package path",
        ),
        ExtractionPattern(
            re.compile(r"CodeMirror\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "CodeMirror banner comment",
        ),
    )
