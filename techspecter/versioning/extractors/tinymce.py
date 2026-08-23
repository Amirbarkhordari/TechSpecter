"""TinyMCE version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class TinyMceVersionExtractor(PatternVersionExtractor):
    """Extract TinyMCE versions from JavaScript resources."""

    technology_id = "tinymce"
    aliases = frozenset({"tiny-mce"})
    content_markers = frozenset({"tinymce", "TinyMCE"})
    patterns = (
        ExtractionPattern(
            re.compile(r'tinymce\.majorVersion\s*=\s*["\'](\d+\.\d+(?:\.\d+)?(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "tinymce majorVersion runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"tinymce@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "tinymce package path",
        ),
        ExtractionPattern(
            re.compile(r"TinyMCE\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "TinyMCE banner comment",
        ),
    )
