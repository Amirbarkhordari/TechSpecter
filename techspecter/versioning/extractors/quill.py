"""Quill version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class QuillVersionExtractor(PatternVersionExtractor):
    """Extract Quill versions from JavaScript resources."""

    technology_id = "quill"
    content_markers = frozenset({"Quill", "quill"})
    patterns = (
        ExtractionPattern(
            re.compile(r'Quill\.VERSION\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "Quill.VERSION runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"quill@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "quill package path",
        ),
        ExtractionPattern(
            re.compile(r"Quill\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Quill banner comment",
        ),
    )
