"""Axios version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class AxiosVersionExtractor(PatternVersionExtractor):
    """Extract Axios versions from JavaScript resources."""

    technology_id = "axios"
    content_markers = frozenset({"axios", "Axios"})
    patterns = (
        ExtractionPattern(
            re.compile(r'axios\.VERSION\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "axios.VERSION runtime constant",
        ),
        ExtractionPattern(
            re.compile(r'version\s*:\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\'][^}]*?package:? ?"axios'),
            VersionEvidenceType.FRAMEWORK_OBJECT,
            "Axios package metadata object",
        ),
        ExtractionPattern(
            re.compile(r"axios@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "axios package path",
        ),
        ExtractionPattern(
            re.compile(r"Axios/v([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Axios user-agent banner",
        ),
    )
