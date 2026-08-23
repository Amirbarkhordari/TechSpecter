"""UIkit version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class UiKitVersionExtractor(PatternVersionExtractor):
    """Extract UIkit versions from JavaScript resources."""

    technology_id = "uikit"
    aliases = frozenset({"ui-kit"})
    content_markers = frozenset({"UIkit", "uikit"})
    patterns = (
        ExtractionPattern(
            re.compile(r'UIkit\.version\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "UIkit.version runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"uikit@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "uikit package path",
        ),
        ExtractionPattern(
            re.compile(r"UIkit\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "UIkit banner comment",
        ),
    )
