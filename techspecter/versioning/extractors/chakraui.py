"""Chakra UI version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class ChakraUiVersionExtractor(PatternVersionExtractor):
    """Extract Chakra UI versions from JavaScript resources."""

    technology_id = "chakra-ui"
    aliases = frozenset({"chakra", "chakraui"})
    content_markers = frozenset({"chakra", "@chakra-ui"})
    patterns = (
        ExtractionPattern(
            re.compile(r"@chakra-ui/[\w-]+@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "@chakra-ui scoped package path",
        ),
        ExtractionPattern(
            re.compile(r"Chakra\s+UI\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Chakra UI banner comment",
        ),
    )
