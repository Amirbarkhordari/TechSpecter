"""Remix version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class RemixVersionExtractor(PatternVersionExtractor):
    """Extract Remix versions from JavaScript resources."""

    technology_id = "remix"
    content_markers = frozenset({"remix", "@remix-run"})
    patterns = (
        ExtractionPattern(
            re.compile(r"@remix-run/[\w-]+@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "@remix-run scoped package path",
        ),
        ExtractionPattern(
            re.compile(r"[Rr]emix\s+v([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Remix banner comment",
        ),
    )
