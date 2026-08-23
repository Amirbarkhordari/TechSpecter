"""Parcel version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class ParcelVersionExtractor(PatternVersionExtractor):
    """Extract Parcel versions from JavaScript resources."""

    technology_id = "parcel"
    content_markers = frozenset({"parcel", "@parcel"})
    patterns = (
        ExtractionPattern(
            re.compile(r"parcel@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "parcel package path",
        ),
        ExtractionPattern(
            re.compile(r"@parcel/[\w-]+@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "@parcel scoped package path",
        ),
        ExtractionPattern(
            re.compile(r"[Pp]arcel\s+v([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Parcel banner comment",
        ),
    )
