"""Stimulus version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class StimulusVersionExtractor(PatternVersionExtractor):
    """Extract Stimulus versions from JavaScript resources."""

    technology_id = "stimulus"
    aliases = frozenset({"stimulusjs", "hotwired-stimulus"})
    content_markers = frozenset({"stimulus", "Stimulus"})
    patterns = (
        ExtractionPattern(
            re.compile(r'stimulus@([\d.]+(?:[-+][\w.-]+)?)'),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "stimulus package path",
        ),
        ExtractionPattern(
            re.compile(r"@hotwired/stimulus@?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "@hotwired/stimulus package path",
        ),
        ExtractionPattern(
            re.compile(r"Stimulus\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Stimulus banner comment",
        ),
    )
