"""Ember.js version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class EmberVersionExtractor(PatternVersionExtractor):
    """Extract Ember.js versions from JavaScript resources."""

    technology_id = "ember"
    aliases = frozenset({"emberjs", "ember-js"})
    content_markers = frozenset({"Ember"})
    patterns = (
        ExtractionPattern(
            re.compile(r'Ember\.VERSION\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "Ember.VERSION runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"ember@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "ember package path",
        ),
        ExtractionPattern(
            re.compile(r"ember-source@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "ember-source package path",
        ),
        ExtractionPattern(
            re.compile(r"Ember\s+v([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Ember banner comment",
        ),
    )
