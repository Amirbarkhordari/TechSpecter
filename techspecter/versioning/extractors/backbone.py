"""Backbone.js version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class BackboneVersionExtractor(PatternVersionExtractor):
    """Extract Backbone.js versions from JavaScript resources."""

    technology_id = "backbone"
    aliases = frozenset({"backbonejs", "backbone-js"})
    content_markers = frozenset({"Backbone"})
    patterns = (
        ExtractionPattern(
            re.compile(r'Backbone\.VERSION\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "Backbone.VERSION runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"backbone@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "backbone package path",
        ),
        ExtractionPattern(
            re.compile(r"Backbone\.js\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Backbone.js banner comment",
        ),
    )
