"""Svelte version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class SvelteVersionExtractor(PatternVersionExtractor):
    """Extract Svelte versions from JavaScript resources."""

    technology_id = "svelte"
    content_markers = frozenset({"svelte"})
    patterns = (
        ExtractionPattern(
            re.compile(r'svelte.VERSION\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "svelte.VERSION runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"svelte@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "svelte package path",
        ),
        ExtractionPattern(
            re.compile(r"[Ss]velte\s+v([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Svelte banner comment",
        ),
    )
