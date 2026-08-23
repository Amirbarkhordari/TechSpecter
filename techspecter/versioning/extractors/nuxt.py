"""Nuxt version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class NuxtVersionExtractor(PatternVersionExtractor):
    """Extract Nuxt versions from JavaScript resources."""

    technology_id = "nuxt"
    content_markers = frozenset({"nuxt", "__NUXT"})
    patterns = (
        ExtractionPattern(
            re.compile(r'nuxt\.version\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "nuxt.version runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"nuxt@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "nuxt package path",
        ),
        ExtractionPattern(
            re.compile(r'buildAssetsDir[^,]*,\s*version\s*:\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.FRAMEWORK_OBJECT,
            "Nuxt build version object",
        ),
        ExtractionPattern(
            re.compile(r"[Nn]uxt\.js\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Nuxt.js banner comment",
        ),
    )
