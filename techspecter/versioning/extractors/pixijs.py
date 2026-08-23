"""PixiJS version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class PixiJsVersionExtractor(PatternVersionExtractor):
    """Extract PixiJS versions from JavaScript resources."""

    technology_id = "pixijs"
    aliases = frozenset({"pixi", "pixi-js"})
    content_markers = frozenset({"PIXI", "pixi.js"})
    patterns = (
        ExtractionPattern(
            re.compile(r'PIXI\.VERSION\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "PIXI.VERSION runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"pixi\.js@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "pixi.js package path",
        ),
        ExtractionPattern(
            re.compile(r"@pixi/[\w-]+@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "@pixi scoped package path",
        ),
        ExtractionPattern(
            re.compile(r"[Pp]ixi(?:\.js)?\s+v([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "PixiJS banner comment",
        ),
    )
