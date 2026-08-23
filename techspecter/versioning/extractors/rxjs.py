"""RxJS version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class RxJsVersionExtractor(PatternVersionExtractor):
    """Extract RxJS versions from JavaScript resources."""

    technology_id = "rxjs"
    aliases = frozenset({"rxjs-js"})
    content_markers = frozenset({"rxjs", "Observable", "Subject"})
    patterns = (
        ExtractionPattern(
            re.compile(r'Rx\.VERSION\s*=\s*\{[^}]*?full\s*:\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "Rx.VERSION runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"rxjs@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "rxjs package path",
        ),
        ExtractionPattern(
            re.compile(r"[Rr]xJS\s+v([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "RxJS banner comment",
        ),
    )
