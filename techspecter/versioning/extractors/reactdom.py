"""React DOM version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class ReactDOMVersionExtractor(PatternVersionExtractor):
    """Extract React DOM versions from JavaScript resources."""

    technology_id = "reactdom"
    aliases = frozenset({"react-dom"})
    content_markers = frozenset({"ReactDOM", "react-dom", "react-dom-client"})
    patterns = (
        ExtractionPattern(
            re.compile(r'ReactDOM\.version\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "ReactDOM.version runtime constant",
        ),
        ExtractionPattern(
            re.compile(r'version\s*:\s*"([\d.]+(?:[-+][\w.-]+)?)"[^}]*rendererPackageName\s*:\s*"react-dom"'),
            VersionEvidenceType.FRAMEWORK_OBJECT,
            "React DevTools inject version",
        ),
        ExtractionPattern(
            re.compile(r'rendererPackageName\s*:\s*"react-dom"[^}]*version\s*:\s*"([\d.]+(?:[-+][\w.-]+)?)"'),
            VersionEvidenceType.FRAMEWORK_OBJECT,
            "React DevTools renderer version",
        ),
        ExtractionPattern(
            re.compile(r"react-dom@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "react-dom package path",
        ),
    )
