"""CKEditor version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class CKEditorVersionExtractor(PatternVersionExtractor):
    """Extract CKEditor versions from JavaScript resources."""

    technology_id = "ckeditor"
    aliases = frozenset({"ckeditor5", "ckeditor4", "ck-editor"})
    content_markers = frozenset({"CKEDITOR", "CKEditor", "ckeditor", "@ckeditor"})
    patterns = (
        ExtractionPattern(
            re.compile(r'CKEDITOR\.version\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "CKEDITOR.version runtime constant",
        ),
        ExtractionPattern(
            re.compile(r'version\s*[:=]\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\'][^}]{0,60}?[Cc][Kk][Ee]ditor'),
            VersionEvidenceType.FRAMEWORK_OBJECT,
            "CKEditor version object",
        ),
        ExtractionPattern(
            re.compile(r"@ckeditor/[\w-]+@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "@ckeditor scoped package path",
        ),
        ExtractionPattern(
            re.compile(r"ckeditor(?:4|5)?@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "ckeditor package path",
        ),
    )
