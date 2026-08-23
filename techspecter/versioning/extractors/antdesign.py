"""Ant Design version extractor."""

from __future__ import annotations

import re

from techspecter.versioning.extractors.base import ExtractionPattern, PatternVersionExtractor
from techspecter.versioning.models import VersionEvidenceType


class AntDesignVersionExtractor(PatternVersionExtractor):
    """Extract Ant Design versions from JavaScript resources."""

    technology_id = "ant-design"
    aliases = frozenset({"antd", "antdesign"})
    content_markers = frozenset({"antd", "ant-design", "AntDesign"})
    patterns = (
        ExtractionPattern(
            re.compile(r'antd\.version\s*=\s*["\']([\d.]+(?:[-+][\w.-]+)?)["\']'),
            VersionEvidenceType.RUNTIME_CONSTANT,
            "antd.version runtime constant",
        ),
        ExtractionPattern(
            re.compile(r"antd@([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "antd package path",
        ),
        ExtractionPattern(
            re.compile(r"ant-design[^@]*@?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.PACKAGE_IDENTIFIER,
            "ant-design package path",
        ),
        ExtractionPattern(
            re.compile(r"Ant\s+Design\s+v?([\d.]+(?:[-+][\w.-]+)?)"),
            VersionEvidenceType.BANNER,
            "Ant Design banner comment",
        ),
    )
