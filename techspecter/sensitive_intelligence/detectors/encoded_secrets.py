"""Detector for assignment-bound encoded values that decode to known shapes."""

from __future__ import annotations

from techspecter.sensitive_intelligence.context_window import build_evidence_window
from techspecter.sensitive_intelligence.detectors.base import BaseSensitiveDetector, DetectorMatch
from techspecter.sensitive_intelligence.encoding import find_decoded_known_secrets
from techspecter.sensitive_intelligence.models import FindingCategory, FindingType, SeverityLevel


class EncodedSecretDetector(BaseSensitiveDetector):
    """Emit matches when a bounded decode yields a known provider/token shape."""

    detector_id = "encoded-secret-detector"
    finding_type = FindingType.SECRET

    def detect(self, content: str) -> list[DetectorMatch]:
        matches: list[DetectorMatch] = []
        for item in find_decoded_known_secrets(content):
            window = build_evidence_window(content, item.match_start, item.match_end)
            matches.append(
                DetectorMatch(
                    finding_type=FindingType.SECRET,
                    subtype=item.shape.subtype,
                    matched_value=f"{item.shape.subtype} [redacted]",
                    matched_pattern=item.shape.pattern.pattern,
                    confidence=92.0,
                    severity=SeverityLevel.CRITICAL,
                    evidence=window.snippet or item.evidence,
                    line_number=window.line_number,
                    byte_offset=window.byte_offset,
                    column_number=window.column_number,
                    category=FindingCategory.SECRETS,
                    rule_id=item.shape.rule_id,
                    rule_name=f"Encoded {item.shape.description}",
                    description=(
                        f"Encoded ({item.encoding}) value decoded to a known "
                        f"{item.shape.description} shape."
                    ),
                    recommendation=(
                        "Rotate the credential; do not embed encoded secrets in client assets."
                    ),
                    raw_value=item.decoded_value,
                )
            )
        return matches
