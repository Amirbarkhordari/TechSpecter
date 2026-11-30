"""Detector for same-expression string-literal concatenations forming known shapes."""

from __future__ import annotations

from techspecter.sensitive_intelligence.concat_secrets import find_concatenated_known_secrets
from techspecter.sensitive_intelligence.context_window import build_evidence_window
from techspecter.sensitive_intelligence.detectors.base import BaseSensitiveDetector, DetectorMatch
from techspecter.sensitive_intelligence.models import FindingCategory, FindingType, SeverityLevel


class ConcatSecretDetector(BaseSensitiveDetector):
    """Emit matches when adjacent literals join into a known provider/token shape."""

    detector_id = "concat-secret-detector"
    finding_type = FindingType.SECRET

    def detect(self, content: str) -> list[DetectorMatch]:
        matches: list[DetectorMatch] = []
        for item in find_concatenated_known_secrets(content):
            window = build_evidence_window(content, item.match_start, item.match_end)
            matches.append(
                DetectorMatch(
                    finding_type=FindingType.SECRET,
                    subtype=item.shape.subtype,
                    matched_value=f"{item.shape.subtype} [redacted]",
                    matched_pattern=item.shape.pattern.pattern,
                    confidence=90.0,
                    severity=SeverityLevel.CRITICAL,
                    evidence=window.snippet or item.evidence,
                    line_number=window.line_number,
                    byte_offset=window.byte_offset,
                    column_number=window.column_number,
                    category=FindingCategory.SECRETS,
                    rule_id=item.shape.rule_id,
                    rule_name=f"Concatenated {item.shape.description}",
                    description=(
                        "Same-expression string concatenation formed a known "
                        f"{item.shape.description} shape."
                    ),
                    recommendation=(
                        "Rotate the credential; avoid splitting secrets across literals."
                    ),
                    raw_value=item.combined_value,
                )
            )
        return matches
