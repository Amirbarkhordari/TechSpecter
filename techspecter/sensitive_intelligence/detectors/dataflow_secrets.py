"""Experimental detector for SI-R6 local dataflow-light recoveries."""

from __future__ import annotations

from techspecter.sensitive_intelligence.context_window import build_evidence_window
from techspecter.sensitive_intelligence.dataflow_light import (
    RecoveryKind,
    find_dataflow_known_secrets,
)
from techspecter.sensitive_intelligence.detectors.base import BaseSensitiveDetector, DetectorMatch
from techspecter.sensitive_intelligence.models import FindingCategory, FindingType, SeverityLevel


class DataflowLightSecretDetector(BaseSensitiveDetector):
    """Emit matches for locally resolved literal aliases matching known shapes.

    Confidence/severity are intentionally weaker than direct literal detectors;
    provider/structure corroboration still flows through the validation spine.
    """

    detector_id = "dataflow-light-secret-detector"
    finding_type = FindingType.SECRET

    def detect(self, content: str) -> list[DetectorMatch]:
        matches: list[DetectorMatch] = []
        for item in find_dataflow_known_secrets(content):
            window = build_evidence_window(content, item.use_start, item.use_end)
            kind_label = (
                "local alias"
                if item.kind == RecoveryKind.LOCAL_LITERAL_ALIAS
                else "local alias concatenation"
            )
            raw_evidence = window.snippet or item.evidence[:200]
            safe_evidence = raw_evidence.replace(item.resolved_value, "[redacted]")
            matches.append(
                DetectorMatch(
                    finding_type=FindingType.SECRET,
                    subtype=item.shape.subtype,
                    matched_value=f"{item.shape.subtype} [redacted]",
                    matched_pattern=f"dataflow-light:{item.kind.value}",
                    confidence=82.0,
                    severity=SeverityLevel.HIGH,
                    evidence=safe_evidence,
                    line_number=window.line_number,
                    byte_offset=window.byte_offset,
                    column_number=window.column_number,
                    category=FindingCategory.SECRETS,
                    rule_id=item.shape.rule_id,
                    rule_name=f"Dataflow-light {item.shape.description}",
                    description=(
                        f"Recovered {item.shape.description} via bounded {kind_label} "
                        f"({item.binding_name})."
                    ),
                    recommendation=(
                        "Rotate the credential; avoid aliasing secrets through local variables."
                    ),
                    raw_value=item.resolved_value,
                )
            )
        return matches
