"""Shared helpers for passive artifact analyzers."""

from __future__ import annotations

from techspecter.analysis.models.evidence import Evidence
from techspecter.analysis.models.finding import Finding, FindingCategory, Severity
from techspecter.models.artifact import ArtifactReference
from techspecter.sensitive_intelligence.candidates.content_contract import (
    redact_secret_for_display,
)
from techspecter.sensitive_intelligence.models import DetectionPath, ValidationStatus

# Metadata keys used for dual-path clarity (SI-R1).
DETECTION_PATH_METADATA_KEY = "detection_path"
VALIDATION_STATUS_METADATA_KEY = "validation_status"


def _artifact_path_metadata(
    *,
    extra: dict[str, object] | None = None,
) -> dict[str, object]:
    """Attach explicit unvalidated artifact-path provenance."""
    metadata: dict[str, object] = {
        DETECTION_PATH_METADATA_KEY: DetectionPath.ANALYSIS_ARTIFACT_PIPELINE.value,
        VALIDATION_STATUS_METADATA_KEY: ValidationStatus.UNVALIDATED.value,
        "si_candidate_validated": False,
    }
    if extra:
        metadata.update(extra)
    return metadata


def build_artifact_finding(
    *,
    finding_id: str,
    analyzer_id: str,
    category: FindingCategory | str,
    title: str,
    description: str,
    severity: Severity = Severity.INFO,
    confidence: float = 100.0,
    recommendation: str | None = None,
    location: str | None = None,
    url: str | None = None,
    snippet: str | None = None,
    source: str = "passive-artifact",
    references: list[str] | None = None,
    metadata: dict[str, object] | None = None,
) -> Finding:
    """Build a normalized artifact finding."""
    evidence: list[Evidence] = []
    if snippet is not None:
        evidence.append(Evidence(snippet=snippet, url=url))
    elif url is not None:
        evidence.append(Evidence(url=url))

    finding_metadata = _artifact_path_metadata(extra={"source": source})
    if references:
        finding_metadata["references"] = references
    if metadata:
        finding_metadata.update(metadata)
    # Ensure dual-path labels cannot be overwritten to imply SI confirmation.
    finding_metadata[DETECTION_PATH_METADATA_KEY] = DetectionPath.ANALYSIS_ARTIFACT_PIPELINE.value
    finding_metadata[VALIDATION_STATUS_METADATA_KEY] = ValidationStatus.UNVALIDATED.value
    finding_metadata["si_candidate_validated"] = False

    return Finding(
        id=finding_id,
        analyzer=analyzer_id,
        category=category,
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        evidence=evidence,
        location=location,
        recommendation=recommendation,
        metadata=finding_metadata,
    )


def finding_from_reference(
    *,
    analyzer_id: str,
    reference: ArtifactReference,
    index: int,
    title_prefix: str,
    recommendation: str | None = None,
    severity: Severity = Severity.INFO,
    confidence: float = 90.0,
    category: FindingCategory | str = FindingCategory.SENSITIVE_ARTIFACT,
) -> Finding:
    """Build a finding from an artifact reference."""
    secret_like = reference.category == "secret"
    safe_snippet: str | None
    if secret_like:
        # Unvalidated artifact path: never export raw secret payloads or
        # reconstruct them via evidence snippets / metadata.value.
        display_value = reference.value
        if display_value and "[redacted]" not in display_value.lower():
            display_value = redact_secret_for_display(display_value)
        safe_snippet = f"{reference.artifact_type} context [redacted]"
        meta_value: object = display_value
    else:
        display_value = reference.value
        safe_snippet = reference.snippet or (reference.value[:200] if reference.value else None)
        meta_value = reference.value

    return build_artifact_finding(
        finding_id=f"{analyzer_id}:{reference.artifact_type}:{index}",
        analyzer_id=analyzer_id,
        category=category,
        title=f"{title_prefix}: {reference.artifact_type}",
        description=(
            f"Passive {reference.artifact_type} indicator detected in " f"{reference.source}."
        ),
        severity=severity,
        confidence=confidence,
        recommendation=recommendation,
        location=reference.location,
        url=reference.location,
        snippet=safe_snippet,
        metadata={
            "artifact_type": reference.artifact_type,
            "category": reference.category,
            "reference_source": reference.source,
            "value": meta_value,
            **reference.metadata,
        },
    )
