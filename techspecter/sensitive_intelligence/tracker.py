"""Finding deduplication and tracking."""

from __future__ import annotations

import logging
import warnings
from dataclasses import dataclass, field
from uuid import uuid4

from techspecter.sensitive_intelligence.candidates.content_contract import (
    finding_content_key,
    finding_display_value,
    redact_secret_for_display,
    sanitize_evidence_snippet,
    sanitize_text_field,
    source_derived_secret_value,
)
from techspecter.sensitive_intelligence.candidates.models import SensitiveCandidate, ValidationState
from techspecter.sensitive_intelligence.detectors.base import (
    BaseSensitiveDetector,
    DetectorMatch,
    resolve_finding_category,
)
from techspecter.sensitive_intelligence.models import (
    DetectionPath,
    FindingCategory,
    FindingLocation,
    FindingType,
    SensitiveFindingRecord,
    ValidationStatus,
)
from techspecter.sensitive_intelligence.sources import TextAssetSource

logger = logging.getLogger(__name__)

_SECRET_LIKE = frozenset({FindingCategory.SECRETS, FindingCategory.CREDENTIALS})


@dataclass(slots=True)
class FindingTracker:
    """Track and deduplicate confirmed sensitive findings across assets."""

    _findings: dict[str, SensitiveFindingRecord] = field(default_factory=dict)

    def add_confirmed_candidate(
        self, candidate: SensitiveCandidate
    ) -> SensitiveFindingRecord | None:
        """Add a validated/confirmed candidate with asset attribution.

        Rejected and candidate-only results are ignored (not confirmed findings).
        Confirmed findings must carry source-derived secret content; detector/rule
        metadata alone never becomes ``matched_value``.
        """
        if candidate.validation_state != ValidationState.CONFIRMED:
            logger.debug(
                "Skipping non-confirmed candidate %s/%s (%s)",
                candidate.finding_type.value,
                candidate.subtype,
                candidate.validation_state.value,
            )
            return None

        display = finding_display_value(candidate)
        if display is None:
            logger.debug(
                "Skipping confirmed candidate without source-derived value %s/%s",
                candidate.finding_type.value,
                candidate.subtype,
            )
            return None

        match = candidate.match
        category = resolve_finding_category(match)
        secret = source_derived_secret_value(candidate)
        secret_payloads = (
            secret,
            candidate.analysis_value,
            match.raw_value,
            match.matched_value if "[redacted]" not in match.matched_value.lower() else None,
        )
        key = finding_content_key(candidate, display)
        location = FindingLocation(
            source_file=candidate.source_file,
            source_url=candidate.source_url,
            relative_path=candidate.relative_path,
            asset_id=candidate.asset_id,
            line_number=match.line_number,
            column_number=match.column_number,
            byte_offset=match.byte_offset,
        )
        existing = self._findings.get(key)
        if existing is not None:
            return self._merge(
                existing,
                location,
                candidate.confidence,
                key,
                correlation_ids=list(candidate.correlation_ids),
                correlation_types=_correlation_types_for_candidate(candidate),
            )

        safe_evidence = sanitize_evidence_snippet(
            match.evidence,
            secrets=secret_payloads,
            category=category,
        )
        record = SensitiveFindingRecord(
            finding_id=str(uuid4()),
            finding_type=match.finding_type,
            category=category,
            subtype=match.subtype,
            severity=candidate.severity,
            confidence=candidate.confidence,
            confidence_level=BaseSensitiveDetector.confidence_level(candidate.confidence),
            matched_value=display,
            matched_pattern=match.matched_pattern,
            detector_name=candidate.detector_id,
            rule_id=match.rule_id,
            rule_name=match.rule_name,
            description=sanitize_text_field(
                match.description,
                secrets=secret_payloads,
                category=category,
            ),
            recommendation=sanitize_text_field(
                match.recommendation,
                secrets=secret_payloads,
                category=category,
            ),
            evidence=safe_evidence,
            locations=[location],
            source_files=[candidate.source_file] if candidate.source_file else [],
            relative_paths=[
                candidate.relative_path or candidate.source_file or "",
            ],
            occurrence_count=1,
            detection_path=DetectionPath.SENSITIVE_INTELLIGENCE_ENGINE,
            validation_status=ValidationStatus.CONFIRMED,
            positive_evidence=[item.value for item in candidate.positive_evidence],
            negative_evidence=[item.value for item in candidate.negative_evidence],
            correlation_ids=list(candidate.correlation_ids),
            correlation_types=_correlation_types_for_candidate(candidate),
        )
        # Drop empty relative path placeholders.
        record = record.model_copy(
            update={"relative_paths": [item for item in record.relative_paths if item]},
        )
        self._findings[key] = record
        logger.debug(
            "Created finding %s/%s in %s (path=%s status=%s)",
            match.finding_type.value,
            match.subtype,
            candidate.source_file,
            record.detection_path.value,
            record.validation_status.value,
        )
        return record

    def add_match(
        self,
        match: DetectorMatch,
        *,
        detector: BaseSensitiveDetector,
        source: TextAssetSource,
        allow_unvalidated_legacy: bool = False,
    ) -> SensitiveFindingRecord:
        """Legacy helper: add a match without candidate validation.

        This path bypasses ``SensitiveCandidateValidator`` and must not be used by
        production CLI engines. Callers must pass ``allow_unvalidated_legacy=True``
        explicitly (tests / controlled compatibility only). Resulting records are
        labeled ``validation_status=unvalidated``.
        """
        if not allow_unvalidated_legacy:
            raise RuntimeError(
                "FindingTracker.add_match is a legacy unvalidated bypass. "
                "Production callers must use add_confirmed_candidate after "
                "SensitiveCandidateValidator. Tests may pass "
                "allow_unvalidated_legacy=True explicitly."
            )

        warnings.warn(
            "FindingTracker.add_match is deprecated and produces unvalidated findings. "
            "Prefer add_confirmed_candidate via the candidate-validation spine.",
            DeprecationWarning,
            stacklevel=2,
        )

        category = resolve_finding_category(match)
        secret = match.raw_value or (
            match.matched_value if "[redacted]" not in match.matched_value.lower() else None
        )
        display = match.matched_value
        if category in _SECRET_LIKE and secret and "[redacted]" not in display.lower():
            display = redact_secret_for_display(secret)

        key = _finding_key(match, display_value=display)
        location = FindingLocation(
            source_file=source.filename,
            source_url=source.url,
            relative_path=source.relative_path,
            asset_id=source.asset_id,
            line_number=match.line_number,
            column_number=match.column_number,
            byte_offset=match.byte_offset,
        )
        existing = self._findings.get(key)
        if existing is not None:
            return self._merge(existing, location, match.confidence, key)

        record = SensitiveFindingRecord(
            finding_id=str(uuid4()),
            finding_type=match.finding_type,
            category=category,
            subtype=match.subtype,
            severity=match.severity,
            confidence=match.confidence,
            confidence_level=detector.confidence_level(match.confidence),
            matched_value=display,
            matched_pattern=match.matched_pattern,
            detector_name=detector.detector_id,
            rule_id=match.rule_id,
            rule_name=match.rule_name,
            description=sanitize_text_field(
                match.description,
                secret=secret,
                category=category,
            ),
            recommendation=sanitize_text_field(
                match.recommendation,
                secret=secret,
                category=category,
            ),
            evidence=sanitize_evidence_snippet(
                match.evidence,
                secret=secret,
                category=category,
            ),
            locations=[location],
            source_files=[source.filename],
            relative_paths=[source.relative_path or source.filename],
            occurrence_count=1,
            detection_path=DetectionPath.SENSITIVE_INTELLIGENCE_ENGINE,
            validation_status=ValidationStatus.UNVALIDATED,
            positive_evidence=[],
            negative_evidence=[],
            correlation_ids=[],
            correlation_types=[],
        )
        self._findings[key] = record
        logger.debug(
            "Created unvalidated legacy finding %s/%s in %s",
            match.finding_type.value,
            match.subtype,
            source.filename,
        )
        return record

    def all(self) -> list[SensitiveFindingRecord]:
        """Return all tracked findings."""
        return list(self._findings.values())

    def _merge(
        self,
        existing: SensitiveFindingRecord,
        location: FindingLocation,
        confidence: float,
        key: str,
        *,
        correlation_ids: list[str] | None = None,
        correlation_types: list[str] | None = None,
    ) -> SensitiveFindingRecord:
        locations = list(existing.locations)
        if not _location_exists(locations, location):
            locations.append(location)
        files = sorted(set(existing.source_files) | {location.source_file or ""})
        files = [item for item in files if item]
        rel_paths = sorted(
            set(existing.relative_paths) | {location.relative_path or location.source_file or ""}
        )
        rel_paths = [item for item in rel_paths if item]
        merged_confidence = min(100.0, max(existing.confidence, confidence) + 2.0)
        merged_ids = list(
            dict.fromkeys([*existing.correlation_ids, *(correlation_ids or [])]),
        )
        merged_types = list(
            dict.fromkeys([*existing.correlation_types, *(correlation_types or [])]),
        )
        updated = existing.model_copy(
            update={
                "locations": locations,
                "source_files": files,
                "relative_paths": rel_paths,
                "occurrence_count": existing.occurrence_count + 1,
                "confidence": merged_confidence,
                "confidence_level": BaseSensitiveDetector.confidence_level(merged_confidence),
                "correlation_ids": merged_ids,
                "correlation_types": merged_types,
            },
        )
        self._findings[key] = updated
        logger.debug(
            "Merged duplicate finding %s/%s (occurrences=%d)",
            updated.finding_type.value,
            updated.subtype,
            updated.occurrence_count,
        )
        return updated


def _finding_key(match: DetectorMatch, *, display_value: str | None = None) -> str:
    value = display_value if display_value is not None else match.matched_value
    return "|".join(
        [
            match.finding_type.value,
            match.subtype,
            value,
        ],
    )


def _location_exists(locations: list[FindingLocation], candidate: FindingLocation) -> bool:
    for item in locations:
        if (
            item.source_url == candidate.source_url
            and item.line_number == candidate.line_number
            and item.byte_offset == candidate.byte_offset
        ):
            return True
    return False


def _correlation_types_for_candidate(candidate: SensitiveCandidate) -> list[str]:
    """Derive correlation type labels from candidate subtype when correlated."""
    subtype = candidate.subtype or ""
    labels: list[str] = []
    if (
        subtype.startswith("correlated-")
        or subtype == "source-map-provenance"
        or (candidate.finding_type == FindingType.CREDENTIAL and "correlated" in subtype)
    ):
        labels.append(subtype)
    # Member findings may carry correlation_ids without a correlated-* subtype.
    if candidate.correlation_ids and not labels:
        labels.append("correlated-member")
    return labels
