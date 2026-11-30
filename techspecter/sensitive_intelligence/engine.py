"""Sensitive intelligence engine."""

from __future__ import annotations

import hashlib
import logging
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime

from techspecter.models.discovery import DiscoveryResult
from techspecter.sensitive_intelligence.candidates.correlation import CandidateCorrelator
from techspecter.sensitive_intelligence.candidates.models import ValidationState
from techspecter.sensitive_intelligence.candidates.severity import calibrate_candidate
from techspecter.sensitive_intelligence.candidates.validator import SensitiveCandidateValidator
from techspecter.sensitive_intelligence.detectors.dataflow_secrets import (
    DataflowLightSecretDetector,
)
from techspecter.sensitive_intelligence.javascript_intel import extract_javascript_config_snippets
from techspecter.sensitive_intelligence.models import (
    FindingCategory,
    FindingType,
    SensitiveFindingRecord,
    SensitiveIntelligenceReport,
    SensitiveIntelligenceSummary,
    SeverityLevel,
)
from techspecter.sensitive_intelligence.object_membership import stamp_object_membership
from techspecter.sensitive_intelligence.registry import DetectorRegistry
from techspecter.sensitive_intelligence.sourcemap_provenance import (
    build_sourcemap_links,
    provenance_group_id,
)
from techspecter.sensitive_intelligence.sources import collect_text_assets
from techspecter.sensitive_intelligence.target_scope import resolve_asset_scope, scope_key
from techspecter.sensitive_intelligence.tracker import FindingTracker

logger = logging.getLogger(__name__)

_DATAFLOW_DETECTOR_ID = "dataflow-light-secret-detector"


@dataclass(slots=True)
class SensitiveIntelligenceEngine:
    """Analyze downloaded textual assets for sensitive data and secrets."""

    registry: DetectorRegistry = field(default_factory=DetectorRegistry)
    validator: SensitiveCandidateValidator = field(default_factory=SensitiveCandidateValidator)
    correlator: CandidateCorrelator = field(default_factory=CandidateCorrelator)
    # SI-R6 experimental: bounded local alias / alias-concat recovery (default off).
    enable_dataflow_light: bool = False

    def __post_init__(self) -> None:
        if self.enable_dataflow_light:
            existing = {item.detector_id for item in self.registry.all()}
            if _DATAFLOW_DETECTOR_ID not in existing:
                self.registry.register(DataflowLightSecretDetector())

    def build(self, discovery: DiscoveryResult) -> SensitiveIntelligenceReport:
        """Run detectors, validate candidates, correlate, calibrate, and confirm."""
        started = time.perf_counter()
        target_url = str(discovery.target.url)
        assets = collect_text_assets(discovery)
        tracker = FindingTracker()
        candidate_stats = {"confirmed": 0, "rejected": 0, "candidate_only": 0}

        logger.info(
            "Sensitive intelligence starting for %s: %d textual assets",
            target_url,
            len(assets),
        )

        sourcemap_links = build_sourcemap_links(assets)
        all_candidates = []

        for asset in assets:
            asset_scope = resolve_asset_scope(asset.url, target_url=target_url)
            asset_scope_key = scope_key(asset_scope)
            # Cross-asset pairing only when the asset host exactly matches the target.
            target_scope = resolve_asset_scope(target_url, target_url=target_url)
            cross_asset_scope = (
                asset_scope_key
                if asset_scope is not None
                and target_scope is not None
                and asset_scope.key == target_scope.key
                else None
            )
            prov_group = provenance_group_id(asset.url, sourcemap_links)

            # Accumulate body + structural snippets into one per-asset batch so
            # same-asset pairs are not fragmented across scan targets (SI-R5).
            asset_batch = []
            scan_targets = [asset.content, *extract_javascript_config_snippets(asset.content)]
            for content in scan_targets:
                content_digest = hashlib.sha256(
                    content.encode("utf-8", errors="replace"),
                ).hexdigest()[:16]
                for detector in self.registry.all():
                    for match in detector.detect(content):
                        candidate = self.validator.validate_match(
                            match,
                            detector_id=detector.detector_id,
                            source=asset,
                        )
                        candidate.target_scope_id = cross_asset_scope
                        candidate.provenance_group_id = prov_group
                        candidate.scan_content_digest = content_digest
                        asset_batch.append(candidate)

            stamp_object_membership(asset_batch, asset.content)
            all_candidates.extend(asset_batch)

        correlations = self.correlator.correlate(
            all_candidates,
            sourcemap_links=sourcemap_links,
        )
        correlated_candidates = self.correlator.apply_correlations(
            all_candidates,
            correlations,
        )

        for candidate in all_candidates:
            related = [
                item
                for item in correlations
                if candidate.candidate_id in item.candidate_ids
                or item.correlation_id in candidate.correlation_ids
            ]
            calibrate_candidate(candidate, correlations=related)
            _record_candidate_stat(candidate_stats, candidate.validation_state)
            tracker.add_confirmed_candidate(candidate)

        for candidate in correlated_candidates:
            related = [
                item for item in correlations if item.correlation_id in candidate.correlation_ids
            ]
            calibrate_candidate(candidate, correlations=related)
            _record_candidate_stat(candidate_stats, candidate.validation_state)
            tracker.add_confirmed_candidate(candidate)

        findings = sorted(
            tracker.all(),
            key=lambda item: (-_severity_rank(item.severity), -item.confidence, item.subtype),
        )
        summary = _build_summary(findings, assets_analyzed=len(assets))
        elapsed_ms = (time.perf_counter() - started) * 1000

        report = SensitiveIntelligenceReport(
            target_url=target_url,
            findings=findings,
            summary=summary,
            elapsed_ms=elapsed_ms,
            generated_at=datetime.now(tz=UTC),
        )
        logger.info(
            "Sensitive intelligence complete for %s: %d findings from %d assets "
            "(%.0f ms; confirmed=%d rejected=%d candidate_only=%d)",
            target_url,
            summary.total_findings,
            len(assets),
            elapsed_ms,
            candidate_stats["confirmed"],
            candidate_stats["rejected"],
            candidate_stats["candidate_only"],
        )
        return report


def _record_candidate_stat(stats: dict[str, int], state: ValidationState) -> None:
    if state == ValidationState.CONFIRMED:
        stats["confirmed"] += 1
    elif state == ValidationState.REJECTED:
        stats["rejected"] += 1
    else:
        stats["candidate_only"] += 1


def _build_summary(
    findings: list[SensitiveFindingRecord],
    *,
    assets_analyzed: int,
) -> SensitiveIntelligenceSummary:
    summary = SensitiveIntelligenceSummary(assets_analyzed=assets_analyzed)
    for item in findings:
        summary.total_findings += 1
        if item.severity == SeverityLevel.CRITICAL:
            summary.critical_severity += 1
        elif item.severity == SeverityLevel.HIGH:
            summary.high_severity += 1
        elif item.severity == SeverityLevel.MEDIUM:
            summary.medium_severity += 1
        elif item.severity == SeverityLevel.LOW:
            summary.low_severity += 1
        else:
            summary.informational_severity += 1

        if item.category == FindingCategory.SECRETS:
            summary.secrets += 1
        elif item.category == FindingCategory.CREDENTIALS:
            summary.credentials += 1
        elif item.category == FindingCategory.SENSITIVE_CONFIGURATION:
            summary.sensitive_configuration += 1
        elif item.category == FindingCategory.DEVELOPER_ARTIFACTS:
            summary.developer_artifacts += 1
        elif item.finding_type == FindingType.EMAIL:
            summary.emails += 1
        elif item.finding_type == FindingType.PHONE:
            summary.phones += 1
        elif item.finding_type == FindingType.URL:
            summary.urls += 1
        elif item.finding_type in {FindingType.DOMAIN, FindingType.HOSTNAME}:
            summary.domains += 1
        elif item.finding_type == FindingType.IP:
            summary.ips += 1
        elif item.finding_type == FindingType.UUID:
            summary.uuids += 1
        elif item.finding_type == FindingType.COMMENT:
            summary.comments += 1
        else:
            summary.other += 1
    return summary


def _severity_rank(severity: SeverityLevel) -> int:
    return {
        SeverityLevel.CRITICAL: 5,
        SeverityLevel.HIGH: 4,
        SeverityLevel.MEDIUM: 3,
        SeverityLevel.LOW: 2,
        SeverityLevel.INFORMATIONAL: 1,
    }[severity]
