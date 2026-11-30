"""Sensitive intelligence engine."""

from __future__ import annotations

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
from techspecter.sensitive_intelligence.scan_bounds import (
    MAX_UNIQUE_SNIPPETS_PER_ASSET,
    ScanBoundsState,
    prepare_scan_content,
)
from techspecter.sensitive_intelligence.scan_work_index import ScanWorkIndex, content_digest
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
        bounds = ScanBoundsState()
        work_index = ScanWorkIndex(state=bounds)

        logger.info(
            "Sensitive intelligence starting for %s: %d textual assets",
            target_url,
            len(assets),
        )

        sourcemap_links = build_sourcemap_links(assets)
        all_candidates = []

        for asset in assets:
            work_index.reset_for_next_asset()
            asset_label = asset.filename or asset.url or "asset"
            prepared = prepare_scan_content(
                asset.content,
                asset_label=asset_label,
                state=bounds,
            )
            if prepared is None:
                bounds.assets_skipped += 1
                bounds.note(f"skipped empty asset ({asset_label})")
                continue

            bounds.assets_analyzed += 1
            asset_scope = resolve_asset_scope(asset.url, target_url=target_url)
            asset_scope_key = scope_key(asset_scope)
            target_scope = resolve_asset_scope(target_url, target_url=target_url)
            cross_asset_scope = (
                asset_scope_key
                if asset_scope is not None
                and target_scope is not None
                and asset_scope.key == target_scope.key
                else None
            )
            prov_group = provenance_group_id(asset.url, sourcemap_links)

            # Body first, then structural snippets (exact-digest dedupe within asset).
            raw_snippets = extract_javascript_config_snippets(prepared)
            scan_targets = _dedupe_scan_targets(
                prepared,
                raw_snippets,
                state=bounds,
            )

            asset_batch = []
            for content in scan_targets:
                digest = content_digest(content)
                if work_index.already_scanned(digest):
                    bounds.scan_targets_skipped_duplicate += 1
                    continue
                work_index.mark_scanned(digest)
                for detector in self.registry.all():
                    for match in work_index.detect(detector, content, digest=digest):
                        candidate = self.validator.validate_match(
                            match,
                            detector_id=detector.detector_id,
                            source=asset,
                        )
                        candidate.target_scope_id = cross_asset_scope
                        candidate.provenance_group_id = prov_group
                        candidate.scan_content_digest = digest
                        asset_batch.append(candidate)

            stamp_object_membership(asset_batch, prepared)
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
        summary = _build_summary(
            findings,
            assets_analyzed=bounds.assets_analyzed,
            assets_truncated=bounds.assets_truncated,
            assets_skipped=bounds.assets_skipped,
            snippets_deduped=bounds.snippets_deduped,
        )
        elapsed_ms = (time.perf_counter() - started) * 1000

        report = SensitiveIntelligenceReport(
            target_url=target_url,
            findings=findings,
            summary=summary,
            elapsed_ms=elapsed_ms,
            generated_at=datetime.now(tz=UTC),
            scan_completeness=bounds.completeness.value,
            scan_diagnostics=list(bounds.diagnostics),
            work_metrics={
                "detector_invocations": bounds.detector_invocations,
                "detector_cache_hits": bounds.detector_cache_hits,
                "scan_targets_skipped_duplicate": bounds.scan_targets_skipped_duplicate,
                "snippets_deduped": bounds.snippets_deduped,
                "assets_truncated": bounds.assets_truncated,
                "assets_skipped": bounds.assets_skipped,
            },
        )
        logger.info(
            "Sensitive intelligence complete for %s: %d findings from %d assets "
            "(%.0f ms; confirmed=%d rejected=%d candidate_only=%d; "
            "completeness=%s detect_calls=%d cache_hits=%d)",
            target_url,
            summary.total_findings,
            bounds.assets_analyzed,
            elapsed_ms,
            candidate_stats["confirmed"],
            candidate_stats["rejected"],
            candidate_stats["candidate_only"],
            bounds.completeness.value,
            bounds.detector_invocations,
            bounds.detector_cache_hits,
        )
        return report


def _dedupe_scan_targets(
    body: str,
    snippets: list[str],
    *,
    state: ScanBoundsState,
) -> list[str]:
    """Prefer full body, then unique snippet digests (cap unique snippets)."""
    targets: list[str] = []
    seen: set[str] = set()
    body_digest = content_digest(body)
    seen.add(body_digest)
    targets.append(body)

    unique_snippets = 0
    for snippet in snippets:
        if not snippet or not snippet.strip():
            continue
        digest = content_digest(snippet)
        if digest in seen:
            state.snippets_deduped += 1
            continue
        if unique_snippets >= MAX_UNIQUE_SNIPPETS_PER_ASSET:
            state.mark_partial(
                f"snippet unique-cap reached ({MAX_UNIQUE_SNIPPETS_PER_ASSET})",
            )
            break
        seen.add(digest)
        targets.append(snippet)
        unique_snippets += 1
    return targets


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
    assets_truncated: int = 0,
    assets_skipped: int = 0,
    snippets_deduped: int = 0,
) -> SensitiveIntelligenceSummary:
    summary = SensitiveIntelligenceSummary(
        assets_analyzed=assets_analyzed,
        assets_truncated=assets_truncated,
        assets_skipped=assets_skipped,
        snippets_deduped=snippets_deduped,
    )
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
