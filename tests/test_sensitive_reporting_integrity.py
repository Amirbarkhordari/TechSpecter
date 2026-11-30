"""SI-R1 regression tests: reporting integrity, redaction, dual-path clarity."""

from __future__ import annotations

import json
import logging
from io import StringIO

import pytest
from rich.console import Console

from techspecter.analysis.artifact.helpers import finding_from_reference
from techspecter.analysis.models.finding import FindingCategory as ArtifactFindingCategory
from techspecter.analysis.models.finding import Severity as ArtifactSeverity
from techspecter.models.artifact import ArtifactReference
from techspecter.models.discovery import DiscoveryResult, DownloadResult, Target
from techspecter.reporting.engine import _map_finding as map_analysis_finding
from techspecter.sensitive_intelligence.candidates.content_contract import (
    redact_secret_for_display,
    sanitize_evidence_snippet,
)
from techspecter.sensitive_intelligence.cli_render import render_detail_block
from techspecter.sensitive_intelligence.detectors.base import DetectorMatch
from techspecter.sensitive_intelligence.detectors.emails import EmailDetector
from techspecter.sensitive_intelligence.engine import SensitiveIntelligenceEngine
from techspecter.sensitive_intelligence.models import (
    DetectionPath,
    FindingCategory,
    FindingType,
    SeverityLevel,
    ValidationStatus,
)
from techspecter.sensitive_intelligence.report import build_report_sensitive_intelligence
from techspecter.sensitive_intelligence.sources import TextAssetSource
from techspecter.sensitive_intelligence.tracker import FindingTracker

# Synthetic only — never use real credentials.
_SYNTH_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiJ0ZXN0LXVzZXIiLCJpYXQiOjE3MDAwMDAwMDB9."
    "dGVzdC1zaWduYXR1cmUtbm90LXJlYWw"
)
_SYNTH_PASSWORD = "SuperSecretSyntheticPassw0rd!"
_SYNTH_AWS = "AKIAIOSFODNN7EXAMPLE"
_SYNTH_GITHUB = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"


def _discovery_with_secret(content: str) -> DiscoveryResult:
    return DiscoveryResult(
        target=Target(url="https://example.com/", original_url="https://example.com"),
        downloads=[
            DownloadResult(
                url="https://example.com/config.js",
                filename="config.js",
                download_success=True,
                content=content,
            ),
        ],
    )


def test_confirmed_si_export_preserves_explanation_and_provenance() -> None:
    """Confirmed SI findings export description, path, validation, and evidence lists."""
    report = SensitiveIntelligenceEngine().build(
        _discovery_with_secret(
            f'const password = "{_SYNTH_PASSWORD}";\n' f'const token = "{_SYNTH_JWT}";\n'
        ),
    )
    export_model = build_report_sensitive_intelligence(report)
    assert export_model.findings
    confirmed = [
        item
        for item in export_model.findings
        if item.validation_status == ValidationStatus.CONFIRMED.value
    ]
    assert confirmed
    sample = confirmed[0]
    assert sample.detection_path == DetectionPath.SENSITIVE_INTELLIGENCE_ENGINE.value
    assert sample.validation_status == ValidationStatus.CONFIRMED.value
    assert sample.category is not None
    assert sample.detector_name
    # Explanation fields are optional but must serialize without crashing.
    payload = sample.model_dump(mode="json")
    assert "positive_evidence" in payload
    assert "negative_evidence" in payload
    assert "description" in payload
    assert "recommendation" in payload
    assert "rule_id" in payload
    assert "relative_paths" in payload


def test_secret_values_not_exposed_in_si_json_export() -> None:
    """Synthetic SECRET payloads must not appear in exported SI JSON."""
    report = SensitiveIntelligenceEngine().build(
        _discovery_with_secret(
            f'password: "{_SYNTH_PASSWORD}"\n'
            f'Authorization: "Bearer {_SYNTH_JWT}"\n'
            f'aws_key = "{_SYNTH_AWS}"\n'
            f'github = "{_SYNTH_GITHUB}"\n'
        ),
    )
    export_model = build_report_sensitive_intelligence(report)
    encoded = json.dumps(export_model.model_dump(mode="json"))
    assert _SYNTH_PASSWORD not in encoded
    assert _SYNTH_JWT not in encoded
    assert _SYNTH_AWS not in encoded
    assert _SYNTH_GITHUB not in encoded
    secret_findings = [
        item
        for item in export_model.findings
        if item.category in {FindingCategory.SECRETS.value, FindingCategory.CREDENTIALS.value}
    ]
    assert secret_findings
    for item in secret_findings:
        assert _SYNTH_PASSWORD not in item.matched_value
        assert _SYNTH_JWT not in item.matched_value
        if item.evidence:
            assert _SYNTH_PASSWORD not in item.evidence
            assert _SYNTH_JWT not in item.evidence


def test_secret_values_not_exposed_in_cli_detail_rendering() -> None:
    """CLI detail blocks must not print raw synthetic secrets."""
    report = SensitiveIntelligenceEngine().build(
        _discovery_with_secret(f'const password = "{_SYNTH_PASSWORD}";'),
    )
    buffer = StringIO()
    console = Console(file=buffer, force_terminal=False, width=120)
    for finding in report.findings:
        render_detail_block(finding, console=console)
    rendered = buffer.getvalue()
    assert _SYNTH_PASSWORD not in rendered


def test_evidence_sanitizer_replaces_secret_payload() -> None:
    """Evidence sanitizer replaces secret-like payloads with redacted display form."""
    evidence = f'password: "{_SYNTH_PASSWORD}" // nearby'
    sanitized = sanitize_evidence_snippet(
        evidence,
        secret=_SYNTH_PASSWORD,
        category=FindingCategory.CREDENTIALS,
    )
    assert sanitized is not None
    assert _SYNTH_PASSWORD not in sanitized
    assert "[redacted]" in sanitized or "…" in sanitized


def test_logging_path_does_not_emit_raw_secret(caplog: pytest.LogCaptureFixture) -> None:
    """Tracker debug logs must not include raw synthetic secret values."""
    caplog.set_level(logging.DEBUG)
    report = SensitiveIntelligenceEngine().build(
        _discovery_with_secret(f'password = "{_SYNTH_PASSWORD}";'),
    )
    assert report.findings
    joined = "\n".join(record.message for record in caplog.records)
    assert _SYNTH_PASSWORD not in joined


def test_artifact_findings_are_labeled_unvalidated() -> None:
    """Artifact pipeline findings must declare unvalidated artifact path."""
    reference = ArtifactReference(
        artifact_type="github-token",
        category="secret",
        value="github-token [redacted]",
        source="app.js",
        location="https://example.com/app.js",
        snippet="github-token context [redacted]",
        metadata={"redacted": True},
    )
    finding = finding_from_reference(
        analyzer_id="secret-pattern-analyzer",
        reference=reference,
        index=1,
        title_prefix="Secret Pattern indicator",
        severity=ArtifactSeverity.HIGH,
        confidence=90.0,
        category=ArtifactFindingCategory.SENSITIVE_ARTIFACT,
    )
    assert finding.metadata["detection_path"] == DetectionPath.ANALYSIS_ARTIFACT_PIPELINE.value
    assert finding.metadata["validation_status"] == ValidationStatus.UNVALIDATED.value
    assert finding.metadata["si_candidate_validated"] is False
    mapped = map_analysis_finding(finding)
    assert mapped.detection_path == DetectionPath.ANALYSIS_ARTIFACT_PIPELINE.value
    assert mapped.validation_status == ValidationStatus.UNVALIDATED.value
    assert mapped.detection_path != DetectionPath.SENSITIVE_INTELLIGENCE_ENGINE.value
    assert mapped.validation_status != ValidationStatus.CONFIRMED.value


def test_artifact_secret_metadata_does_not_embed_raw_secret() -> None:
    """Unvalidated artifact findings must not carry raw secrets in metadata/evidence."""
    raw = "ghp_abcdefghijklmnopqrstuvwxyz0123456789AB"
    reference = ArtifactReference(
        artifact_type="github-token",
        category="secret",
        value=raw,  # simulate imperfect upstream redaction
        source="app.js",
        location="https://example.com/app.js",
        snippet=f'token="{raw}"',
        metadata={},
    )
    finding = finding_from_reference(
        analyzer_id="secret-pattern-analyzer",
        reference=reference,
        index=1,
        title_prefix="Secret Pattern indicator",
        category=ArtifactFindingCategory.SENSITIVE_ARTIFACT,
    )
    encoded = json.dumps(finding.model_dump(mode="json"))
    assert raw not in encoded
    for item in finding.evidence:
        assert item.snippet is not None
        assert raw not in item.snippet


def test_missing_validation_metadata_does_not_imply_confirmation() -> None:
    """ReportFinding without path metadata must leave validation_status unset."""
    from techspecter.analysis.models.finding import Finding

    finding = Finding(
        id="x",
        analyzer="custom",
        category="Custom",
        title="t",
        description="d",
    )
    mapped = map_analysis_finding(finding)
    assert mapped.validation_status is None
    assert mapped.detection_path is None
    assert mapped.validation_status != ValidationStatus.CONFIRMED.value


def test_add_match_blocked_without_explicit_legacy_flag() -> None:
    """Production callers cannot use FindingTracker.add_match without explicit consent."""
    tracker = FindingTracker()
    detector = EmailDetector()
    match = DetectorMatch(
        finding_type=FindingType.EMAIL,
        subtype="email",
        matched_value="user@example.com",
        matched_pattern="email",
        confidence=85.0,
        severity=SeverityLevel.MEDIUM,
    )
    with pytest.raises(RuntimeError, match="legacy unvalidated bypass"):
        tracker.add_match(
            match,
            detector=detector,
            source=TextAssetSource(url="https://example.com/a.js", filename="a.js", content=""),
        )


def test_add_match_legacy_flag_marks_unvalidated() -> None:
    """Explicit legacy bypass produces unvalidated records, never confirmed."""
    tracker = FindingTracker()
    detector = EmailDetector()
    match = DetectorMatch(
        finding_type=FindingType.EMAIL,
        subtype="email",
        matched_value="user@example.com",
        matched_pattern="email",
        confidence=85.0,
        severity=SeverityLevel.MEDIUM,
    )
    with pytest.warns(DeprecationWarning, match="deprecated"):
        record = tracker.add_match(
            match,
            detector=detector,
            source=TextAssetSource(url="https://example.com/a.js", filename="a.js", content=""),
            allow_unvalidated_legacy=True,
        )
    assert record.validation_status == ValidationStatus.UNVALIDATED
    assert record.detection_path == DetectionPath.SENSITIVE_INTELLIGENCE_ENGINE
    assert record.validation_status != ValidationStatus.CONFIRMED


def test_engine_path_never_uses_add_match(monkeypatch: pytest.MonkeyPatch) -> None:
    """SensitiveIntelligenceEngine must not call the legacy add_match bypass."""
    calls: list[str] = []
    original = FindingTracker.add_match

    def guarded(self: FindingTracker, *args: object, **kwargs: object) -> object:
        calls.append("add_match")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(FindingTracker, "add_match", guarded)
    SensitiveIntelligenceEngine().build(
        _discovery_with_secret(f'password = "{_SYNTH_PASSWORD}";'),
    )
    assert calls == []


def test_redact_helper_stable_for_synthetic_secrets() -> None:
    """Redaction helper never returns the original synthetic secret plaintext."""
    assert _SYNTH_PASSWORD not in redact_secret_for_display(_SYNTH_PASSWORD)
    assert "[redacted]" in redact_secret_for_display(_SYNTH_PASSWORD)


def test_si_and_artifact_paths_remain_distinct_in_serialized_output() -> None:
    """Serialized SI confirmed and artifact unvalidated labels must not collide."""
    report = SensitiveIntelligenceEngine().build(
        _discovery_with_secret(f'password = "{_SYNTH_PASSWORD}";'),
    )
    export_model = build_report_sensitive_intelligence(report)
    for item in export_model.findings:
        if item.validation_status == ValidationStatus.CONFIRMED.value:
            assert item.detection_path == DetectionPath.SENSITIVE_INTELLIGENCE_ENGINE.value

    reference = ArtifactReference(
        artifact_type="generic-api-key",
        category="secret",
        value="generic-api-key [redacted]",
        source="x.js",
        location="https://example.com/x.js",
        snippet="generic-api-key context [redacted]",
    )
    artifact = finding_from_reference(
        analyzer_id="secret-pattern-analyzer",
        reference=reference,
        index=1,
        title_prefix="Secret Pattern indicator",
    )
    mapped = map_analysis_finding(artifact)
    assert mapped.validation_status == ValidationStatus.UNVALIDATED.value
    assert mapped.detection_path == DetectionPath.ANALYSIS_ARTIFACT_PIPELINE.value
