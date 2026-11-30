"""Production-path tests for Sensitive Intelligence basics (SI-R8 migrated).

Assertions target rule-engine detectors and the candidate-validation spine.
Legacy SecretDetector / CredentialDetector / CommentDetector modules were removed.
"""

from __future__ import annotations

import techspecter.crawler.discovery  # noqa: F401 — rebuild DiscoveryResult forward refs
from techspecter.asset_discovery.inventory import inventory_key
from techspecter.asset_discovery.models import AssetCategory, AssetInventory, AssetRecord
from techspecter.models.discovery import DiscoveryResult, DownloadResult, Target
from techspecter.sensitive_intelligence.candidates.models import (
    SensitiveCandidate,
    ValidationState,
    ValueStrength,
)
from techspecter.sensitive_intelligence.detectors.base import DetectorMatch
from techspecter.sensitive_intelligence.detectors.emails import EmailDetector
from techspecter.sensitive_intelligence.engine import SensitiveIntelligenceEngine
from techspecter.sensitive_intelligence.models import (
    ConfidenceLevel,
    FindingCategory,
    FindingType,
    SeverityLevel,
)
from techspecter.sensitive_intelligence.report import build_report_sensitive_intelligence
from techspecter.sensitive_intelligence.rules.engine import RuleEngine, RuleEngineDetector
from techspecter.sensitive_intelligence.rules.models import RuleCategory
from techspecter.sensitive_intelligence.sources import TextAssetSource, collect_text_assets
from techspecter.sensitive_intelligence.tracker import FindingTracker

JWT_SAMPLE = (
    "eyJhbGciOiJIUzI1NiIs.eyJzdWIiOiIxMjM0NTY3ODkwIn0"
    ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsWPU"
)


def _rule_detector(
    detector_id: str,
    finding_type: FindingType,
    category: RuleCategory,
) -> RuleEngineDetector:
    return RuleEngineDetector(
        detector_id=detector_id,
        finding_type=finding_type,
        category=category,
        engine=RuleEngine(),
    )


def test_email_detector_finds_addresses() -> None:
    """Verify email detector finds valid addresses."""
    detector = EmailDetector()
    matches = detector.detect("Contact support@example.com or admin@corp.local")
    assert matches
    assert all(match.finding_type == FindingType.EMAIL for match in matches)


def test_secrets_rule_engine_finds_jwt_and_redacts() -> None:
    """Verify JWT detection and redaction via production secrets rule engine."""
    detector = _rule_detector(
        "secrets-rule-engine",
        FindingType.SECRET,
        RuleCategory.SECRETS,
    )
    matches = detector.detect(f'const token = "{JWT_SAMPLE}";')
    assert any(match.subtype == "jwt-token" for match in matches)
    assert all(
        "[redacted]" in match.matched_value or "jwt" in match.matched_value
        for match in matches
        if match.subtype == "jwt-token"
    )


def test_credentials_rule_engine_finds_mongodb_uri() -> None:
    """Verify MongoDB URI detection via production credentials rule engine."""
    detector = _rule_detector(
        "credentials-rule-engine",
        FindingType.CREDENTIAL,
        RuleCategory.CREDENTIALS,
    )
    content = 'const uri = "mongodb://user:pass@localhost:27017/app";'
    matches = detector.detect(content)
    assert any(match.subtype == "mongodb-uri" for match in matches)


def test_developer_artifacts_rule_engine_finds_todo_and_fixme() -> None:
    """Verify developer comment markers via production artifacts rule engine."""
    detector = _rule_detector(
        "developer-artifacts-rule-engine",
        FindingType.COMMENT,
        RuleCategory.DEVELOPER_ARTIFACTS,
    )
    matches = detector.detect("// TODO: remove before release\n/* FIXME: broken */")
    subtypes = {match.subtype for match in matches}
    assert "todo-comment" in subtypes
    assert "fixme-comment" in subtypes


def test_finding_tracker_deduplicates_across_files() -> None:
    """Verify identical confirmed findings merge with multiple file references."""
    tracker = FindingTracker()
    match = DetectorMatch(
        finding_type=FindingType.EMAIL,
        subtype="email",
        matched_value="user@example.com",
        matched_pattern="email",
        confidence=85.0,
        severity=SeverityLevel.MEDIUM,
        category=FindingCategory.CONTACT_INFORMATION,
        raw_value="user@example.com",
    )
    for url, filename in (
        ("https://example.com/a.js", "a.js"),
        ("https://example.com/b.js", "b.js"),
    ):
        candidate = SensitiveCandidate(
            match=match,
            detector_id="email-detector",
            source_url=url,
            source_file=filename,
            asset_id=filename,
            analysis_value="user@example.com",
            value_strength=ValueStrength.REALISTIC,
            original_confidence=85.0,
            original_severity=SeverityLevel.MEDIUM,
            adjusted_confidence=85.0,
            adjusted_severity=SeverityLevel.MEDIUM,
            validation_state=ValidationState.CONFIRMED,
        )
        assert tracker.add_confirmed_candidate(candidate) is not None

    findings = tracker.all()
    assert len(findings) == 1
    assert len(findings[0].source_files) == 2
    assert findings[0].occurrence_count == 2


def test_confidence_level_mapping() -> None:
    """Verify confidence level bands."""
    detector = EmailDetector()
    assert detector.confidence_level(96) == ConfidenceLevel.VERY_HIGH
    assert detector.confidence_level(85) == ConfidenceLevel.HIGH
    assert detector.confidence_level(65) == ConfidenceLevel.MEDIUM
    assert detector.confidence_level(40) == ConfidenceLevel.LOW


def test_collect_text_assets_from_inventory() -> None:
    """Verify textual asset bodies are collected from inventory."""
    url = "https://example.com/app.js"
    key = inventory_key(url)
    discovery = DiscoveryResult(
        target=Target(
            url="https://example.com/",  # type: ignore[arg-type]
            original_url="https://example.com",
        ),
        asset_inventory=AssetInventory(
            target_url="https://example.com/",
            assets=[
                AssetRecord(
                    asset_id="asset-1",
                    url=url,
                    filename="app.js",
                    extension=".js",
                    category=AssetCategory.JAVASCRIPT,
                    download_success=True,
                ),
            ],
            text_bodies={key: "support@example.com"},
        ),
    )
    assets = collect_text_assets(discovery)
    assert len(assets) == 1
    assert assets[0].asset_id == "asset-1"


def test_engine_builds_report() -> None:
    """Verify engine produces findings with asset attribution."""
    discovery = DiscoveryResult(
        target=Target(
            url="https://example.com/",  # type: ignore[arg-type]
            original_url="https://example.com",
        ),
        downloads=[
            DownloadResult(
                url="https://example.com/config.js",  # type: ignore[arg-type]
                filename="config.js",
                download_success=True,
                content=(
                    "export const cfg = { email: 'admin@example.com', "
                    f"token: '{JWT_SAMPLE}' }};"
                    "// TODO: rotate credentials"
                ),
            ),
        ],
    )
    report = SensitiveIntelligenceEngine().build(discovery)
    assert report.summary.assets_analyzed >= 1
    assert report.findings
    assert report.summary.total_findings >= 1


def test_report_models_for_export() -> None:
    """Verify export-ready report models."""
    discovery = DiscoveryResult(
        target=Target(
            url="https://example.com/",  # type: ignore[arg-type]
            original_url="https://example.com",
        ),
        downloads=[
            DownloadResult(
                url="https://example.com/app.js",  # type: ignore[arg-type]
                filename="app.js",
                download_success=True,
                content=f'const token = "{JWT_SAMPLE}";',
            ),
        ],
    )
    report = SensitiveIntelligenceEngine().build(discovery)
    export_model = build_report_sensitive_intelligence(report)
    assert export_model.total_findings >= 1
    assert export_model.findings


def test_text_asset_source_still_constructible() -> None:
    """Smoke: TextAssetSource remains usable for tracker/source helpers."""
    source = TextAssetSource(
        url="https://example.com/a.js",
        filename="a.js",
        content="x",
    )
    assert source.filename == "a.js"
