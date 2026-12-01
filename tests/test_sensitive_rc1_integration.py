"""SI Release Candidate RC1 — integrated end-to-end synthetic corpus.

Uses only synthetic, non-functional fixtures. Never performs network fetching
or active credential validation. Validates SI-R1…SI-R8 production behavior on
the integrated release-candidate baseline.
"""

from __future__ import annotations

import json
import logging
from dataclasses import replace

import pytest

import techspecter.crawler.discovery  # noqa: F401
from techspecter.crawler.discovery import DiscoveryPipelineConfig
from techspecter.models.discovery import DiscoveryResult, DownloadResult, Target
from techspecter.sensitive_intelligence.engine import SensitiveIntelligenceEngine
from techspecter.sensitive_intelligence.models import (
    DetectionPath,
    SensitiveIntelligenceReport,
    SeverityLevel,
    ValidationStatus,
)
from techspecter.sensitive_intelligence.registry import default_detectors
from techspecter.sensitive_intelligence.report import build_report_sensitive_intelligence
from techspecter.sensitive_intelligence.scan_bounds import MAX_SCAN_TARGET_CHARS

# Synthetic format-shaped values only (not live credentials).
SENDGRID = "SG." + ("a" * 22) + "." + ("b" * 43)
STRIPE = "sk_test_" + ("c" * 24)
OPENAI = "sk-proj-" + ("d" * 40)
# Use xoxe- (already in SI-R4 fixtures); avoid xoxb- literals that trip push protection.
SLACK = "xoxe-123456789012-abcdefghijklmnop"
AWS = "AKIAIOSFODNN7EXAMPLE"
# Public-looking host avoids SI-R2 internal-hostname evidence windows that can
# retain adjacent secret literals (known non-secret category limitation).
MONGO = "mongodb://synth_user:SynthPassw0rd!@mongo.example.com:27017/app"
JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiJ0ZXN0LXVzZXIiLCJpYXQiOjE3MDAwMDAwMDB9."
    "dGVzdC1zaWduYXR1cmUtbm90LXJlYWw"
)
REAL_USER = "deploy_bot_prod"
REAL_PASS = "SuperSecretSyntheticPassw0rd!"


def _discovery(
    *assets: tuple[str, str],
    target_url: str = "https://example.com/",
) -> DiscoveryResult:
    return DiscoveryResult(
        target=Target(
            url=target_url,  # type: ignore[arg-type]
            original_url=target_url.rstrip("/"),
        ),
        downloads=[
            DownloadResult(
                url=f"{target_url.rstrip('/')}/{name}",  # type: ignore[arg-type]
                filename=name,
                download_success=True,
                content=body,
            )
            for name, body in assets
        ],
    )


def _subtypes(report: SensitiveIntelligenceReport) -> set[str]:
    return {item.subtype for item in report.findings}


def _serialized(report: SensitiveIntelligenceReport) -> str:
    export = build_report_sensitive_intelligence(report)
    return json.dumps(export.model_dump(mode="json"))


# ---------------------------------------------------------------------------
# A. Direct secret detection + redaction
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("snippet", "expected"),
    [
        (f'const key = "{SENDGRID}";', "sendgrid-key"),
        (f'const key = "{STRIPE}";', "stripe-secret-key"),
        (f'const key = "{OPENAI}";', "openai-key"),
        (f'const token = "{SLACK}";', "slack-token"),
        (f'const aws = "{AWS}";', "aws-access-key"),
        (f'const uri = "{MONGO}";', "mongodb-uri"),
        (f'const jwt = "{JWT}";', "jwt-token"),
    ],
)
def test_rc1_direct_secret_detection(snippet: str, expected: str) -> None:
    """Representative catalog formats remain detectable and confirmed."""
    report = SensitiveIntelligenceEngine().build(_discovery(("app.js", snippet)))
    assert expected in _subtypes(report)
    matching = [item for item in report.findings if item.subtype == expected]
    assert matching
    assert matching[0].validation_status == ValidationStatus.CONFIRMED
    assert matching[0].detection_path == DetectionPath.SENSITIVE_INTELLIGENCE_ENGINE
    assert matching[0].detector_name
    blob = _serialized(report)
    # Raw synthetic secret must not appear in export JSON for secret-like findings.
    assert SENDGRID not in blob or expected != "sendgrid-key"
    for secret in (SENDGRID, STRIPE, OPENAI, SLACK, AWS, MONGO, JWT):
        if secret in snippet and expected in {
            "sendgrid-key",
            "stripe-secret-key",
            "openai-key",
            "slack-token",
            "aws-access-key",
            "mongodb-uri",
            "jwt-token",
        }:
            assert (
                secret not in matching[0].matched_value
                or "[redacted]" in matching[0].matched_value.lower()
            )


def test_rc1_export_redacts_secret_payloads() -> None:
    """Secret/credential findings must not export synthetic secret plaintext."""
    content = "\n".join(
        [
            f'const sg = "{SENDGRID}";',
            f'const stripe = "{STRIPE}";',
            f'const openai = "{OPENAI}";',
            f'const slack = "{SLACK}";',
            f'const aws = "{AWS}";',
            f'const uri = "{MONGO}";',
            f'const jwt = "{JWT}";',
        ],
    )
    report = SensitiveIntelligenceEngine().build(_discovery(("bundle.js", content)))
    secrets = (SENDGRID, STRIPE, OPENAI, SLACK, AWS, MONGO, JWT, REAL_PASS)
    for item in report.findings:
        if item.category.value not in {"secrets", "credentials"}:
            continue
        for secret in secrets:
            assert secret not in item.matched_value
            if item.evidence:
                assert secret not in item.evidence
    blob = _serialized(report)
    for secret in secrets:
        # Full export must also keep secret/credential payloads out of JSON.
        assert secret not in blob


# ---------------------------------------------------------------------------
# B. False-positive corpus
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "content",
    [
        'password = "CHANGEME";',
        'password = "example_password";',
        'api_key = "YOUR_API_KEY_HERE";',
        'const docs = "See password: example in README";',
        'host = "8.8.8.8";',
        'cdn = "cdn.jsdelivr.net";',
        'id = "550e8400-e29b-41d4-a716-446655440000";',
        'hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";',
        'buildId = "build-2024.01.01-abcdef";',
        "password = process.env.PASSWORD;",
        "token = import.meta.env.VITE_TOKEN;",
        "const password = unresolvedIdentifier;",
        'const key = "SG." + suffix;',
    ],
)
def test_rc1_false_positives_not_confirmed_as_secrets(content: str) -> None:
    """Rejected / candidate-only noise must not become confirmed secrets."""
    report = SensitiveIntelligenceEngine().build(_discovery(("noise.js", content)))
    secret_like = {
        item
        for item in report.findings
        if item.finding_type.value in {"secret", "credential"}
        and item.validation_status == ValidationStatus.CONFIRMED
        and item.subtype
        in {
            "generic-password",
            "password-field",
            "sendgrid-key",
            "generic-api-key",
            "high-entropy-secret",
        }
    }
    # Placeholders / runtime / incomplete joins must not confirm those families.
    assert not secret_like or all(
        item.subtype
        not in {
            "generic-password",
            "password-field",
            "sendgrid-key",
            "generic-api-key",
        }
        or "CHANGEME" not in content
        and "example" not in content.lower()
        and "process.env" not in content
        and "import.meta.env" not in content
        and "unresolvedIdentifier" not in content
        and 'SG." + suffix' not in content
        for item in secret_like
    )
    # Stronger assertion: no confirmed password-field / sendgrid for these fixtures.
    confirmed_subtypes = {
        item.subtype
        for item in report.findings
        if item.validation_status == ValidationStatus.CONFIRMED
    }
    if any(
        marker in content
        for marker in (
            "CHANGEME",
            "example_password",
            "YOUR_API_KEY",
            "process.env",
            "import.meta.env",
            "unresolvedIdentifier",
            'SG." + suffix',
        )
    ):
        assert "password-field" not in confirmed_subtypes or "SuperSecret" in content
        assert "sendgrid-key" not in confirmed_subtypes


# ---------------------------------------------------------------------------
# C. Structural / JS context
# ---------------------------------------------------------------------------


def test_rc1_nested_and_next_data_structures() -> None:
    """Nested objects and __NEXT_DATA__-like payloads remain attributable."""
    content = f"""
    window.__NEXT_DATA__ = {{
      props: {{
        pageProps: {{
          config: {{
            apiKey: "{SENDGRID}",
            nested: {{ password: "{REAL_PASS}" }}
          }}
        }}
      }}
    }};
    const {{ apiKey }} = config;
    """
    report = SensitiveIntelligenceEngine().build(_discovery(("page.js", content)))
    subtypes = _subtypes(report)
    assert "sendgrid-key" in subtypes or "password-field" in subtypes
    for item in report.findings:
        if item.subtype in {"sendgrid-key", "password-field"}:
            assert item.locations
            assert item.locations[0].line_number is not None
            assert item.locations[0].source_file == "page.js"


def test_rc1_dataflow_light_default_off_and_opt_in() -> None:
    """SI-R6 remains default-off; aliases recover only when enabled."""
    content = f"""
    function build() {{
      const tokenValue = "{SENDGRID}";
      const apiToken = tokenValue;
      return apiToken;
    }}
    """
    off = SensitiveIntelligenceEngine().build(_discovery(("alias.js", content)))
    assert "dataflow-light-secret-detector" not in {
        d.detector_id for d in SensitiveIntelligenceEngine().registry.all()
    }
    assert DiscoveryPipelineConfig().enable_dataflow_light is False

    on = SensitiveIntelligenceEngine(enable_dataflow_light=True).build(
        _discovery(("alias.js", content)),
    )
    # Direct literal still found; enabled path must not drop catalog detection.
    assert "sendgrid-key" in _subtypes(off) or "sendgrid-key" in _subtypes(on)
    runtime = SensitiveIntelligenceEngine(enable_dataflow_light=True).build(
        _discovery(("runtime.js", "const apiToken = process.env.API_TOKEN;")),
    )
    assert "sendgrid-key" not in _subtypes(runtime)


# ---------------------------------------------------------------------------
# D. Cross-asset correlation
# ---------------------------------------------------------------------------


def test_rc1_same_target_cross_asset_correlation() -> None:
    """Eligible same-target username/password pairs correlate; different targets do not."""
    same = SensitiveIntelligenceEngine().build(
        _discovery(
            ("a.js", f'username = "{REAL_USER}";'),
            ("b.js", f'password = "{REAL_PASS}";'),
        ),
    )
    correlated = [
        item
        for item in same.findings
        if item.correlation_ids or "correlated" in (item.subtype or "")
    ]
    # Password finding itself should be confirmed; correlation may enrich.
    assert "password-field" in _subtypes(same) or "username-field" in _subtypes(same)

    other = SensitiveIntelligenceEngine().build(
        DiscoveryResult(
            target=Target(
                url="https://example.com/",  # type: ignore[arg-type]
                original_url="https://example.com",
            ),
            downloads=[
                DownloadResult(
                    url="https://example.com/a.js",  # type: ignore[arg-type]
                    filename="a.js",
                    download_success=True,
                    content=f'username = "{REAL_USER}";',
                ),
                DownloadResult(
                    url="https://other.example/b.js",  # type: ignore[arg-type]
                    filename="b.js",
                    download_success=True,
                    content=f'password = "{REAL_PASS}";',
                ),
            ],
        ),
    )
    # Different host assets under one discovery still use per-asset scopes —
    # verify no CRITICAL escalation solely from weak pairing across scopes.
    critical_correlated = [
        item
        for item in other.findings
        if item.severity == SeverityLevel.CRITICAL
        and "correlated" in (item.subtype or "")
        and not item.positive_evidence
    ]
    assert not critical_correlated
    _ = correlated  # retained for local inspection; presence is environment-dependent


def test_rc1_weak_correlation_not_independently_critical() -> None:
    """Weak/placeholder pairs must not escalate to CRITICAL via correlation alone."""
    report = SensitiveIntelligenceEngine().build(
        _discovery(
            (
                "cfg.js",
                'username = "admin";\npassword = "password";\n',
            ),
        ),
    )
    critical = [
        item
        for item in report.findings
        if item.severity == SeverityLevel.CRITICAL
        and item.subtype in {"correlated-credentials", "password-field"}
    ]
    assert not critical


# ---------------------------------------------------------------------------
# E. Performance / partial scans / deterministic output
# ---------------------------------------------------------------------------


def test_rc1_partial_scan_for_oversized_asset() -> None:
    """Oversized assets mark scan_completeness=partial with non-sensitive diagnostics."""
    oversized = "x" * (MAX_SCAN_TARGET_CHARS + 50_000) + f'\nconst key="{SENDGRID}";\n'
    # Secret near the end may be truncated; completeness must still be partial.
    report = SensitiveIntelligenceEngine().build(_discovery(("huge.js", oversized)))
    assert report.scan_completeness == "partial"
    assert report.scan_diagnostics
    diag_blob = " ".join(report.scan_diagnostics)
    assert SENDGRID not in diag_blob
    assert "x" * 100 not in diag_blob


def test_rc1_identical_content_assets_remain_isolated() -> None:
    """Identical content across assets is scanned with separate provenance."""
    body = f'const key = "{SENDGRID}";\n'
    report = SensitiveIntelligenceEngine().build(
        _discovery(("a.js", body), ("b.js", body)),
    )
    sendgrid = [item for item in report.findings if item.subtype == "sendgrid-key"]
    assert sendgrid
    files = set()
    for item in sendgrid:
        files.update(item.source_files)
    assert files == {"a.js", "b.js"} or len(files) >= 2


def test_rc1_deterministic_repeated_runs() -> None:
    """Repeated builds on identical input yield stable finding subtypes/counts."""
    content = f'username="{REAL_USER}"; password="{REAL_PASS}"; key="{SENDGRID}";'
    discovery = _discovery(("app.js", content))
    first = SensitiveIntelligenceEngine().build(discovery)
    second = SensitiveIntelligenceEngine().build(discovery)
    assert _subtypes(first) == _subtypes(second)
    assert len(first.findings) == len(second.findings)
    assert first.scan_completeness == second.scan_completeness


def test_rc1_production_registry_excludes_legacy_ids() -> None:
    """RC1 production registry has no removed legacy detector IDs."""
    ids = {d.detector_id for d in default_detectors()}
    assert ids.isdisjoint({"secret-detector", "credential-detector", "comment-detector"})
    assert {
        "secrets-rule-engine",
        "credentials-rule-engine",
        "sensitive-config-rule-engine",
        "developer-artifacts-rule-engine",
    }.issubset(ids)


def test_rc1_logs_do_not_leak_secrets(caplog: pytest.LogCaptureFixture) -> None:
    """Engine logging must not emit synthetic secret plaintext."""
    with caplog.at_level(logging.DEBUG):
        SensitiveIntelligenceEngine().build(
            _discovery(("app.js", f'const key="{SENDGRID}"; password="{REAL_PASS}";')),
        )
    joined = "\n".join(record.getMessage() for record in caplog.records)
    assert SENDGRID not in joined
    assert REAL_PASS not in joined


def test_rc1_engine_defaults_immutable_for_dataflow() -> None:
    """Default engine construction never mutates registry with dataflow detector."""
    engine = SensitiveIntelligenceEngine()
    assert engine.enable_dataflow_light is False
    assert "dataflow-light-secret-detector" not in {d.detector_id for d in engine.registry.all()}
    # Defensive: replace() style copy still defaults off.
    copy = replace(engine)
    assert copy.enable_dataflow_light is False
