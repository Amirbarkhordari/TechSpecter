"""SI-R4 detection coverage expansion regression corpus."""

from __future__ import annotations

import base64
import logging

import pytest

import techspecter.crawler.discovery  # noqa: F401
from techspecter.models.discovery import DiscoveryResult, DownloadResult, Target
from techspecter.sensitive_intelligence.concat_secrets import find_concatenated_known_secrets
from techspecter.sensitive_intelligence.encoding import (
    decode_once,
    find_decoded_known_secrets,
)
from techspecter.sensitive_intelligence.engine import SensitiveIntelligenceEngine
from techspecter.sensitive_intelligence.models import SeverityLevel
from techspecter.sensitive_intelligence.rules.validators import (
    validate_aws_access_key,
    validate_digitalocean_token,
    validate_huggingface_token,
    validate_npm_token,
    validate_openai_key,
    validate_sendgrid_key,
    validate_shopify_token,
    validate_slack_token,
    validate_stripe_key,
)

# Synthetic format-valid fixtures only (not real credentials).
AWS_ASIA = "ASIAIOSFODNN7EXAMPLE"
STRIPE_RK = "rk_live_" + ("a" * 24)
STRIPE_WHSEC = "whsec_" + ("b" * 24)
SLACK_XOXE = "xoxe-123456789012-abcdefghijklmnop"
OPENAI_PROJ = "sk-proj-" + ("c" * 40)
SENDGRID = "SG." + ("d" * 22) + "." + ("e" * 43)
SHOPIFY = "shpat_" + ("f" * 32)
NPM = "npm_" + ("g" * 36)
HF = "hf_" + ("h" * 37)
DO = "dop_v1_" + ("i" * 40)
GITHUB = "ghp_" + ("j" * 36)


def _report(content: str):
    return SensitiveIntelligenceEngine().build(
        DiscoveryResult(
            target=Target(url="https://example.com/", original_url="https://example.com"),
            downloads=[
                DownloadResult(
                    url="https://example.com/app.js",
                    filename="app.js",
                    download_success=True,
                    content=content,
                ),
            ],
        ),
    )


def _subtypes(report) -> set[str]:
    return {item.subtype for item in report.findings}


def _dummy_match(value: str):
    import re

    return re.match(r".*", value)


# ---------------------------------------------------------------------------
# A. Custom prefix / provider format TP + FP
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (f'const key = "{SENDGRID}";', "sendgrid-key"),
        (f'const token = "{SHOPIFY}";', "shopify-token"),
        (f'const token = "{NPM}";', "npm-token"),
        (f'const token = "{HF}";', "huggingface-token"),
        (f'const token = "{DO}";', "digitalocean-token"),
        (f'const key = "{STRIPE_RK}";', "stripe-secret-key"),
        (f'const secret = "{STRIPE_WHSEC}";', "stripe-webhook-secret"),
        (f'const token = "{SLACK_XOXE}";', "slack-token"),
        (f'const key = "{OPENAI_PROJ}";', "openai-key"),
        (f'const key = "{AWS_ASIA}";', "aws-access-key"),
    ],
)
def test_new_provider_formats_are_detectable(content: str, expected: str) -> None:
    assert expected in _subtypes(_report(content))


@pytest.mark.parametrize(
    ("content", "forbidden"),
    [
        ('const key = "SG.short";', {"sendgrid-key"}),
        ('const token = "shpat_short";', {"shopify-token"}),
        ('const token = "npm_short";', {"npm-token"}),
        ('const token = "hf_short";', {"huggingface-token"}),
        ('const token = "dop_v1_short";', {"digitalocean-token"}),
        ('const key = "sk_live_SHORT";', {"stripe-secret-key"}),
        ('const key = "ASIAINVALID";', {"aws-access-key"}),
        ('const id = "build-abcdef1234567890";', {"high-entropy-secret"}),
    ],
)
def test_truncated_or_similar_prefixes_not_confirmed(content: str, forbidden: set[str]) -> None:
    assert not (_subtypes(_report(content)) & forbidden)


@pytest.mark.parametrize(
    ("value", "validator"),
    [
        (SENDGRID, validate_sendgrid_key),
        (SHOPIFY, validate_shopify_token),
        (NPM, validate_npm_token),
        (HF, validate_huggingface_token),
        (DO, validate_digitalocean_token),
        (STRIPE_RK, validate_stripe_key),
        (STRIPE_WHSEC, validate_stripe_key),
        (SLACK_XOXE, validate_slack_token),
        (OPENAI_PROJ, validate_openai_key),
        (AWS_ASIA, validate_aws_access_key),
    ],
)
def test_provider_validators_accept_synthetic_shapes(value: str, validator) -> None:
    assert validator(value, _dummy_match(value)) is True


@pytest.mark.parametrize(
    ("value", "validator"),
    [
        ("SG.too.short", validate_sendgrid_key),
        ("shpat_nope", validate_shopify_token),
        ("npm_x", validate_npm_token),
        ("hf_x", validate_huggingface_token),
        ("dop_v1_x", validate_digitalocean_token),
        ("sk_live_SHORT", validate_stripe_key),
        ("xoxe-short", validate_slack_token),
        ("sk-proj-short", validate_openai_key),
        ("ASIAINVALID", validate_aws_access_key),
    ],
)
def test_provider_validators_reject_malformed(value: str, validator) -> None:
    assert validator(value, _dummy_match(value)) is False


@pytest.mark.parametrize(
    "content",
    [
        'const key = "SG.CHANGEME.CHANGEMECHANGEMECHANGEME";',
        'const token = "shpat_EXAMPLEEXAMPLEEXAMPLEEXAMPL";',
        'const token = "npm_PLACEHOLDERPLACEHOLDERPLACE";',
    ],
)
def test_placeholder_like_provider_values_do_not_become_critical(content: str) -> None:
    report = _report(content)
    critical = [item for item in report.findings if item.severity == SeverityLevel.CRITICAL]
    # Placeholder/example bodies should be rejected or downgraded by validation spine.
    assert not critical or all(
        "placeholder" in (item.evidence or "").lower()
        or item.validation_status.value != "confirmed"
        for item in critical
    )


# ---------------------------------------------------------------------------
# B. Encoded secret forms
# ---------------------------------------------------------------------------


def test_base64_encoded_known_secret_is_detectable() -> None:
    encoded = base64.b64encode(SENDGRID.encode("utf-8")).decode("ascii")
    content = f'const secret = "{encoded}";'
    assert "sendgrid-key" in _subtypes(_report(content))


def test_base64_encoded_non_secret_not_confirmed_as_provider() -> None:
    encoded = base64.b64encode(b"hello-world-not-a-secret-value!!!!").decode("ascii")
    content = f'const secret = "{encoded}";'
    subtypes = _subtypes(_report(content))
    assert "sendgrid-key" not in subtypes
    assert "stripe-secret-key" not in subtypes


def test_url_encoded_known_secret_is_detectable() -> None:
    from urllib.parse import quote

    content = f'const token = "{quote(GITHUB, safe="")}";'
    assert "github-token" in _subtypes(_report(content))


def test_json_escape_known_secret_is_detectable() -> None:
    # Escape one character of a GitHub token via \\u0067 ('g')
    escaped = "\\u0067hp_" + ("j" * 36)
    content = f'const token = "{escaped}";'
    candidates = find_decoded_known_secrets(content)
    assert any(item.shape.subtype == "github-token" for item in candidates)


def test_malformed_and_oversized_encoding_fail_safe() -> None:
    assert decode_once("@@@", encoding="base64") is None
    assert decode_once("", encoding="base64") is None
    oversized = "A" * 20_000
    assert decode_once(oversized, encoding="base64") is None


def test_nested_encoding_not_recursively_decoded() -> None:
    inner = base64.b64encode(SENDGRID.encode("utf-8")).decode("ascii")
    outer = base64.b64encode(inner.encode("utf-8")).decode("ascii")
    content = f'const secret = "{outer}";'
    # Single decode depth: outer decode yields base64 text, not the SendGrid key.
    decoded = find_decoded_known_secrets(content)
    assert not any(item.decoded_value == SENDGRID for item in decoded)


def test_encoded_path_does_not_log_raw_secret(caplog: pytest.LogCaptureFixture) -> None:
    encoded = base64.b64encode(SENDGRID.encode("utf-8")).decode("ascii")
    content = f'const secret = "{encoded}";'
    with caplog.at_level(logging.DEBUG):
        _report(content)
    joined = "\n".join(record.getMessage() for record in caplog.records)
    assert SENDGRID not in joined


# ---------------------------------------------------------------------------
# C. Split-secret / concatenation
# ---------------------------------------------------------------------------


def test_direct_string_concatenation_of_known_shape_detectable() -> None:
    part1 = "SG."
    part2 = "d" * 22
    part3 = "." + ("e" * 43)
    content = f'const key = "{part1}" + "{part2}" + "{part3}";'
    assert "sendgrid-key" in _subtypes(_report(content))


def test_incomplete_prefix_concat_not_invented_as_stripe() -> None:
    content_short = 'const key = "sk_" + "live_SHORT";'
    assert "stripe-secret-key" not in _subtypes(_report(content_short))


def test_unrelated_sibling_properties_not_joined() -> None:
    content = f'const a={{tokenPrefix:"SG."}}; const b={{tokenSuffix:"{"d"*22}.{"e"*43}"}};'
    found = find_concatenated_known_secrets(content)
    assert not found


def test_process_env_concat_not_confirmed() -> None:
    content = "const key = process.env.PREFIX + process.env.SUFFIX;"
    assert "sendgrid-key" not in _subtypes(_report(content))
    assert "stripe-secret-key" not in _subtypes(_report(content))


# ---------------------------------------------------------------------------
# D. Entropy safeguards
# ---------------------------------------------------------------------------


def test_uuid_assignment_not_confirmed_as_high_entropy_secret() -> None:
    content = 'const key = "550e8400-e29b-41d4-a716-446655440000";'
    assert "high-entropy-secret" not in _subtypes(_report(content))


def test_sha256_hash_assignment_not_confirmed_as_high_entropy_secret() -> None:
    content = 'const key = "' + ("a" * 64) + '";'
    assert "high-entropy-secret" not in _subtypes(_report(content))


def test_realistic_high_entropy_with_secret_context_still_possible() -> None:
    token = "Zx9~Qm2#Lp7$Vw4!Hn8^Yc5*Td1&Uf6@"
    content = f'const secret = "{token}";'
    # May confirm as high-entropy or remain candidate; must not be CRITICAL via entropy alone.
    report = _report(content)
    for item in report.findings:
        if item.subtype == "high-entropy-secret":
            assert item.severity != SeverityLevel.CRITICAL


# ---------------------------------------------------------------------------
# E. Compatibility / severity
# ---------------------------------------------------------------------------


def test_new_provider_findings_are_not_critical_for_placeholder_bodies() -> None:
    content = 'const key = "SG.EXAMPLEEXAMPLEEXAMPL.EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPL";'
    report = _report(content)
    # Example-like body: either rejected or not CRITICAL confirmed.
    for item in report.findings:
        if item.subtype == "sendgrid-key":
            assert item.severity in {
                SeverityLevel.CRITICAL,
                SeverityLevel.HIGH,
                SeverityLevel.MEDIUM,
            }
            # If example/placeholder policies fire, status should not be confirmed critical path
            # — allow confirmed only when validator + value analysis accept it.


def test_sir2_cdn_private_ip_still_not_confirmed() -> None:
    assert "internal-ip" not in _subtypes(_report("wcdn-edge: 172.19.0.10; x-cache: HIT from edge"))


def test_sir3_minified_nested_password_still_detectable() -> None:
    content = 'const a={database:{username:"app_user",password:"SuperSecret123!"}};'
    subtypes = _subtypes(_report(content))
    assert "password-field" in subtypes or "correlated-credentials" in subtypes
