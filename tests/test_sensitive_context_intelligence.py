"""SI-R3 context intelligence regression corpus (nested/minified/NEXT_DATA/M1/M2/M9)."""

from __future__ import annotations

import logging

import pytest

import techspecter.crawler.discovery  # noqa: F401 — rebuild DiscoveryResult forward refs
from techspecter.models.discovery import DiscoveryResult, DownloadResult, Target
from techspecter.sensitive_intelligence.candidates.models import (
    NegativeEvidence,
    PositiveEvidence,
    ValidationState,
)
from techspecter.sensitive_intelligence.candidates.validator import SensitiveCandidateValidator
from techspecter.sensitive_intelligence.context_window import build_evidence_window
from techspecter.sensitive_intelligence.detectors.base import DetectorMatch
from techspecter.sensitive_intelligence.engine import SensitiveIntelligenceEngine
from techspecter.sensitive_intelligence.javascript_intel import extract_javascript_config_snippets
from techspecter.sensitive_intelligence.models import FindingCategory, FindingType, SeverityLevel
from techspecter.sensitive_intelligence.sources import TextAssetSource
from techspecter.sensitive_intelligence.structural import (
    extract_balanced_object,
    extract_js_string_properties,
    extract_next_data_script_json,
)

REAL_PASSWORD = "SuperSecret123!"
REAL_CLIENT_SECRET = "csec_9f8a7b6c5d4e3f2a1b0c9d8e"
REAL_API_KEY = "live_sk_9f8a7b6c5d4e3f2a1b0c"
REAL_USERNAME = "app_user"
REAL_CLIENT_ID = "client_prod_ab12cd34"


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


# ---------------------------------------------------------------------------
# Unit: context window + structural helpers
# ---------------------------------------------------------------------------


def test_evidence_window_exceeds_legacy_30_chars() -> None:
    prefix = "x" * 80 + 'password="'
    secret = REAL_PASSWORD
    content = prefix + secret + '"; trailing'
    start = content.index(secret)
    window = build_evidence_window(content, start, start + len(secret))
    assert "password=" in window.snippet
    assert len(window.snippet) > 60
    assert window.line_number == 1
    assert window.byte_offset == start


def test_balanced_object_handles_nested_braces_and_strings() -> None:
    content = 'const a={outer:{inner:{password:"' + REAL_PASSWORD + '"}, note:"}ok{"}};'
    brace = content.index("{")
    obj = extract_balanced_object(content, brace)
    assert obj is not None
    assert REAL_PASSWORD in obj
    assert obj.count("{") == obj.count("}")


def test_js_string_properties_preserve_nested_paths() -> None:
    obj = '{database:{username:"app_user",password:"' + REAL_PASSWORD + '"}}'
    props = extract_js_string_properties(obj)
    paths = {item.key_path: item.value for item in props}
    assert paths.get("database.password") == REAL_PASSWORD
    assert paths.get("database.username") == "app_user"


# ---------------------------------------------------------------------------
# A. Nested object tests
# ---------------------------------------------------------------------------


def test_nested_database_username_password_confirmed() -> None:
    content = f"""
    const config = {{
        database: {{
            username: "{REAL_USERNAME}",
            password: "{REAL_PASSWORD}"
        }}
    }};
    """
    subtypes = _subtypes(_report(content))
    assert "password-field" in subtypes or "correlated-credentials" in subtypes


def test_nested_auth_client_credentials_confirmed() -> None:
    content = f"""
    const settings = {{
        auth: {{
            clientId: "{REAL_CLIENT_ID}",
            clientSecret: "{REAL_CLIENT_SECRET}"
        }}
    }};
    """
    subtypes = _subtypes(_report(content))
    assert "client-secret-field" in subtypes or "correlated-client-credentials" in subtypes


def test_minified_nested_database_assignment_confirmed() -> None:
    content = f'const a={{database:{{username:"{REAL_USERNAME}",password:"{REAL_PASSWORD}"}}}};'
    subtypes = _subtypes(_report(content))
    assert "password-field" in subtypes or "correlated-credentials" in subtypes


def test_minified_window_config_auth_confirmed() -> None:
    content = (
        f'window.config={{auth:{{clientId:"{REAL_CLIENT_ID}",'
        f'clientSecret:"{REAL_CLIENT_SECRET}"}},environment:"production"}};'
    )
    subtypes = _subtypes(_report(content))
    assert "client-secret-field" in subtypes or "correlated-client-credentials" in subtypes


def test_unrelated_sibling_objects_do_not_cross_correlate() -> None:
    content = f"""
    const left = {{ username: "{REAL_USERNAME}" }};
    const right = {{ password: "password" }};
    """
    report = _report(content)
    assert "correlated-credentials" not in _subtypes(report)


def test_deeply_nested_property_association() -> None:
    content = 'const cfg={a:{b:{c:{d:{password:"' + REAL_PASSWORD + '"}}}}};'
    snippets = extract_javascript_config_snippets(content)
    joined = "\n".join(snippets)
    assert REAL_PASSWORD in joined
    assert "password" in joined


# ---------------------------------------------------------------------------
# B. Minified / braces in strings / comments
# ---------------------------------------------------------------------------


def test_escaped_quotes_inside_strings_do_not_break_balance() -> None:
    content = r'const cfg={note:"he said \"hi\" {ok}",password:"' + REAL_PASSWORD + '"};'
    obj = extract_balanced_object(content, content.index("{"))
    assert obj is not None
    assert REAL_PASSWORD in obj


def test_comments_with_braces_do_not_break_balance() -> None:
    content = 'const cfg={/* {not real} */ password:"' + REAL_PASSWORD + '"};'
    obj = extract_balanced_object(content, content.index("{"))
    assert obj is not None
    assert REAL_PASSWORD in obj


def test_large_minified_input_stays_bounded() -> None:
    padding = "a:1," * 5_000
    content = "const cfg={" + padding + 'password:"' + REAL_PASSWORD + '"};'
    snippets = extract_javascript_config_snippets(content)
    assert any(REAL_PASSWORD in item for item in snippets)


# ---------------------------------------------------------------------------
# C. __NEXT_DATA__
# ---------------------------------------------------------------------------


def test_next_data_script_tag_nested_credentials() -> None:
    payload = (
        '{"props":{"pageProps":{"config":{"apiKey":"'
        + REAL_API_KEY
        + '","database":{"username":"'
        + REAL_USERNAME
        + '","password":"'
        + REAL_PASSWORD
        + '"}}}}}'
    )
    html = f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
    extracted = extract_next_data_script_json(html)
    assert extracted and REAL_PASSWORD in extracted[0]
    subtypes = _subtypes(_report(html))
    assert (
        "password-field" in subtypes
        or "generic-api-key" in subtypes
        or "correlated-credentials" in subtypes
    )


def test_next_data_assignment_with_nested_braces_before_secret() -> None:
    # Nested braces before the sensitive key — fragile .*? historically truncated here.
    content = (
        'window.__NEXT_DATA__ = {"props":{"pageProps":{"meta":{"a":1,"b":{"c":2}},'
        '"config":{"apiKey":"' + REAL_API_KEY + '"}}}}};'
    )
    snippets = extract_javascript_config_snippets(content)
    assert any(REAL_API_KEY in item for item in snippets)


def test_malformed_next_data_fails_safely(caplog: pytest.LogCaptureFixture) -> None:
    content = 'window.__NEXT_DATA__ = {props: { broken: true, password: "' + REAL_PASSWORD
    with caplog.at_level(logging.ERROR):
        snippets = extract_javascript_config_snippets(content)
    # May still extract balanced partials or nothing; must not raise / leak via ERROR logs.
    joined = " ".join(snippets)
    assert REAL_PASSWORD not in "\n".join(record.getMessage() for record in caplog.records)
    # Snippets themselves may contain the value for detector scanning (expected);
    # the safety requirement is no exception/log leakage of parser failures.
    assert isinstance(joined, str)


def test_duplicate_next_data_structures_do_not_crash() -> None:
    chunk = f'window.__NEXT_DATA__ = {{"apiKey":"{REAL_API_KEY}"}};'
    content = chunk + "\n" + chunk
    snippets = extract_javascript_config_snippets(content)
    assert (
        snippets.count(chunk[chunk.index("{") : chunk.rindex("}") + 1]) <= 1 or len(snippets) >= 1
    )


# ---------------------------------------------------------------------------
# D. Assignment / destructuring / unresolved
# ---------------------------------------------------------------------------


def test_destructuring_without_literal_not_confirmed() -> None:
    content = "const { password, username } = databaseConfig;"
    report = _report(content)
    assert "password-field" not in _subtypes(report)


def test_process_env_reference_not_confirmed_as_literal_secret() -> None:
    content = "const password = process.env.DB_PASSWORD;"
    report = _report(content)
    assert "password-field" not in _subtypes(report)


def test_unresolved_variable_assignment_not_confirmed() -> None:
    content = "const password = databaseConfig.password;"
    report = _report(content)
    assert "password-field" not in _subtypes(report)


def test_runtime_only_expression_not_confirmed() -> None:
    content = 'const token = getSecret() + "suffix";'
    report = _report(content)
    assert "session-token" not in _subtypes(report)
    assert "generic-api-key" not in _subtypes(report)


# ---------------------------------------------------------------------------
# E. False-positive / security regressions (incl. SI-R1/SI-R2)
# ---------------------------------------------------------------------------


def test_placeholder_nested_password_not_confirmed() -> None:
    content = 'const cfg={database:{password:"CHANGE_ME"}};'
    assert "password-field" not in _subtypes(_report(content))


def test_documentation_example_nested_not_confirmed() -> None:
    content = '// example configuration\nconst cfg={password:"CHANGEME"};'
    assert "password-field" not in _subtypes(_report(content))


def test_wider_context_does_not_cross_associate_unrelated_objects() -> None:
    content = (
        f'const a={{username:"{REAL_USERNAME}"}};' + (" " * 50) + 'const b={password:"password"};'
    )
    assert "correlated-credentials" not in _subtypes(_report(content))


def test_cdn_private_ip_still_not_confirmed_after_wider_context() -> None:
    report = _report("wcdn-edge: 172.19.0.10; x-cache: HIT from edge")
    assert "internal-ip" not in _subtypes(report)


def test_private_ip_with_host_assignment_still_confirmed() -> None:
    report = _report('host = "10.0.0.12";')
    assert "internal-ip" in _subtypes(report)


def test_internal_hostname_still_confirmed() -> None:
    report = _report('host: "api.corp.internal"')
    assert "internal-hostname" in _subtypes(report)


# ---------------------------------------------------------------------------
# F. Coverage matrix M1 / M2 / M9
# ---------------------------------------------------------------------------


def test_m1_template_literal_interpolation_not_confirmed() -> None:
    """M1: Secret in template literal with interpolation must not confirm."""
    content = "const key = `sk_live_${dynamicPart}`;"
    report = _report(content)
    assert "generic-api-key" not in _subtypes(report)
    assert "high-entropy-secret" not in _subtypes(report)


def test_m1_static_literal_secret_remains_detectable() -> None:
    """M1 counterpart: static quoted secret remains detectable."""
    content = f'const api_key = "{REAL_API_KEY}";'
    subtypes = _subtypes(_report(content))
    assert subtypes & {
        "generic-api-key",
        "high-entropy-secret",
        "session-token",
        "bearer-token",
    }


def test_m2_concatenated_string_secret_behavior() -> None:
    """M2: Incomplete concatenations must not invent a confirmed secret value.

    SI-R4 may confirm same-expression joins that form a complete known provider
    shape; incomplete joins remain non-confirming.
    """
    content = 'const key = "sk_" + "live_SHORT";'
    report = _report(content)
    assert "stripe-secret-key" not in _subtypes(report)


def test_m9_large_minified_single_line_preserves_line_provenance() -> None:
    """M9: Large minified single-line file keeps line/column provenance."""
    padding = "n:1," * 2_000
    content = "const cfg={" + padding + f'password:"{REAL_PASSWORD}"' + "};"
    report = _report(content)
    findings = [
        item
        for item in report.findings
        if item.subtype in {"password-field", "correlated-credentials"}
    ]
    assert findings
    assert all(item.locations for item in findings)
    assert all(
        loc.line_number == 1
        for item in findings
        for loc in item.locations
        if loc.line_number is not None
    )


def test_structural_assignment_evidence_on_nested_candidate() -> None:
    validator = SensitiveCandidateValidator()
    match = DetectorMatch(
        finding_type=FindingType.SECRET,
        subtype="password-field",
        matched_value="password-field [redacted]",
        matched_pattern="password",
        confidence=90.0,
        severity=SeverityLevel.HIGH,
        evidence=f'database:{{username:"u",password:"{REAL_PASSWORD}"}}',
        category=FindingCategory.SECRETS,
        rule_id="password-field",
        raw_value=f'password: "{REAL_PASSWORD}"',
    )
    source = TextAssetSource(
        url="https://example.com/app.js",
        filename="app.js",
        content=match.evidence or "",
        relative_path="/static/app.js",
        asset_id="a1",
    )
    candidate = validator.validate_match(match, detector_id="test", source=source)
    assert PositiveEvidence.NESTED_OBJECT_PROPERTY in candidate.positive_evidence or (
        PositiveEvidence.STATIC_ASSIGNMENT in candidate.positive_evidence
    )
    assert candidate.validation_state in {
        ValidationState.CONFIRMED,
        ValidationState.CANDIDATE_ONLY,
        ValidationState.REJECTED,
    }
    # Unresolved marker should not appear for a literal nested assignment.
    assert NegativeEvidence.UNRESOLVED_REFERENCE not in candidate.negative_evidence
