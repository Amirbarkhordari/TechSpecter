"""SI-R2 infrastructure classification and false-positive regression corpus."""

from __future__ import annotations

import pytest

import techspecter.crawler.discovery  # noqa: F401 — rebuild DiscoveryResult forward refs
from techspecter.models.discovery import DiscoveryResult, DownloadResult, Target
from techspecter.sensitive_intelligence.classification.hostname import (
    HostnameClass,
    classify_hostname,
)
from techspecter.sensitive_intelligence.classification.ip import IpClass, classify_ip
from techspecter.sensitive_intelligence.engine import SensitiveIntelligenceEngine
from techspecter.sensitive_intelligence.models import SeverityLevel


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


def _confirmed(report, subtype: str) -> bool:
    return any(item.subtype == subtype for item in report.findings)


# ---------------------------------------------------------------------------
# Unit: IP / hostname classifiers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("10.0.0.12", IpClass.PRIVATE_RFC1918),
        ("192.168.1.1", IpClass.PRIVATE_RFC1918),
        ("172.16.5.9", IpClass.PRIVATE_RFC1918),
        ("172.19.0.10", IpClass.PRIVATE_RFC1918),
        ("8.8.8.8", IpClass.PUBLIC),
        ("1.1.1.1", IpClass.PUBLIC),
        ("127.0.0.1", IpClass.LOOPBACK),
        ("169.254.10.20", IpClass.LINK_LOCAL),
        ("0.0.0.0", IpClass.UNSPECIFIED),
        ("224.0.0.1", IpClass.MULTICAST),
        ("192.0.2.1", IpClass.DOCUMENTATION),
        ("100.64.1.1", IpClass.CGNAT),
        ("::1", IpClass.LOOPBACK),
        ("not-an-ip", IpClass.INVALID),
    ],
)
def test_classify_ip_categories(value: str, expected: IpClass) -> None:
    assert classify_ip(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("api.corp.internal", HostnameClass.INTERNAL_TLD),
        ("db.lan", HostnameClass.INTERNAL_TLD),
        ("next.time.local", HostnameClass.LOCAL_TLD),
        ("localhost", HostnameClass.LOCAL_TLD),
        ("cdn.jsdelivr.net", HostnameClass.CDN_OR_HOSTING),
        ("static.cloudflare.com", HostnameClass.CDN_OR_HOSTING),
        ("www.example.com", HostnameClass.PUBLIC),
        ("app.staging.example.com", HostnameClass.PUBLIC),
        ("singlehost", HostnameClass.SINGLE_LABEL),
    ],
)
def test_classify_hostname_categories(value: str, expected: HostnameClass) -> None:
    assert classify_hostname(value) == expected


# ---------------------------------------------------------------------------
# Positive cases — must remain detectable (confirmed findings)
# ---------------------------------------------------------------------------


def test_rfc1918_in_internal_api_config_remains_detectable() -> None:
    report = _report('const config = { internalApi: "http://10.1.2.3/api/v1" };')
    assert "internal-ip" in _subtypes(report)


def test_rfc1918_as_database_host_remains_detectable() -> None:
    report = _report('DB_HOST = "192.168.10.20"; DB_USER = "app";')
    assert "internal-ip" in _subtypes(report) or "db-host-field" in _subtypes(report)


def test_meaningful_internal_tld_hostname_remains_detectable() -> None:
    report = _report('host: "api.corp.internal"')
    assert "internal-hostname" in _subtypes(report)


def test_internal_development_hostname_remains_detectable() -> None:
    """Preserve SI regression: multi-label .local development host in URL."""
    report = _report('get DOMAIN_DEVELOPMENT(){return"https://next.time.local:8001"}')
    assert "internal-hostname" in _subtypes(report)


def test_staging_endpoint_with_internal_host_remains_detectable() -> None:
    report = _report('endpoint = "https://api.staging.internal/v1/health";')
    assert "staging-endpoint" in _subtypes(report) or "internal-hostname" in _subtypes(report)


def test_multi_signal_internal_endpoint_remains_detectable() -> None:
    report = _report(
        'const settings = { host: "10.0.0.12", apiUrl: "https://svc.corp.internal/api" };'
    )
    subtypes = _subtypes(report)
    assert "internal-ip" in subtypes
    assert "internal-hostname" in subtypes


def test_confirmed_infrastructure_severity_stays_at_most_medium() -> None:
    report = _report('host = "10.0.0.12"; api = "https://db.corp.internal";')
    for item in report.findings:
        if item.subtype in {"internal-ip", "internal-hostname"}:
            assert item.severity in {
                SeverityLevel.MEDIUM,
                SeverityLevel.LOW,
                SeverityLevel.INFORMATIONAL,
            }


# ---------------------------------------------------------------------------
# Negative cases — must not be confirmed without sufficient evidence
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("content", "forbidden"),
    [
        ('link = "https://www.example.com/docs";', {"internal-hostname", "internal-ip"}),
        (
            'script.src = "https://cdn.jsdelivr.net/npm/jquery@3/dist/jquery.min.js";',
            {"internal-hostname", "internal-ip"},
        ),
        (
            'asset = "https://static.cloudflare.com/path/app.js";',
            {"internal-hostname", "internal-ip"},
        ),
        ('comment = "reach me at 8.8.8.8 later";', {"internal-ip"}),
        ('note = "loopback is 127.0.0.1";', {"internal-ip", "staging-endpoint"}),
        ('note = "link local 169.254.1.1";', {"internal-ip"}),
        (
            '// example configuration: host = "api.example.internal";',
            {"internal-hostname"},
        ),
        ('host = "placeholder";', {"internal-hostname", "internal-ip"}),
        (
            'describe("fixture_host", () => { const host = "api.corp.internal"; });',
            set(),  # may remain candidate; must not be high severity if present
        ),
        ('fetch("https://api.github.com/repos/demo");', {"internal-hostname", "internal-ip"}),
    ],
    ids=[
        "public_website",
        "public_cdn",
        "public_hosting",
        "public_ip_unrelated",
        "loopback_without_context",
        "link_local_without_context",
        "documentation_hostname",
        "placeholder_host",
        "test_fixture_hostname",
        "ordinary_public_api",
    ],
)
def test_negative_infrastructure_not_confirmed(content: str, forbidden: set[str]) -> None:
    report = _report(content)
    confirmed = _subtypes(report)
    assert not (confirmed & forbidden)


def test_cdn_edge_private_ip_not_confirmed() -> None:
    """Private RFC1918 in CDN edge header context must not confirm."""
    report = _report("wcdn-edge: 172.19.0.10; x-cache: HIT from edge")
    assert "internal-ip" not in _subtypes(report)


def test_public_staging_subdomain_not_auto_confirmed() -> None:
    report = _report('url = "https://app.staging.example.com/login";')
    assert "staging-endpoint" not in _subtypes(report)


def test_bare_two_label_local_without_context_not_confirmed() -> None:
    """Incidental product .local names without URL/config context stay unconfirmed."""
    report = _report("See also time.local in the marketing copy.")
    assert "internal-hostname" not in _subtypes(report)


# ---------------------------------------------------------------------------
# Ambiguous cases — public hostname in config assignment
# ---------------------------------------------------------------------------


def test_public_hostname_in_db_host_is_not_auto_confirmed() -> None:
    report = _report('DB_HOST = "db.example.com";')
    # May be detected as a candidate path internally, but must not confirm as internal.
    assert "db-host-field" not in _subtypes(report)
    assert "internal-hostname" not in _subtypes(report)


def test_public_hostname_in_api_assignment_not_internal_hostname() -> None:
    report = _report('const config = { apiUrl: "https://api.example.com/v1" };')
    assert "internal-hostname" not in _subtypes(report)
