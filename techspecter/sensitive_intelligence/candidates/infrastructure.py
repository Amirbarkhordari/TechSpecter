"""Infrastructure classification evidence for sensitive configuration candidates."""

from __future__ import annotations

import re

from techspecter.sensitive_intelligence.candidates.models import (
    NegativeEvidence,
    PositiveEvidence,
    SensitiveCandidate,
)
from techspecter.sensitive_intelligence.classification.hostname import (
    HostnameClass,
    classify_hostname,
    extract_hostname,
    is_cdn_or_hosting_hostname,
)
from techspecter.sensitive_intelligence.classification.ip import (
    IpClass,
    classify_ip,
    extract_ip_address,
)
from techspecter.sensitive_intelligence.models import FindingCategory, FindingType

# Explicit infrastructure / config assignment keys near a host or IP.
_INFRA_ASSIGNMENT = re.compile(
    r"(?:"
    r"db[_-]?host|database[_-]?host|db[_-]?hostname|hostname|"
    r"api[_-]?(?:host|url|base|endpoint)|base[_-]?url|backend[_-]?(?:url|host)|"
    r"internal[_-]?(?:api|host|url|endpoint)|server[_-]?(?:host|name|url)|"
    r"redis[_-]?host|mongo(?:db)?[_-]?host|postgres(?:ql)?[_-]?host|"
    r"mysql[_-]?host|DOMAIN[_A-Za-z0-9]*|"
    r"\bhost\b"
    r")\s*[:=]",
    re.I,
)

# CDN / edge / static-hosting response or asset context (generic providers).
_CDN_CONTEXT = re.compile(
    r"(?:"
    r"w?cdn[-_]?edge|x-cache|cf-ray|cloudflare|cloudfront|fastly|akamai|"
    r"akamaized|jsdelivr|unpkg|azureedge|netlify|vercel[-_]?cdn|"
    r"bootstrapcdn|fontawesome|cdnjs|"
    r"via:\s|x-served-by|x-amz-cf|edge[-_]?cache|static[-_]?asset|"
    r"cdn\.|/cdn/|cdn-"
    r")",
    re.I,
)

_URL_SCHEME = re.compile(r"https?://", re.I)
_DOCUMENTATION_HOST = re.compile(
    r"\b(?:example\.(?:com|org|net)|example\.internal|docs\.example|"
    r"localhost\.example|test\.example)\b",
    re.I,
)
_PLACEHOLDER_HOST = re.compile(
    r"\b(?:your[-_]?host|changeme|placeholder|todo\.local|xxx\.internal)\b",
    re.I,
)

_NETWORK_RULES = frozenset(
    {
        "internal-ip",
        "internal-hostname",
        "staging-endpoint",
        "db-host-field",
        "internal-api-endpoint",
    }
)


class InfrastructureAnalyzer:
    """Attach IP/hostname classification evidence to configuration candidates."""

    def analyze(self, candidate: SensitiveCandidate) -> SensitiveCandidate:
        """Annotate network classification signals (mutates and returns)."""
        if (
            candidate.finding_type
            not in {
                FindingType.SENSITIVE_CONFIG,
                FindingType.IP,
                FindingType.HOSTNAME,
                FindingType.DOMAIN,
                FindingType.URL,
            }
            and candidate.category != FindingCategory.SENSITIVE_CONFIGURATION
        ):
            return candidate

        rule_id = candidate.rule_id or candidate.subtype
        if rule_id not in _NETWORK_RULES and candidate.finding_type not in {
            FindingType.IP,
            FindingType.HOSTNAME,
            FindingType.DOMAIN,
            FindingType.URL,
        }:
            return candidate

        text = " ".join(
            part
            for part in (
                candidate.evidence,
                candidate.match.raw_value,
                candidate.matched_value,
                candidate.analysis_value,
            )
            if part
        )
        value = candidate.analysis_value or candidate.match.raw_value or candidate.matched_value

        if _CDN_CONTEXT.search(text) or is_cdn_or_hosting_hostname(extract_hostname(value)):
            _add_negative(candidate, NegativeEvidence.CDN_OR_HOSTING_CONTEXT)

        if _INFRA_ASSIGNMENT.search(text):
            _add_positive(candidate, PositiveEvidence.INFRASTRUCTURE_ASSIGNMENT)

        if _URL_SCHEME.search(text) or (
            value and value.strip().lower().startswith(("http://", "https://"))
        ):
            _add_positive(candidate, PositiveEvidence.INFRASTRUCTURE_ASSIGNMENT)

        if _DOCUMENTATION_HOST.search(text) or _DOCUMENTATION_HOST.search(value or ""):
            _add_negative(candidate, NegativeEvidence.DOCUMENTATION_CONTEXT)

        if _PLACEHOLDER_HOST.search(text) or _PLACEHOLDER_HOST.search(value or ""):
            _add_negative(candidate, NegativeEvidence.PLACEHOLDER_VALUE)

        ip_token = extract_ip_address(value) or extract_ip_address(text)
        if ip_token:
            _annotate_ip(candidate, ip_token)

        host_token = extract_hostname(value) or extract_hostname(text)
        if host_token and not extract_ip_address(host_token):
            _annotate_hostname(candidate, host_token)

        return candidate


def _annotate_ip(candidate: SensitiveCandidate, token: str) -> None:
    ip_class = classify_ip(token)
    if ip_class == IpClass.PRIVATE_RFC1918:
        _add_positive(candidate, PositiveEvidence.PRIVATE_IP)
    elif ip_class == IpClass.PUBLIC:
        _add_negative(candidate, NegativeEvidence.PUBLIC_IP)
    elif ip_class == IpClass.LOOPBACK:
        _add_negative(candidate, NegativeEvidence.LOOPBACK_ADDRESS)
    elif ip_class == IpClass.LINK_LOCAL:
        _add_negative(candidate, NegativeEvidence.LINK_LOCAL_ADDRESS)
    elif ip_class in {
        IpClass.UNSPECIFIED,
        IpClass.MULTICAST,
        IpClass.RESERVED,
        IpClass.DOCUMENTATION,
        IpClass.CGNAT,
    }:
        _add_negative(candidate, NegativeEvidence.SPECIAL_PURPOSE_ADDRESS)


def _annotate_hostname(candidate: SensitiveCandidate, token: str) -> None:
    host_class = classify_hostname(token)
    if host_class in {HostnameClass.INTERNAL_TLD, HostnameClass.LOCAL_TLD}:
        _add_positive(candidate, PositiveEvidence.INTERNAL_HOSTNAME)
    elif host_class == HostnameClass.CDN_OR_HOSTING:
        _add_negative(candidate, NegativeEvidence.CDN_OR_HOSTING_CONTEXT)
        _add_negative(candidate, NegativeEvidence.PUBLIC_HOSTNAME)
    elif host_class == HostnameClass.PUBLIC:
        _add_negative(candidate, NegativeEvidence.PUBLIC_HOSTNAME)
    elif host_class == HostnameClass.SINGLE_LABEL and token.lower() != "localhost":
        # Single-label names are ambiguous without infrastructure context.
        _add_negative(candidate, NegativeEvidence.PUBLIC_HOSTNAME)


def _add_positive(candidate: SensitiveCandidate, signal: PositiveEvidence) -> None:
    if signal not in candidate.positive_evidence:
        candidate.positive_evidence.append(signal)


def _add_negative(candidate: SensitiveCandidate, signal: NegativeEvidence) -> None:
    if signal not in candidate.negative_evidence:
        candidate.negative_evidence.append(signal)
