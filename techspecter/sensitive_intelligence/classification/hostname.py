"""Hostname classification for sensitive configuration confirmation."""

from __future__ import annotations

import re
from enum import StrEnum
from urllib.parse import urlparse

# Private / internal naming conventions (not public DNS suffixes).
_INTERNAL_TLDS = frozenset({"internal", "corp", "lan", "intranet", "private"})
_LOCAL_TLDS = frozenset({"local", "localhost"})

# Generic public CDN / hosting / cloud edge suffixes (provider infrastructure).
# These are classification hints, not confirmation suppressors by themselves.
_CDN_HOSTING_SUFFIXES = (
    "cloudflare.com",
    "cloudflare.net",
    "cloudfront.net",
    "akamaihd.net",
    "akamaized.net",
    "akamai.net",
    "fastly.net",
    "fastlylb.net",
    "jsdelivr.net",
    "unpkg.com",
    "githubusercontent.com",
    "github.io",
    "netlify.app",
    "netlify.com",
    "vercel.app",
    "vercel.com",
    "azureedge.net",
    "azurefd.net",
    "googleapis.com",
    "gstatic.com",
    "amazonaws.com",
    "s3.amazonaws.com",
    "cloudinary.com",
    "imgix.net",
    "cdn.jsdelivr.net",
    "bootstrapcdn.com",
    "fontawesome.com",
    "jquery.com",
    "jsdelivr.com",
    "cdnjs.cloudflare.com",
)

_PUBLIC_LIKE_TLDS = frozenset(
    {
        "com",
        "net",
        "org",
        "io",
        "co",
        "app",
        "dev",
        "info",
        "biz",
        "edu",
        "gov",
        "uk",
        "de",
        "fr",
        "ir",
        "ai",
        "tv",
        "me",
        "cc",
        "xyz",
    }
)

_HOSTNAME_TOKEN = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b",
    re.I,
)
_SINGLE_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.I)


class HostnameClass(StrEnum):
    """Semantic class for a hostname value."""

    INTERNAL_TLD = "internal_tld"
    LOCAL_TLD = "local_tld"
    SINGLE_LABEL = "single_label"
    CDN_OR_HOSTING = "cdn_or_hosting"
    PUBLIC = "public"
    AMBIGUOUS = "ambiguous"
    INVALID = "invalid"


def extract_hostname(value: str | None) -> str | None:
    """Extract a hostname from a URL, assignment RHS, or bare host token."""
    if not value:
        return None
    text = value.strip().strip("'\"")
    if not text:
        return None

    candidate = text
    if "://" in candidate or candidate.startswith("//"):
        parsed = urlparse(candidate if "://" in candidate else f"https:{candidate}")
        if parsed.hostname:
            return parsed.hostname.lower().rstrip(".")
    # Strip credentials / path / port fragments for host:port or host/path forms.
    candidate = candidate.split("/")[0].split("?")[0].split("#")[0]
    if "@" in candidate:
        candidate = candidate.rsplit("@", 1)[-1]
    if candidate.startswith("[") and "]" in candidate:
        return candidate[1 : candidate.index("]")].lower()
    if ":" in candidate and candidate.count(":") == 1:
        host, _, port = candidate.partition(":")
        if port.isdigit():
            candidate = host
    candidate = candidate.strip(".").lower()
    if not candidate:
        return None
    if _SINGLE_LABEL.fullmatch(candidate) or _HOSTNAME_TOKEN.fullmatch(candidate):
        return candidate
    match = _HOSTNAME_TOKEN.search(text)
    return match.group(0).lower().rstrip(".") if match else None


def is_cdn_or_hosting_hostname(hostname: str | None) -> bool:
    """Return True when hostname matches a known public CDN/hosting suffix."""
    if not hostname:
        return False
    host = hostname.lower().rstrip(".")
    return any(host == suffix or host.endswith(f".{suffix}") for suffix in _CDN_HOSTING_SUFFIXES)


def classify_hostname(value: str | None) -> HostnameClass:
    """Classify a hostname for infrastructure confirmation policy."""
    host = extract_hostname(value)
    if not host:
        return HostnameClass.INVALID

    if is_cdn_or_hosting_hostname(host):
        return HostnameClass.CDN_OR_HOSTING

    labels = [part for part in host.split(".") if part]
    if len(labels) == 1:
        if host in {"localhost"}:
            return HostnameClass.LOCAL_TLD
        return HostnameClass.SINGLE_LABEL

    tld = labels[-1]
    if tld in _INTERNAL_TLDS:
        return HostnameClass.INTERNAL_TLD
    if tld in _LOCAL_TLDS:
        return HostnameClass.LOCAL_TLD
    if tld in _PUBLIC_LIKE_TLDS or len(tld) >= 2:
        return HostnameClass.PUBLIC
    return HostnameClass.AMBIGUOUS
