"""Reusable network classification helpers for Sensitive Intelligence."""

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

__all__ = [
    "HostnameClass",
    "IpClass",
    "classify_hostname",
    "classify_ip",
    "extract_hostname",
    "extract_ip_address",
    "is_cdn_or_hosting_hostname",
]
