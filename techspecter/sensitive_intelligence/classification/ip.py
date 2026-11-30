"""IPv4/IPv6 classification using the Python standard library."""

from __future__ import annotations

import ipaddress
import re
from enum import StrEnum

_IPV4_TOKEN = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_IPV6_TOKEN = re.compile(r"\b(?:(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}|::1|::)\b")

_RFC1918 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_DOCUMENTATION_V4 = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_DOCUMENTATION_V6 = ipaddress.ip_network("2001:db8::/32")


class IpClass(StrEnum):
    """Semantic class for an IP address value."""

    PRIVATE_RFC1918 = "private_rfc1918"
    CGNAT = "cgnat"
    LOOPBACK = "loopback"
    LINK_LOCAL = "link_local"
    UNSPECIFIED = "unspecified"
    MULTICAST = "multicast"
    RESERVED = "reserved"
    DOCUMENTATION = "documentation"
    PUBLIC = "public"
    INVALID = "invalid"


def extract_ip_address(value: str | None) -> str | None:
    """Extract the first IPv4/IPv6 token from a matched value or snippet."""
    if not value:
        return None
    text = value.strip().strip("'\"")
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    try:
        ipaddress.ip_address(text.split("/")[0].split("%")[0])
        return text.split("/")[0].split("%")[0]
    except ValueError:
        pass
    match = _IPV4_TOKEN.search(text) or _IPV6_TOKEN.search(text)
    return match.group(0) if match else None


def classify_ip(value: str | None) -> IpClass:
    """Classify an IP address for infrastructure confirmation policy."""
    token = extract_ip_address(value)
    if not token:
        return IpClass.INVALID

    try:
        addr = ipaddress.ip_address(token)
    except ValueError:
        return IpClass.INVALID

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return classify_ip(str(addr.ipv4_mapped))

    if addr.is_unspecified:
        return IpClass.UNSPECIFIED
    if addr.is_loopback:
        return IpClass.LOOPBACK
    if addr.is_link_local:
        return IpClass.LINK_LOCAL
    if addr.is_multicast:
        return IpClass.MULTICAST

    if isinstance(addr, ipaddress.IPv4Address):
        if any(addr in network for network in _RFC1918):
            return IpClass.PRIVATE_RFC1918
        if addr in _CGNAT:
            return IpClass.CGNAT
        if any(addr in network for network in _DOCUMENTATION_V4):
            return IpClass.DOCUMENTATION
    elif isinstance(addr, ipaddress.IPv6Address):
        if addr in _DOCUMENTATION_V6:
            return IpClass.DOCUMENTATION
        # Unique-local and other private IPv6 space.
        if addr.is_private:
            return IpClass.PRIVATE_RFC1918

    if addr.is_reserved:
        return IpClass.RESERVED
    if addr.is_global:
        return IpClass.PUBLIC
    if addr.is_private:
        return IpClass.PRIVATE_RFC1918
    return IpClass.RESERVED
