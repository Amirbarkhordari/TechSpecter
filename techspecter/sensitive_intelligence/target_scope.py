"""Target-scope identity for SI-R5 cross-asset correlation.

Cross-asset correlation is allowed only when both assets share an exact
scheme+host+port identity with the authorized scan target. Subdomains,
registrable-domain collapsing, CDN/IP inference, and ambiguous URLs are rejected.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

# Default ports omitted from identity when scheme implies them.
_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True, slots=True)
class TargetScopeId:
    """Exact target boundary: scheme + host + effective port."""

    scheme: str
    host: str
    port: int

    @property
    def key(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"


def parse_target_scope(url: str | None) -> TargetScopeId | None:
    """Parse an exact target-scope identity from a URL.

    Returns ``None`` when the URL is missing, non-http(s), or has no host
    (ambiguous identity → cross-asset correlation must stay disabled).
    """
    if not url or not str(url).strip():
        return None
    text = str(url).strip()
    # Inline / synthetic assets cannot establish an independent host identity.
    if text.startswith(("inline://", "data:", "blob:")):
        return None
    parsed = urlparse(text)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        return None
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return None
    port = parsed.port
    if port is None:
        port = _DEFAULT_PORTS.get(scheme)
    if port is None:
        return None
    return TargetScopeId(scheme=scheme, host=host, port=int(port))


def resolve_asset_scope(
    asset_url: str | None,
    *,
    target_url: str | None,
) -> TargetScopeId | None:
    """Resolve the scope for an asset within an authorized target scan.

    Absolute http(s) assets use their own exact host identity. Synthetic assets
    (inline scripts, headers keyed at the target URL) inherit the scan target
    scope when that target identity is available. Assets whose host does not
    exactly match the target remain scoped to themselves (same-asset only) but
    will not share the target key for cross-asset pairing with target assets.
    """
    asset_scope = parse_target_scope(asset_url)
    target_scope = parse_target_scope(target_url)

    if asset_scope is not None:
        return asset_scope

    # inline:// and similar: inherit target when available.
    if asset_url and str(asset_url).startswith(("inline://", "data:", "blob:")):
        return target_scope

    return target_scope


def same_target_scope(left: TargetScopeId | None, right: TargetScopeId | None) -> bool:
    """Return True only for exact identical target-scope identities."""
    if left is None or right is None:
        return False
    return left.key == right.key


def scope_key(scope: TargetScopeId | None) -> str | None:
    """Stable string key for indexing, or None when ambiguous."""
    return None if scope is None else scope.key
