"""Source-map original ↔ generated-bundle provenance (SI-R5).

Links are established only from explicit ``sourceMappingURL`` references in
already-collected assets, or from map JSON ``file`` metadata when the map body
was downloaded under the existing discovery policy. No network fetches occur.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

from techspecter.parser.sourcemap import detect_source_map_url
from techspecter.sensitive_intelligence.sources import TextAssetSource
from techspecter.utils.url import normalize_url

MAX_SOURCEMAP_LINKS = 500
MAX_MAP_JSON_BYTES = 2_000_000

_FILE_FIELD = re.compile(r'"file"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"')


@dataclass(frozen=True, slots=True)
class SourceMapLink:
    """Explicit relationship between a generated asset and its source map."""

    bundle_url: str
    map_url: str
    bundle_asset_id: str | None = None
    map_asset_id: str | None = None
    original_sources: tuple[str, ...] = ()


def build_sourcemap_links(assets: list[TextAssetSource]) -> list[SourceMapLink]:
    """Build bounded bundle↔map links from collected assets only."""
    by_url = {_norm(item.url): item for item in assets if item.url}
    links: list[SourceMapLink] = []
    seen: set[tuple[str, str]] = set()

    for asset in assets:
        if len(links) >= MAX_SOURCEMAP_LINKS:
            break
        if not asset.content or not asset.url:
            continue

        # Generated bundle → map via sourceMappingURL.
        ref = detect_source_map_url(asset.content, base_url=asset.url)
        if ref and not ref.startswith("data:"):
            map_norm = _norm(ref)
            map_asset = by_url.get(map_norm)
            key = (_norm(asset.url), map_norm)
            if key not in seen:
                seen.add(key)
                originals: tuple[str, ...] = ()
                if map_asset is not None:
                    originals = _extract_sources(map_asset.content)
                links.append(
                    SourceMapLink(
                        bundle_url=_norm(asset.url),
                        map_url=map_norm,
                        bundle_asset_id=asset.asset_id,
                        map_asset_id=map_asset.asset_id if map_asset else None,
                        original_sources=originals,
                    ),
                )

        # Map JSON → generated file field (when map content is present).
        if _looks_like_map(asset):
            file_name = _extract_file_field(asset.content)
            if file_name:
                bundle_url = _norm(urljoin(asset.url, file_name))
                key = (bundle_url, _norm(asset.url))
                if key not in seen:
                    seen.add(key)
                    bundle = by_url.get(bundle_url)
                    links.append(
                        SourceMapLink(
                            bundle_url=bundle_url,
                            map_url=_norm(asset.url),
                            bundle_asset_id=bundle.asset_id if bundle else None,
                            map_asset_id=asset.asset_id,
                            original_sources=_extract_sources(asset.content),
                        ),
                    )
    return links


def provenance_group_id(asset_url: str | None, links: list[SourceMapLink]) -> str | None:
    """Return a stable provenance group id when the asset participates in a link."""
    if not asset_url:
        return None
    norm = _norm(asset_url)
    for link in links:
        if norm in {link.bundle_url, link.map_url}:
            return f"sm:{link.bundle_url}|{link.map_url}"
        # Original path names from map metadata (relative) — only when explicit.
        for source in link.original_sources:
            if source and (source == norm or norm.endswith("/" + source) or norm.endswith(source)):
                return f"sm:{link.bundle_url}|{link.map_url}"
    return None


def linked_asset_urls(asset_url: str | None, links: list[SourceMapLink]) -> frozenset[str]:
    """URLs explicitly linked to ``asset_url`` via source-map provenance."""
    if not asset_url:
        return frozenset()
    norm = _norm(asset_url)
    related: set[str] = set()
    for link in links:
        members = {link.bundle_url, link.map_url}
        if norm in members:
            related.update(members - {norm})
    return frozenset(related)


def _norm(url: str) -> str:
    try:
        return normalize_url(url)
    except (TypeError, ValueError, AttributeError):
        return urlparse(url).geturl() or url


def _looks_like_map(asset: TextAssetSource) -> bool:
    name = (asset.filename or "").lower()
    category = (asset.category or "").lower()
    if name.endswith(".map") or category in {"map", "sourcemap", "source-map"}:
        return True
    content = asset.content or ""
    return content.lstrip().startswith("{") and "mappings" in content[:2000]


def _extract_file_field(content: str) -> str | None:
    if not content or len(content) > MAX_MAP_JSON_BYTES:
        return None
    match = _FILE_FIELD.search(content[:50_000])
    if match:
        return match.group(1).replace("\\/", "/")
    return None


def _extract_sources(content: str) -> tuple[str, ...]:
    if not content or len(content) > MAX_MAP_JSON_BYTES:
        return ()
    try:
        payload = json.loads(content)
    except (TypeError, ValueError, RecursionError):
        return ()
    if not isinstance(payload, dict):
        return ()
    sources = payload.get("sources")
    if not isinstance(sources, list):
        return ()
    cleaned = [str(item) for item in sources if isinstance(item, str) and item][:64]
    return tuple(cleaned)
