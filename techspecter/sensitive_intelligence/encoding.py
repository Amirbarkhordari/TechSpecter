"""Bounded decoding helpers for encoded secret forms (SI-R4).

Decode is not confirmation. Only payloads that match a known provider/token shape
after a single decode step are returned for detector/candidate processing.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from urllib.parse import unquote

from techspecter.sensitive_intelligence.known_shapes import (
    MAX_DECODE_DEPTH,
    MAX_DECODED_OUTPUT_CHARS,
    MAX_ENCODED_INPUT_CHARS,
    KnownSecretShape,
    match_known_secret_shape,
)

_BASE64_CANDIDATE = re.compile(
    r"(?:secret|key|token|password|credential|auth)\s*[:=]\s*['\"]"
    r"([A-Za-z0-9+/]{24,}={0,2})['\"]",
    re.I,
)
_URLENC_CANDIDATE = re.compile(
    r"(?:secret|key|token|password|credential|auth)\s*[:=]\s*['\"]"
    r"([^'\"]*%[0-9A-Fa-f]{2}[^'\"]{0,400})['\"]",
    re.I,
)
_JSON_ESCAPE_CANDIDATE = re.compile(
    r"(?:secret|key|token|password)\s*[:=]\s*['\"]" r"([^'\"]*\\u[0-9a-fA-F]{4}[^'\"]{0,400})['\"]",
    re.I,
)


@dataclass(frozen=True, slots=True)
class DecodedSecretCandidate:
    """A single bounded decode result that matches a known secret shape."""

    encoded_value: str
    decoded_value: str
    encoding: str
    shape: KnownSecretShape
    match_start: int
    match_end: int
    evidence: str


def find_decoded_known_secrets(content: str) -> list[DecodedSecretCandidate]:
    """Find assignment-bound encoded values that decode to known secret shapes."""
    results: list[DecodedSecretCandidate] = []
    seen: set[str] = set()

    for match in _BASE64_CANDIDATE.finditer(content):
        candidate = _try_base64(content, match)
        if candidate and candidate.decoded_value not in seen:
            seen.add(candidate.decoded_value)
            results.append(candidate)

    for match in _URLENC_CANDIDATE.finditer(content):
        candidate = _try_urlencode(content, match)
        if candidate and candidate.decoded_value not in seen:
            seen.add(candidate.decoded_value)
            results.append(candidate)

    for match in _JSON_ESCAPE_CANDIDATE.finditer(content):
        candidate = _try_json_escape(content, match)
        if candidate and candidate.decoded_value not in seen:
            seen.add(candidate.decoded_value)
            results.append(candidate)

    return results


def decode_once(value: str, *, encoding: str) -> str | None:
    """Decode a single encoding layer with hard size bounds."""
    if not value or len(value) > MAX_ENCODED_INPUT_CHARS:
        return None
    if encoding == "base64":
        return _decode_base64(value)
    if encoding == "url":
        return _decode_url(value)
    if encoding == "json_escape":
        return _decode_json_escape(value)
    return None


def _try_base64(content: str, match: re.Match[str]) -> DecodedSecretCandidate | None:
    encoded = match.group(1)
    decoded = _decode_base64(encoded)
    return _build_candidate(content, match, encoded, decoded, "base64")


def _try_urlencode(content: str, match: re.Match[str]) -> DecodedSecretCandidate | None:
    encoded = match.group(1)
    if "%" not in encoded:
        return None
    decoded = _decode_url(encoded)
    return _build_candidate(content, match, encoded, decoded, "url")


def _try_json_escape(content: str, match: re.Match[str]) -> DecodedSecretCandidate | None:
    encoded = match.group(1)
    if "\\u" not in encoded.lower():
        return None
    decoded = _decode_json_escape(encoded)
    return _build_candidate(content, match, encoded, decoded, "json_escape")


def _build_candidate(
    content: str,
    match: re.Match[str],
    encoded: str,
    decoded: str | None,
    encoding: str,
) -> DecodedSecretCandidate | None:
    if decoded is None or decoded == encoded:
        return None
    # Depth is fixed at one successful decode step for SI-R4.
    if MAX_DECODE_DEPTH < 1:
        return None
    shape = match_known_secret_shape(decoded)
    if shape is None:
        return None
    start = max(0, match.start() - 40)
    end = min(len(content), match.end() + 40)
    return DecodedSecretCandidate(
        encoded_value=encoded,
        decoded_value=decoded,
        encoding=encoding,
        shape=shape,
        match_start=match.start(1),
        match_end=match.end(1),
        evidence=content[start:end],
    )


def _decode_base64(value: str) -> str | None:
    if len(value) > MAX_ENCODED_INPUT_CHARS or len(value) < 24:
        return None
    # Reject clearly non-base64 lengths that are not padded multiples.
    if len(value) % 4 == 1:
        return None
    try:
        padding = "=" * (-len(value) % 4)
        raw = base64.b64decode(value + padding, validate=False)
    except (binascii.Error, ValueError):
        return None
    if not raw or len(raw) > MAX_DECODED_OUTPUT_CHARS:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if "\x00" in text:
        return None
    return text.strip()


def _decode_url(value: str) -> str | None:
    if len(value) > MAX_ENCODED_INPUT_CHARS:
        return None
    try:
        decoded = unquote(value, errors="strict")
    except (ValueError, UnicodeDecodeError):
        return None
    if not decoded or decoded == value or len(decoded) > MAX_DECODED_OUTPUT_CHARS:
        return None
    return decoded.strip()


def _decode_json_escape(value: str) -> str | None:
    if len(value) > MAX_ENCODED_INPUT_CHARS:
        return None
    try:
        # Wrap as a JSON string literal for a single unicode_escape pass.
        decoded = bytes(value, "utf-8").decode("unicode_escape")
    except (UnicodeDecodeError, ValueError, OverflowError):
        return None
    if not decoded or decoded == value or len(decoded) > MAX_DECODED_OUTPUT_CHARS:
        return None
    return decoded.strip()
