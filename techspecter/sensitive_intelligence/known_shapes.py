"""Documented provider/token shapes used by SI-R4 catalog, encoding, and concat paths.

These patterns are intentionally narrow and based on public prefix/format conventions
already present elsewhere in TechSpecter (artifact extractors / value prefixes) or
well-known provider documentation. They are not confirmation by themselves.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Decoding / concat safety bounds.
MAX_ENCODED_INPUT_CHARS = 8_192
MAX_DECODED_OUTPUT_CHARS = 4_096
MAX_DECODE_DEPTH = 1
MAX_CONCAT_FRAGMENTS = 4
MAX_CONCAT_COMBINED_CHARS = 512


@dataclass(frozen=True, slots=True)
class KnownSecretShape:
    """A narrowly scoped provider/token shape."""

    rule_id: str
    subtype: str
    pattern: re.Pattern[str]
    description: str


# Patterns used for offline structural recognition after decode/concat.
_KNOWN_SHAPES: tuple[KnownSecretShape, ...] = (
    KnownSecretShape(
        "aws-access-key",
        "aws-access-key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "AWS access key ID (AKIA/ASIA)",
    ),
    KnownSecretShape(
        "github-token",
        "github-token",
        re.compile(r"\b(?:ghp_|github_pat_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9_]{20,}\b"),
        "GitHub token prefix family",
    ),
    KnownSecretShape(
        "stripe-secret-key",
        "stripe-secret-key",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b"),
        "Stripe secret/restricted key",
    ),
    KnownSecretShape(
        "stripe-webhook-secret",
        "stripe-webhook-secret",
        re.compile(r"\bwhsec_[A-Za-z0-9+/=]{16,}\b"),
        "Stripe webhook signing secret",
    ),
    KnownSecretShape(
        "slack-token",
        "slack-token",
        re.compile(r"\bxox[baprse]-[A-Za-z0-9\-]{10,}\b"),
        "Slack token family including xoxe",
    ),
    KnownSecretShape(
        "sendgrid-key",
        "sendgrid-key",
        re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b"),
        "SendGrid API key",
    ),
    KnownSecretShape(
        "shopify-token",
        "shopify-token",
        re.compile(r"\b(?:shpat_|shpca_|shpss_)[A-Za-z0-9]{20,}\b"),
        "Shopify Admin/Custom/Storefront token",
    ),
    KnownSecretShape(
        "npm-token",
        "npm-token",
        re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
        "npm access token",
    ),
    KnownSecretShape(
        "huggingface-token",
        "huggingface-token",
        re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
        "Hugging Face access token",
    ),
    KnownSecretShape(
        "digitalocean-token",
        "digitalocean-token",
        re.compile(r"\bdop_v1_[A-Za-z0-9_]{20,}\b"),
        "DigitalOcean personal access token",
    ),
    KnownSecretShape(
        "openai-key",
        "openai-key",
        re.compile(
            r"\b(?:sk-proj-[A-Za-z0-9_\-]{20,}|sk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,})\b"
        ),
        "OpenAI API key (legacy or project)",
    ),
    KnownSecretShape(
        "anthropic-key",
        "anthropic-key",
        re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b"),
        "Anthropic API key",
    ),
    KnownSecretShape(
        "jwt-token",
        "jwt-token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "JWT compact serialization",
    ),
)


def known_secret_shapes() -> tuple[KnownSecretShape, ...]:
    """Return the shared known-shape catalog."""
    return _KNOWN_SHAPES


def match_known_secret_shape(value: str) -> KnownSecretShape | None:
    """Return the first known shape matched by ``value``, if any."""
    text = value.strip().strip("'\"")
    if not text or len(text) > MAX_DECODED_OUTPUT_CHARS:
        return None
    for shape in _KNOWN_SHAPES:
        if shape.pattern.search(text):
            return shape
    return None
