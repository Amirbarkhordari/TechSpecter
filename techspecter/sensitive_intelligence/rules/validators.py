"""Finding validators to reduce false positives."""

from __future__ import annotations

import base64
import json
import re

_AWS_ACCESS_KEY = re.compile(r"^(?:AKIA|ASIA)[0-9A-Z]{16}$")
_GITHUB_TOKEN = re.compile(
    r"^(?:ghp_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|"
    r"ghu_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|ghr_[A-Za-z0-9]{20,})$"
)
_JWT_PARTS = re.compile(r"^[A-Za-z0-9_-]+$")
_PEM_HEADER = re.compile(r"^-----BEGIN (?:RSA |EC |OPENSSH )?(?:PRIVATE KEY|CERTIFICATE)-----")
_SENDGRID = re.compile(r"^SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}$")
_SHOPIFY = re.compile(r"^(?:shpat_|shpca_|shpss_)[A-Za-z0-9]{20,}$")
_NPM = re.compile(r"^npm_[A-Za-z0-9]{20,}$")
_HUGGINGFACE = re.compile(r"^hf_[A-Za-z0-9]{20,}$")
_DIGITALOCEAN = re.compile(r"^dop_v1_[A-Za-z0-9_]{20,}$")
_STRIPE = re.compile(r"^(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}$|^whsec_[A-Za-z0-9+/=]{16,}$")
_SLACK = re.compile(r"^xox[baprse]-[A-Za-z0-9\-]{10,}$")
_OPENAI = re.compile(
    r"^(?:sk-proj-[A-Za-z0-9_\-]{20,}|sk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,})$"
)


def validate_jwt(value: str, _match: re.Match[str]) -> bool:
    """Validate JWT structure (header.payload.signature)."""
    parts = value.split(".")
    if len(parts) != 3:
        return False
    return all(_JWT_PARTS.match(part) for part in parts)


def validate_pem(value: str, _match: re.Match[str]) -> bool:
    """Validate PEM private key or certificate header."""
    first_line = value.strip().splitlines()[0] if value.strip() else value
    return bool(_PEM_HEADER.match(first_line))


def validate_aws_access_key(value: str, _match: re.Match[str]) -> bool:
    """Validate AWS access key ID format (AKIA long-term / ASIA temporary)."""
    token = value.strip()
    return bool(_AWS_ACCESS_KEY.match(token))


def validate_github_token(value: str, _match: re.Match[str]) -> bool:
    """Validate GitHub personal access token format."""
    return bool(_GITHUB_TOKEN.match(value.strip()))


def validate_sendgrid_key(value: str, _match: re.Match[str]) -> bool:
    """Validate SendGrid API key format."""
    return bool(_SENDGRID.match(value.strip()))


def validate_shopify_token(value: str, _match: re.Match[str]) -> bool:
    """Validate Shopify token prefix family."""
    return bool(_SHOPIFY.match(value.strip()))


def validate_npm_token(value: str, _match: re.Match[str]) -> bool:
    """Validate npm access token format."""
    return bool(_NPM.match(value.strip()))


def validate_huggingface_token(value: str, _match: re.Match[str]) -> bool:
    """Validate Hugging Face token format."""
    return bool(_HUGGINGFACE.match(value.strip()))


def validate_digitalocean_token(value: str, _match: re.Match[str]) -> bool:
    """Validate DigitalOcean personal access token format."""
    return bool(_DIGITALOCEAN.match(value.strip()))


def validate_stripe_key(value: str, _match: re.Match[str]) -> bool:
    """Validate Stripe secret/restricted/webhook key formats."""
    return bool(_STRIPE.match(value.strip()))


def validate_slack_token(value: str, _match: re.Match[str]) -> bool:
    """Validate Slack token formats including enterprise xoxe."""
    return bool(_SLACK.match(value.strip()))


def validate_openai_key(value: str, _match: re.Match[str]) -> bool:
    """Validate OpenAI legacy and project API key formats."""
    return bool(_OPENAI.match(value.strip()))


def validate_jwt_payload(value: str, match: re.Match[str]) -> bool:
    """Validate JWT and decode header JSON when possible."""
    token = match.group(0)
    if not validate_jwt(token, match):
        return False
    try:
        header_segment = token.split(".", 1)[0]
        padding = "=" * (-len(header_segment) % 4)
        decoded = base64.urlsafe_b64decode(header_segment + padding)
        header = json.loads(decoded)
        return isinstance(header, dict) and "alg" in header
    except (ValueError, json.JSONDecodeError):
        return True
