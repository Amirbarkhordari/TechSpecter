"""Sensitive candidate models for the Phase 5 validation spine."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from uuid import uuid4

from techspecter.sensitive_intelligence.detectors.base import DetectorMatch
from techspecter.sensitive_intelligence.models import (
    FindingCategory,
    FindingType,
    SeverityLevel,
)


class ValidationState(StrEnum):
    """Lifecycle state of a sensitive candidate."""

    PENDING = "pending"
    CONFIRMED = "confirmed"
    CANDIDATE_ONLY = "candidate_only"
    REJECTED = "rejected"


class ValueStrength(StrEnum):
    """Semantic strength of the analyzed sensitive value."""

    EMPTY = "empty"
    PLACEHOLDER = "placeholder"
    WEAK = "weak"
    RUNTIME = "runtime"
    REALISTIC = "realistic"
    STRUCTURED = "structured"
    UNKNOWN = "unknown"


class ContextKind(StrEnum):
    """Primary context classification for a candidate."""

    STATIC_ASSIGNMENT = "static_assignment"
    RUNTIME_REFERENCE = "runtime_reference"
    SELF_REFERENCE = "self_reference"
    EMPTY_ASSIGNMENT = "empty_assignment"
    PLACEHOLDER_ASSIGNMENT = "placeholder_assignment"
    DOCUMENTATION = "documentation"
    TEST_FIXTURE = "test_fixture"
    GENERATED_TEMPLATE = "generated_template"
    FORM_FIELD = "form_field"
    CONFIGURATION = "configuration"
    NESTED_OBJECT = "nested_object"
    DESTRUCTURED = "destructured"
    WEAK_PROXIMITY = "weak_proximity"
    UNKNOWN = "unknown"


class PositiveEvidence(StrEnum):
    """Signals that support confirmation of a sensitive candidate."""

    STATIC_LITERAL = "static_literal"
    STATIC_ASSIGNMENT = "static_assignment"
    REALISTIC_SECRET_SHAPE = "realistic_secret_shape"
    HIGH_ENTROPY = "high_entropy"
    PROVIDER_SPECIFIC_FORMAT = "provider_specific_format"
    CREDENTIAL_PAIR = "credential_pair"
    CORRELATION = "correlation"
    CONFIGURATION_ASSIGNMENT = "configuration_assignment"
    STRUCTURED_SECRET = "structured_secret"
    PRIVATE_IP = "private_ip"
    INTERNAL_HOSTNAME = "internal_hostname"
    INFRASTRUCTURE_ASSIGNMENT = "infrastructure_assignment"
    MULTI_SIGNAL_CORROBORATION = "multi_signal_corroboration"
    NESTED_OBJECT_PROPERTY = "nested_object_property"
    STRUCTURAL_ASSIGNMENT = "structural_assignment"
    # SI-R6: recovered via bounded local alias / alias-concat (weaker alone).
    LOCAL_LITERAL_ALIAS = "local_literal_alias"
    LOCAL_ALIAS_CONCAT = "local_alias_concat"


class NegativeEvidence(StrEnum):
    """Signals that reduce confidence or reject a sensitive candidate."""

    EMPTY_VALUE = "empty_value"
    PLACEHOLDER_VALUE = "placeholder_value"
    EXAMPLE_VALUE = "example_value"
    WEAK_GENERIC_VALUE = "weak_generic_value"
    RUNTIME_REFERENCE = "runtime_reference"
    FORM_REFERENCE = "form_reference"
    FORM_FIELD = "form_field"
    DOCUMENTATION_CONTEXT = "documentation_context"
    TEST_FIXTURE = "test_fixture"
    GENERATED_TEMPLATE = "generated_template"
    HTML_ATTRIBUTE = "html_attribute"
    SELF_REFERENCE = "self_reference"
    CONTACT_ONLY = "contact_only"
    METADATA_AS_VALUE = "metadata_as_value"
    MISSING_SOURCE_VALUE = "missing_source_value"
    CREDENTIAL_NAME_AS_VALUE = "credential_name_as_value"
    PUBLIC_IP = "public_ip"
    LOOPBACK_ADDRESS = "loopback_address"
    LINK_LOCAL_ADDRESS = "link_local_address"
    SPECIAL_PURPOSE_ADDRESS = "special_purpose_address"
    PUBLIC_HOSTNAME = "public_hostname"
    CDN_OR_HOSTING_CONTEXT = "cdn_or_hosting_context"
    INSUFFICIENT_INFRASTRUCTURE_CONTEXT = "insufficient_infrastructure_context"
    WEAK_TEXTUAL_PROXIMITY = "weak_textual_proximity"
    UNRESOLVED_REFERENCE = "unresolved_reference"


class CorrelationType(StrEnum):
    """Supported sensitive evidence correlation relationships."""

    USERNAME_PASSWORD_PAIR = "username_password_pair"
    CLIENT_ID_SECRET_PAIR = "client_id_secret_pair"
    AWS_ACCESS_KEY_SECRET_PAIR = "aws_access_key_secret_pair"
    TOKEN_AUTHORIZATION_PAIR = "token_authorization_pair"
    DATABASE_CREDENTIAL_SET = "database_credential_set"
    # SI-R5: provenance link only — never confirms secrets by itself.
    SOURCE_MAP_PROVENANCE = "source_map_provenance"


class CorrelationScope(StrEnum):
    """How a correlation was established (SI-R5)."""

    SAME_ASSET_PROXIMITY = "same_asset_proximity"
    SAME_OBJECT = "same_object"
    CROSS_ASSET_SAME_TARGET = "cross_asset_same_target"
    SOURCE_MAP = "source_map"


@dataclass(slots=True)
class SensitiveCandidate:
    """Intermediate sensitive match awaiting validation and quality gating.

    Detectors remain evidence producers (``DetectorMatch``). Candidates are the
    confirmation boundary: only validated candidates become findings.
    """

    match: DetectorMatch
    detector_id: str
    source_url: str | None = None
    source_file: str | None = None
    relative_path: str | None = None
    asset_id: str | None = None
    analysis_value: str | None = None
    credential_name: str | None = None
    credential_category: str | None = None
    value_strength: ValueStrength = ValueStrength.UNKNOWN
    context_kind: ContextKind = ContextKind.UNKNOWN
    original_confidence: float = 0.0
    original_severity: SeverityLevel = SeverityLevel.INFORMATIONAL
    adjusted_confidence: float = 0.0
    adjusted_severity: SeverityLevel | None = None
    candidate_id: str = field(default_factory=lambda: str(uuid4()))
    correlation_ids: list[str] = field(default_factory=list)
    positive_evidence: list[PositiveEvidence] = field(default_factory=list)
    negative_evidence: list[NegativeEvidence] = field(default_factory=list)
    validation_state: ValidationState = ValidationState.PENDING
    rejection_reason: str | None = None
    # SI-R5 structural / scope annotations (optional; never store raw secrets here).
    target_scope_id: str | None = None
    object_span_id: str | None = None
    object_parent_path: str | None = None
    provenance_group_id: str | None = None
    # Distinguishes full-asset body vs structural snippet scan blobs.
    scan_content_digest: str | None = None

    @property
    def finding_type(self) -> FindingType:
        return self.match.finding_type

    @property
    def category(self) -> FindingCategory | None:
        return self.match.category

    @property
    def subtype(self) -> str:
        return self.match.subtype

    @property
    def rule_id(self) -> str | None:
        return self.match.rule_id

    @property
    def matched_value(self) -> str:
        return self.match.matched_value

    @property
    def evidence(self) -> str | None:
        return self.match.evidence

    @property
    def confidence(self) -> float:
        return self.adjusted_confidence or self.original_confidence

    @property
    def severity(self) -> SeverityLevel:
        return self.adjusted_severity or self.original_severity

    @property
    def line_number(self) -> int | None:
        return self.match.line_number


@dataclass(slots=True)
class SensitiveCorrelation:
    """Relationship between validated sensitive candidates."""

    correlation_id: str
    correlation_type: CorrelationType
    candidate_ids: list[str]
    evidence_snippets: list[str]
    confidence_contribution: float
    relationship: str
    source_url: str | None = None
    source_file: str | None = None
    asset_id: str | None = None
    validation_state: ValidationState = ValidationState.PENDING
    rejection_reason: str | None = None
    line_number: int | None = None
    subtype: str = "correlated-credentials"
    description: str | None = None
    recommendation: str | None = None
    raw_value: str | None = None
    severity_hint: SeverityLevel = SeverityLevel.HIGH
    base_confidence: float = 90.0
    # SI-R5: explicit scope / strength / provenance (no raw secrets).
    correlation_scope: CorrelationScope = CorrelationScope.SAME_ASSET_PROXIMITY
    target_scope_id: str | None = None
    related_asset_ids: list[str] = field(default_factory=list)
    provenance_notes: list[str] = field(default_factory=list)
