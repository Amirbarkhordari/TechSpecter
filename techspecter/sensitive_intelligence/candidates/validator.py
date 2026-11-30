"""Sensitive candidate validation and confirmation boundary."""

from __future__ import annotations

from dataclasses import dataclass, field

from techspecter.sensitive_intelligence.candidates.builder import build_candidate, pair_values
from techspecter.sensitive_intelligence.candidates.content_contract import (
    is_metadata_as_value,
    source_derived_secret_value,
)
from techspecter.sensitive_intelligence.candidates.context import ContextAnalyzer
from techspecter.sensitive_intelligence.candidates.infrastructure import InfrastructureAnalyzer
from techspecter.sensitive_intelligence.candidates.models import (
    NegativeEvidence,
    PositiveEvidence,
    SensitiveCandidate,
    ValidationState,
    ValueStrength,
)
from techspecter.sensitive_intelligence.candidates.policies import (
    policy_blocks_confirmation,
    resolve_detector_policy,
)
from techspecter.sensitive_intelligence.candidates.quality_gate import SensitiveMatchQualityGate
from techspecter.sensitive_intelligence.candidates.value import (
    ValueAnalyzer,
    is_strong_secret_value,
)
from techspecter.sensitive_intelligence.classification.hostname import (
    HostnameClass,
    classify_hostname,
    extract_hostname,
)
from techspecter.sensitive_intelligence.detectors.base import DetectorMatch
from techspecter.sensitive_intelligence.models import FindingCategory, FindingType
from techspecter.sensitive_intelligence.sources import TextAssetSource

# Precedence: these negatives generally block confirmation for generic keyword rules.
_HARD_REJECT = frozenset(
    {
        NegativeEvidence.EMPTY_VALUE,
        NegativeEvidence.PLACEHOLDER_VALUE,
        NegativeEvidence.FORM_REFERENCE,
        NegativeEvidence.FORM_FIELD,
        NegativeEvidence.RUNTIME_REFERENCE,
        NegativeEvidence.HTML_ATTRIBUTE,
        NegativeEvidence.SELF_REFERENCE,
        NegativeEvidence.GENERATED_TEMPLATE,
        NegativeEvidence.METADATA_AS_VALUE,
        NegativeEvidence.MISSING_SOURCE_VALUE,
        NegativeEvidence.CREDENTIAL_NAME_AS_VALUE,
        NegativeEvidence.UNRESOLVED_REFERENCE,
    },
)

_CONTACT_TYPES = frozenset(
    {
        FindingType.EMAIL,
        FindingType.PHONE,
        FindingType.URL,
        FindingType.DOMAIN,
        FindingType.HOSTNAME,
        FindingType.UUID,
        FindingType.USERNAME,
    },
)

_STRUCTURED_RULES = frozenset(
    {
        "aws-access-key",
        "aws-secret-key",
        "google-api-key",
        "firebase-api-key",
        "stripe-secret-key",
        "stripe-webhook-secret",
        "github-token",
        "gitlab-token",
        "azure-key",
        "twilio-key",
        "slack-token",
        "discord-token",
        "openai-key",
        "anthropic-key",
        "sendgrid-key",
        "shopify-token",
        "npm-token",
        "huggingface-token",
        "digitalocean-token",
        "jwt-token",
        "private-key",
        "ssh-private-key",
        "certificate",
        "gcp-service-account",
        "mongodb-uri",
        "postgresql-uri",
        "mysql-uri",
        "redis-uri",
        "ldap-credentials",
        "smtp-credentials",
        "basic-auth-token",
    },
)

_ASSIGNMENT_RULES = frozenset(
    {
        "password-field",
        "username-field",
        "generic-api-key",
        "session-token",
        "bearer-token",
        "connection-string",
        "high-entropy-secret",
        "base64-secret",
        "correlated-credentials",
    },
)

_STRUCTURED_POSITIVES = frozenset(
    {
        PositiveEvidence.PROVIDER_SPECIFIC_FORMAT,
        PositiveEvidence.STRUCTURED_SECRET,
    },
)

_INFRASTRUCTURE_CORROBORATION = frozenset(
    {
        PositiveEvidence.INFRASTRUCTURE_ASSIGNMENT,
        PositiveEvidence.CONFIGURATION_ASSIGNMENT,
        PositiveEvidence.STATIC_ASSIGNMENT,
    },
)

_NETWORK_CONFIG_RULES = frozenset(
    {
        "internal-ip",
        "internal-hostname",
        "staging-endpoint",
        "db-host-field",
    }
)

_CONFIG_MARKER_RULES = frozenset(
    {
        "internal-api-endpoint",
        "debug-endpoint",
        "backup-endpoint",
        "environment-config",
        "feature-flag",
    }
)


@dataclass(slots=True)
class SensitiveCandidateValidator:
    """Mandatory confirmation boundary between DetectorMatch and findings."""

    context_analyzer: ContextAnalyzer = field(default_factory=ContextAnalyzer)
    value_analyzer: ValueAnalyzer = field(default_factory=ValueAnalyzer)
    infrastructure_analyzer: InfrastructureAnalyzer = field(default_factory=InfrastructureAnalyzer)
    quality_gate: SensitiveMatchQualityGate = field(default_factory=SensitiveMatchQualityGate)

    def validate_match(
        self,
        match: DetectorMatch,
        *,
        detector_id: str,
        source: TextAssetSource,
    ) -> SensitiveCandidate:
        """Build, analyze, and gate a single detector match."""
        candidate = build_candidate(match, detector_id=detector_id, source=source)
        _stamp_dataflow_evidence(candidate, detector_id=detector_id, match=match)
        return self.validate(candidate)

    def validate(self, candidate: SensitiveCandidate) -> SensitiveCandidate:
        """Run context/value analysis and apply the quality gate."""
        self.context_analyzer.analyze(candidate)
        self.value_analyzer.analyze(candidate)
        self.infrastructure_analyzer.analyze(candidate)
        self._enforce_content_contract(candidate)
        self._apply_policy(candidate)
        return self.quality_gate.evaluate(candidate)

    def _enforce_content_contract(self, candidate: SensitiveCandidate) -> None:
        """Reject metadata-as-value and missing source-derived payloads early."""
        if candidate.finding_type in _CONTACT_TYPES:
            return
        if candidate.finding_type == FindingType.IP and candidate.subtype in {"ipv4", "ipv6"}:
            return

        secret = source_derived_secret_value(candidate)
        if secret is None:
            # Developer artifacts / config markers may confirm on pattern evidence
            # without a classic secret payload (e.g. TODO comments).
            if candidate.category in {
                FindingCategory.DEVELOPER_ARTIFACTS,
                FindingCategory.SENSITIVE_CONFIGURATION,
            }:
                return
            _add_negative(candidate, NegativeEvidence.MISSING_SOURCE_VALUE)
            return

        if is_metadata_as_value(candidate, secret):
            _add_negative(candidate, NegativeEvidence.METADATA_AS_VALUE)
            return

        if (
            candidate.credential_name
            and secret.strip().lower() == candidate.credential_name.strip().lower()
        ):
            _add_negative(candidate, NegativeEvidence.CREDENTIAL_NAME_AS_VALUE)

    def _apply_policy(self, candidate: SensitiveCandidate) -> None:
        """Adjust confidence and provisional state before the quality gate."""
        negatives = set(candidate.negative_evidence)
        positives = set(candidate.positive_evidence)
        confidence = candidate.original_confidence

        confidence -= 25.0 * len(negatives & _HARD_REJECT)
        confidence -= 10.0 * len(negatives - _HARD_REJECT)
        confidence += 5.0 * len(positives)
        candidate.adjusted_confidence = max(0.0, min(100.0, confidence))

        if candidate.finding_type in _CONTACT_TYPES:
            _add_negative(candidate, NegativeEvidence.CONTACT_ONLY)
            candidate.validation_state = ValidationState.CANDIDATE_ONLY
            candidate.rejection_reason = "contact_information_not_auto_confirmed"
            return

        if candidate.finding_type == FindingType.IP and candidate.subtype in {"ipv4", "ipv6"}:
            candidate.validation_state = ValidationState.CANDIDATE_ONLY
            candidate.rejection_reason = "generic_ip_requires_sensitive_config_rule"
            return

        if negatives & {
            NegativeEvidence.EMPTY_VALUE,
            NegativeEvidence.HTML_ATTRIBUTE,
            NegativeEvidence.SELF_REFERENCE,
            NegativeEvidence.FORM_FIELD,
            NegativeEvidence.METADATA_AS_VALUE,
            NegativeEvidence.MISSING_SOURCE_VALUE,
            NegativeEvidence.CREDENTIAL_NAME_AS_VALUE,
        }:
            candidate.validation_state = ValidationState.REJECTED
            candidate.rejection_reason = sorted(
                negatives
                & {
                    NegativeEvidence.EMPTY_VALUE,
                    NegativeEvidence.HTML_ATTRIBUTE,
                    NegativeEvidence.SELF_REFERENCE,
                    NegativeEvidence.FORM_FIELD,
                    NegativeEvidence.METADATA_AS_VALUE,
                    NegativeEvidence.MISSING_SOURCE_VALUE,
                    NegativeEvidence.CREDENTIAL_NAME_AS_VALUE,
                },
            )[0].value
            return

        rule_id = candidate.rule_id or candidate.subtype

        if rule_id == "correlated-credentials" or rule_id.startswith("correlated-"):
            self._policy_correlated(candidate)
            return

        policy = resolve_detector_policy(candidate)
        candidate.adjusted_confidence = max(
            0.0,
            min(100.0, candidate.adjusted_confidence + policy.confidence_adjustment),
        )
        blocked = policy_blocks_confirmation(candidate, policy)
        if blocked and not (policy.require_provider_format and positives & _STRUCTURED_POSITIVES):
            if blocked in {item.value for item in _HARD_REJECT}:
                candidate.validation_state = ValidationState.REJECTED
                candidate.rejection_reason = blocked
                return

        has_structured = bool(positives & _STRUCTURED_POSITIVES) or rule_id in _STRUCTURED_RULES
        if has_structured or policy.require_provider_format:
            self._policy_structured(candidate)
            return

        if rule_id in _ASSIGNMENT_RULES or candidate.category in {
            FindingCategory.CREDENTIALS,
            FindingCategory.SECRETS,
        }:
            self._policy_assignment(candidate)
            return

        if rule_id in _NETWORK_CONFIG_RULES or (
            candidate.finding_type == FindingType.SENSITIVE_CONFIG
            and rule_id not in _CONFIG_MARKER_RULES
            and policy.policy_id == "internal-config"
        ):
            self._policy_internal_config(candidate)
            return

        # Config markers and developer artifacts: confirm unless hard negatives.
        if negatives & _HARD_REJECT:
            candidate.validation_state = ValidationState.REJECTED
            candidate.rejection_reason = "negative_evidence"
            return

        candidate.validation_state = ValidationState.CONFIRMED

    def _policy_structured(self, candidate: SensitiveCandidate) -> None:
        negatives = set(candidate.negative_evidence)
        positives = set(candidate.positive_evidence)
        blocking = {
            NegativeEvidence.EMPTY_VALUE,
            NegativeEvidence.FORM_REFERENCE,
            NegativeEvidence.FORM_FIELD,
            NegativeEvidence.HTML_ATTRIBUTE,
            NegativeEvidence.SELF_REFERENCE,
            NegativeEvidence.GENERATED_TEMPLATE,
            # Documentation/placeholder bodies must never become CRITICAL confirmations.
            NegativeEvidence.PLACEHOLDER_VALUE,
            NegativeEvidence.EXAMPLE_VALUE,
        }
        # Provider/JWT/PEM formats remain authoritative over soft doc/test noise,
        # but never over empty/form shells or explicit placeholder/example values.
        if negatives & blocking and not (positives & _STRUCTURED_POSITIVES):
            candidate.validation_state = ValidationState.REJECTED
            candidate.rejection_reason = "structured_secret_negative_context"
            return
        if negatives & blocking and positives & _STRUCTURED_POSITIVES:
            hard = negatives & {
                NegativeEvidence.EMPTY_VALUE,
                NegativeEvidence.FORM_REFERENCE,
                NegativeEvidence.FORM_FIELD,
                NegativeEvidence.HTML_ATTRIBUTE,
                NegativeEvidence.SELF_REFERENCE,
                NegativeEvidence.GENERATED_TEMPLATE,
                NegativeEvidence.PLACEHOLDER_VALUE,
                NegativeEvidence.EXAMPLE_VALUE,
            }
            if hard:
                candidate.validation_state = ValidationState.REJECTED
                candidate.rejection_reason = "structured_secret_negative_context"
                return
        candidate.validation_state = ValidationState.CONFIRMED

    def _policy_assignment(self, candidate: SensitiveCandidate) -> None:
        negatives = set(candidate.negative_evidence)
        positives = set(candidate.positive_evidence)

        if negatives & _HARD_REJECT:
            # Identifier fields may use common names; keep them available for correlation.
            if candidate.subtype in {"username-field", "client-id-field", "db-user-field"}:
                shell = negatives & {
                    NegativeEvidence.EMPTY_VALUE,
                    NegativeEvidence.FORM_REFERENCE,
                    NegativeEvidence.FORM_FIELD,
                    NegativeEvidence.RUNTIME_REFERENCE,
                    NegativeEvidence.SELF_REFERENCE,
                    NegativeEvidence.HTML_ATTRIBUTE,
                    NegativeEvidence.GENERATED_TEMPLATE,
                }
                if shell:
                    candidate.validation_state = ValidationState.REJECTED
                    candidate.rejection_reason = sorted(shell)[0].value
                    return
                candidate.validation_state = ValidationState.CANDIDATE_ONLY
                candidate.rejection_reason = "identifier_candidate_only"
                return
            # Hard negatives win for generic keyword assignments unless a true provider format.
            if positives & _STRUCTURED_POSITIVES and not (
                negatives
                & {
                    NegativeEvidence.EMPTY_VALUE,
                    NegativeEvidence.FORM_REFERENCE,
                    NegativeEvidence.FORM_FIELD,
                    NegativeEvidence.SELF_REFERENCE,
                    NegativeEvidence.GENERATED_TEMPLATE,
                    NegativeEvidence.HTML_ATTRIBUTE,
                }
            ):
                candidate.validation_state = ValidationState.CONFIRMED
                return
            candidate.validation_state = ValidationState.REJECTED
            candidate.rejection_reason = sorted(negatives & _HARD_REJECT)[0].value
            return

        if NegativeEvidence.WEAK_GENERIC_VALUE in negatives and not (
            positives & {PositiveEvidence.HIGH_ENTROPY, PositiveEvidence.PROVIDER_SPECIFIC_FORMAT}
        ):
            candidate.validation_state = ValidationState.REJECTED
            candidate.rejection_reason = "weak_generic_value"
            return

        if (
            NegativeEvidence.EXAMPLE_VALUE in negatives
            and PositiveEvidence.PROVIDER_SPECIFIC_FORMAT not in positives
        ):
            candidate.validation_state = ValidationState.REJECTED
            candidate.rejection_reason = "example_value"
            return

        if NegativeEvidence.TEST_FIXTURE in negatives:
            # Weak/placeholder fixtures are rejected above; realistic secrets in fixtures remain.
            if candidate.value_strength in {
                ValueStrength.PLACEHOLDER,
                ValueStrength.WEAK,
                ValueStrength.EMPTY,
            }:
                candidate.validation_state = ValidationState.REJECTED
                candidate.rejection_reason = "test_fixture_weak_value"
                return

        if NegativeEvidence.DOCUMENTATION_CONTEXT in negatives:
            # Documentation with a realistic/static secret can still be a leak.
            if not (
                positives
                & {
                    PositiveEvidence.REALISTIC_SECRET_SHAPE,
                    PositiveEvidence.PROVIDER_SPECIFIC_FORMAT,
                    PositiveEvidence.STRUCTURED_SECRET,
                    PositiveEvidence.HIGH_ENTROPY,
                }
            ):
                candidate.validation_state = ValidationState.REJECTED
                candidate.rejection_reason = "documentation_without_strong_value"
                return

        if PositiveEvidence.REALISTIC_SECRET_SHAPE in positives or (
            PositiveEvidence.STATIC_LITERAL in positives
            and PositiveEvidence.HIGH_ENTROPY in positives
        ):
            candidate.validation_state = ValidationState.CONFIRMED
            return

        if is_strong_secret_value(candidate.analysis_value):
            candidate.validation_state = ValidationState.CONFIRMED
            return

        if candidate.subtype == "username-field":
            candidate.validation_state = ValidationState.CANDIDATE_ONLY
            candidate.rejection_reason = "username_without_strong_secret"
            return

        candidate.validation_state = ValidationState.CANDIDATE_ONLY
        candidate.rejection_reason = "insufficient_positive_evidence"

    def _policy_internal_config(self, candidate: SensitiveCandidate) -> None:
        """Multi-signal confirmation for infrastructure IP/hostname findings."""
        negatives = set(candidate.negative_evidence)
        positives = set(candidate.positive_evidence)
        rule_id = candidate.rule_id or candidate.subtype

        hard = negatives & {
            NegativeEvidence.EMPTY_VALUE,
            NegativeEvidence.RUNTIME_REFERENCE,
            NegativeEvidence.GENERATED_TEMPLATE,
            NegativeEvidence.PLACEHOLDER_VALUE,
            NegativeEvidence.FORM_FIELD,
            NegativeEvidence.FORM_REFERENCE,
            NegativeEvidence.HTML_ATTRIBUTE,
            NegativeEvidence.SELF_REFERENCE,
            NegativeEvidence.METADATA_AS_VALUE,
        }
        if hard:
            candidate.validation_state = ValidationState.REJECTED
            candidate.rejection_reason = sorted(hard)[0].value
            return

        # CDN / special-purpose / loopback-only values are not confirmed exposures.
        if NegativeEvidence.CDN_OR_HOSTING_CONTEXT in negatives:
            _add_negative(candidate, NegativeEvidence.INSUFFICIENT_INFRASTRUCTURE_CONTEXT)
            candidate.validation_state = ValidationState.CANDIDATE_ONLY
            candidate.rejection_reason = "cdn_or_hosting_context"
            return

        if (
            negatives
            & {
                NegativeEvidence.LOOPBACK_ADDRESS,
                NegativeEvidence.LINK_LOCAL_ADDRESS,
                NegativeEvidence.SPECIAL_PURPOSE_ADDRESS,
            }
            and PositiveEvidence.INFRASTRUCTURE_ASSIGNMENT not in positives
        ):
            _add_negative(candidate, NegativeEvidence.INSUFFICIENT_INFRASTRUCTURE_CONTEXT)
            candidate.validation_state = ValidationState.CANDIDATE_ONLY
            candidate.rejection_reason = "special_purpose_address_without_context"
            return

        # Documentation / fixture infrastructure examples are not confirmed exposures.
        if NegativeEvidence.DOCUMENTATION_CONTEXT in negatives:
            candidate.validation_state = ValidationState.CANDIDATE_ONLY
            candidate.rejection_reason = "documentation_infrastructure_reference"
            return

        if NegativeEvidence.TEST_FIXTURE in negatives:
            candidate.validation_state = ValidationState.CANDIDATE_ONLY
            candidate.rejection_reason = "test_fixture_infrastructure_reference"
            return

        if rule_id == "internal-ip":
            self._confirm_internal_ip(candidate)
            return
        if rule_id == "internal-hostname":
            self._confirm_internal_hostname(candidate)
            return
        if rule_id == "staging-endpoint":
            self._confirm_staging_endpoint(candidate)
            return
        if rule_id == "db-host-field":
            self._confirm_db_host(candidate)
            return

        # Fallback for other internal-config network subtypes.
        if positives & {PositiveEvidence.PRIVATE_IP, PositiveEvidence.INTERNAL_HOSTNAME} and (
            positives & _INFRASTRUCTURE_CORROBORATION
        ):
            _add_positive(candidate, PositiveEvidence.MULTI_SIGNAL_CORROBORATION)
            candidate.validation_state = ValidationState.CONFIRMED
            return

        _add_negative(candidate, NegativeEvidence.INSUFFICIENT_INFRASTRUCTURE_CONTEXT)
        candidate.validation_state = ValidationState.CANDIDATE_ONLY
        candidate.rejection_reason = "insufficient_infrastructure_context"

    def _confirm_internal_ip(self, candidate: SensitiveCandidate) -> None:
        positives = set(candidate.positive_evidence)
        negatives = set(candidate.negative_evidence)
        if NegativeEvidence.PUBLIC_IP in negatives:
            candidate.validation_state = ValidationState.CANDIDATE_ONLY
            candidate.rejection_reason = "public_ip_not_internal"
            return
        if PositiveEvidence.PRIVATE_IP not in positives:
            # Catalog regex still matched; treat as insufficient without private class.
            _add_negative(candidate, NegativeEvidence.INSUFFICIENT_INFRASTRUCTURE_CONTEXT)
            candidate.validation_state = ValidationState.CANDIDATE_ONLY
            candidate.rejection_reason = "ip_not_classified_private"
            return
        if positives & _INFRASTRUCTURE_CORROBORATION:
            _add_positive(candidate, PositiveEvidence.MULTI_SIGNAL_CORROBORATION)
            candidate.validation_state = ValidationState.CONFIRMED
            return
        # Private IP alone in an incidental snippet is not enough.
        _add_negative(candidate, NegativeEvidence.INSUFFICIENT_INFRASTRUCTURE_CONTEXT)
        candidate.validation_state = ValidationState.CANDIDATE_ONLY
        candidate.rejection_reason = "private_ip_without_infrastructure_context"

    def _confirm_internal_hostname(self, candidate: SensitiveCandidate) -> None:
        positives = set(candidate.positive_evidence)
        negatives = set(candidate.negative_evidence)
        if NegativeEvidence.PUBLIC_HOSTNAME in negatives and (
            PositiveEvidence.INTERNAL_HOSTNAME not in positives
        ):
            candidate.validation_state = ValidationState.CANDIDATE_ONLY
            candidate.rejection_reason = "public_hostname"
            return

        host = extract_hostname(
            candidate.analysis_value or candidate.match.raw_value or candidate.matched_value
        )
        host_class = classify_hostname(host)
        strong_internal = host_class == HostnameClass.INTERNAL_TLD
        local_tld = host_class == HostnameClass.LOCAL_TLD
        labels = [part for part in (host or "").split(".") if part]
        multi_label_local = local_tld and len(labels) >= 3

        # .internal / .corp / .lan remain confirmable with light corroboration.
        if strong_internal and positives & (
            _INFRASTRUCTURE_CORROBORATION
            | {PositiveEvidence.STATIC_LITERAL, PositiveEvidence.INTERNAL_HOSTNAME}
        ):
            _add_positive(candidate, PositiveEvidence.MULTI_SIGNAL_CORROBORATION)
            candidate.validation_state = ValidationState.CONFIRMED
            return

        if local_tld and (
            positives & _INFRASTRUCTURE_CORROBORATION
            or multi_label_local
            or PositiveEvidence.CONFIGURATION_ASSIGNMENT in positives
        ):
            _add_positive(candidate, PositiveEvidence.MULTI_SIGNAL_CORROBORATION)
            candidate.validation_state = ValidationState.CONFIRMED
            return

        if PositiveEvidence.INTERNAL_HOSTNAME in positives and (
            positives & _INFRASTRUCTURE_CORROBORATION
        ):
            _add_positive(candidate, PositiveEvidence.MULTI_SIGNAL_CORROBORATION)
            candidate.validation_state = ValidationState.CONFIRMED
            return

        _add_negative(candidate, NegativeEvidence.INSUFFICIENT_INFRASTRUCTURE_CONTEXT)
        candidate.validation_state = ValidationState.CANDIDATE_ONLY
        candidate.rejection_reason = "hostname_without_sufficient_context"

    def _confirm_staging_endpoint(self, candidate: SensitiveCandidate) -> None:
        positives = set(candidate.positive_evidence)
        negatives = set(candidate.negative_evidence)
        raw = candidate.match.raw_value or candidate.matched_value or ""
        host = extract_hostname(raw)
        host_class = classify_hostname(host)

        if NegativeEvidence.CDN_OR_HOSTING_CONTEXT in negatives:
            candidate.validation_state = ValidationState.CANDIDATE_ONLY
            candidate.rejection_reason = "cdn_or_hosting_context"
            return

        if (
            host_class == HostnameClass.LOCAL_TLD
            and host
            and host.lower()
            in {
                "localhost",
                "127.0.0.1",
            }
        ):
            # Loopback staging URLs need an infrastructure assignment nearby.
            if positives & _INFRASTRUCTURE_CORROBORATION:
                _add_positive(candidate, PositiveEvidence.MULTI_SIGNAL_CORROBORATION)
                candidate.validation_state = ValidationState.CONFIRMED
                return
            candidate.validation_state = ValidationState.CANDIDATE_ONLY
            candidate.rejection_reason = "loopback_staging_without_context"
            return

        if NegativeEvidence.LOOPBACK_ADDRESS in negatives and not (
            positives & _INFRASTRUCTURE_CORROBORATION
        ):
            candidate.validation_state = ValidationState.CANDIDATE_ONLY
            candidate.rejection_reason = "loopback_staging_without_context"
            return

        # Confirm only for internal/local naming — not public *.staging.* / *.dev.* domains.
        if host_class in {HostnameClass.INTERNAL_TLD, HostnameClass.LOCAL_TLD}:
            _add_positive(candidate, PositiveEvidence.MULTI_SIGNAL_CORROBORATION)
            candidate.validation_state = ValidationState.CONFIRMED
            return

        if PositiveEvidence.INTERNAL_HOSTNAME in positives and (
            positives & _INFRASTRUCTURE_CORROBORATION
        ):
            _add_positive(candidate, PositiveEvidence.MULTI_SIGNAL_CORROBORATION)
            candidate.validation_state = ValidationState.CONFIRMED
            return

        _add_negative(candidate, NegativeEvidence.INSUFFICIENT_INFRASTRUCTURE_CONTEXT)
        candidate.validation_state = ValidationState.CANDIDATE_ONLY
        candidate.rejection_reason = "staging_endpoint_without_sufficient_context"

    def _confirm_db_host(self, candidate: SensitiveCandidate) -> None:
        positives = set(candidate.positive_evidence)
        negatives = set(candidate.negative_evidence)
        # db-host-field already encodes infrastructure assignment in the rule match.
        _add_positive(candidate, PositiveEvidence.INFRASTRUCTURE_ASSIGNMENT)

        if NegativeEvidence.CDN_OR_HOSTING_CONTEXT in negatives:
            candidate.validation_state = ValidationState.CANDIDATE_ONLY
            candidate.rejection_reason = "cdn_or_hosting_context"
            return

        if (
            PositiveEvidence.PRIVATE_IP in positives
            or PositiveEvidence.INTERNAL_HOSTNAME in positives
        ):
            _add_positive(candidate, PositiveEvidence.MULTI_SIGNAL_CORROBORATION)
            candidate.validation_state = ValidationState.CONFIRMED
            return

        raw = candidate.analysis_value or candidate.match.raw_value or ""
        host = extract_hostname(raw)
        host_class = classify_hostname(host)
        if host_class in {HostnameClass.INTERNAL_TLD, HostnameClass.LOCAL_TLD}:
            _add_positive(candidate, PositiveEvidence.MULTI_SIGNAL_CORROBORATION)
            candidate.validation_state = ValidationState.CONFIRMED
            return
        if host_class == HostnameClass.CDN_OR_HOSTING:
            candidate.validation_state = ValidationState.CANDIDATE_ONLY
            candidate.rejection_reason = "cdn_or_hosting_context"
            return
        # Public hostname in an explicit DB_HOST assignment is meaningful but not
        # automatically confirmed as internal infrastructure exposure.
        if host_class == HostnameClass.PUBLIC or NegativeEvidence.PUBLIC_HOSTNAME in negatives:
            candidate.validation_state = ValidationState.CANDIDATE_ONLY
            candidate.rejection_reason = "public_db_host_requires_review"
            return
        # Ambiguous non-public hosts (e.g. internal-db.example) confirm with the field.
        _add_positive(candidate, PositiveEvidence.MULTI_SIGNAL_CORROBORATION)
        candidate.validation_state = ValidationState.CONFIRMED

    def _policy_correlated(self, candidate: SensitiveCandidate) -> None:
        # Materialized strong correlations already carry pair evidence.
        if (
            PositiveEvidence.CREDENTIAL_PAIR in candidate.positive_evidence
            and candidate.value_strength in {ValueStrength.REALISTIC, ValueStrength.STRUCTURED}
            and not (
                set(candidate.negative_evidence)
                & {
                    NegativeEvidence.EMPTY_VALUE,
                    NegativeEvidence.FORM_FIELD,
                    NegativeEvidence.RUNTIME_REFERENCE,
                    NegativeEvidence.SELF_REFERENCE,
                }
            )
        ):
            _add_positive(candidate, PositiveEvidence.CORRELATION)
            candidate.validation_state = ValidationState.CONFIRMED
            return

        user, password = pair_values(candidate.analysis_value or candidate.match.raw_value)
        secret = password if password is not None else user
        if secret is None or not is_strong_secret_value(secret):
            candidate.validation_state = ValidationState.REJECTED
            candidate.rejection_reason = "correlated_credentials_weak_values"
            return
        if user is not None and password is not None and not user.strip():
            candidate.validation_state = ValidationState.REJECTED
            candidate.rejection_reason = "correlated_credentials_weak_values"
            return
        _add_positive(candidate, PositiveEvidence.CREDENTIAL_PAIR)
        _add_positive(candidate, PositiveEvidence.CORRELATION)
        candidate.negative_evidence = [
            signal
            for signal in candidate.negative_evidence
            if signal
            not in {
                NegativeEvidence.PLACEHOLDER_VALUE,
                NegativeEvidence.WEAK_GENERIC_VALUE,
                NegativeEvidence.EXAMPLE_VALUE,
            }
        ]
        candidate.value_strength = ValueStrength.REALISTIC
        candidate.validation_state = ValidationState.CONFIRMED


def _stamp_dataflow_evidence(
    candidate: SensitiveCandidate,
    *,
    detector_id: str,
    match: DetectorMatch,
) -> None:
    """Mark SI-R6 recoveries as dataflow-derived (weaker alone than direct literals)."""
    if detector_id != "dataflow-light-secret-detector":
        return
    pattern = match.matched_pattern or ""
    if "local_alias_concat" in pattern:
        _add_positive(candidate, PositiveEvidence.LOCAL_ALIAS_CONCAT)
    else:
        _add_positive(candidate, PositiveEvidence.LOCAL_LITERAL_ALIAS)


def _add_negative(candidate: SensitiveCandidate, signal: NegativeEvidence) -> None:
    if signal not in candidate.negative_evidence:
        candidate.negative_evidence.append(signal)


def _add_positive(candidate: SensitiveCandidate, signal: PositiveEvidence) -> None:
    if signal not in candidate.positive_evidence:
        candidate.positive_evidence.append(signal)
