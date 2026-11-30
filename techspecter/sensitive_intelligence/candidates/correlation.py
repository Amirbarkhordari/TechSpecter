"""Candidate-based sensitive evidence correlation (SI-R5).

Correlation enriches evidence; it never replaces candidate validation.
Cross-asset pairing requires an exact target-scope identity. Same-object
membership (SI-R3 spans) is preferred over line distance. Source-map links are
provenance-only and do not confirm secrets.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass
from uuid import uuid4

from techspecter.sensitive_intelligence.candidates.models import (
    CorrelationScope,
    CorrelationType,
    NegativeEvidence,
    PositiveEvidence,
    SensitiveCandidate,
    SensitiveCorrelation,
    ValidationState,
    ValueStrength,
)
from techspecter.sensitive_intelligence.candidates.value import is_strong_secret_value
from techspecter.sensitive_intelligence.detectors.base import DetectorMatch
from techspecter.sensitive_intelligence.models import FindingCategory, FindingType, SeverityLevel
from techspecter.sensitive_intelligence.object_membership import same_object_membership
from techspecter.sensitive_intelligence.sourcemap_provenance import (
    SourceMapLink,
    linked_asset_urls,
)

_MAX_LINE_DISTANCE = 8
MAX_CROSS_ASSET_PER_ROLE = 50
MAX_CROSS_ASSET_PAIRS = 200
MAX_SOURCEMAP_PAIRS = 200
# SI-R7: bound same-asset role lists / pair evaluation (role-bucketed, not global N²).
MAX_SAME_ASSET_PER_ROLE = 100
MAX_SAME_ASSET_PAIRS = 500
MAX_DATABASE_SET_TRIPLES = 200

_BLOCKING_NEGATIVES = frozenset(
    {
        NegativeEvidence.EMPTY_VALUE,
        NegativeEvidence.PLACEHOLDER_VALUE,
        NegativeEvidence.RUNTIME_REFERENCE,
        NegativeEvidence.SELF_REFERENCE,
        NegativeEvidence.FORM_FIELD,
        NegativeEvidence.FORM_REFERENCE,
        NegativeEvidence.WEAK_GENERIC_VALUE,
        NegativeEvidence.GENERATED_TEMPLATE,
        NegativeEvidence.HTML_ATTRIBUTE,
        NegativeEvidence.EXAMPLE_VALUE,
    },
)

_STRONG_STRENGTHS = frozenset({ValueStrength.REALISTIC, ValueStrength.STRUCTURED})

_USERNAME_RULES = frozenset({"username-field", "db-user-field"})
_PASSWORD_RULES = frozenset({"password-field"})
_CLIENT_ID_RULES = frozenset({"client-id-field"})
_CLIENT_SECRET_RULES = frozenset({"client-secret-field"})
_AWS_ACCESS_RULES = frozenset({"aws-access-key"})
_AWS_SECRET_RULES = frozenset({"aws-secret-key"})
_TOKEN_RULES = frozenset(
    {"session-token", "jwt-token", "bearer-token", "high-entropy-secret", "generic-api-key"},
)
_AUTH_RULES = frozenset({"bearer-token", "jwt-token", "basic-auth-token"})
_DB_HOST_RULES = frozenset({"db-host-field", "internal-hostname", "internal-ip"})
_DB_USER_RULES = frozenset({"db-user-field", "username-field"})
_DB_PASSWORD_RULES = frozenset({"password-field"})
_DB_URI_RULES = frozenset(
    {"mongodb-uri", "postgresql-uri", "mysql-uri", "redis-uri", "connection-string"},
)


@dataclass(slots=True)
class CandidateCorrelator:
    """Correlate validated SensitiveCandidates within bounded scopes."""

    max_line_distance: int = _MAX_LINE_DISTANCE

    def correlate(
        self,
        candidates: list[SensitiveCandidate],
        *,
        sourcemap_links: list[SourceMapLink] | None = None,
    ) -> list[SensitiveCorrelation]:
        """Build correlations for eligible candidates.

        Same-asset proximity and same-object membership run first. Cross-asset
        pairing is limited to candidates sharing an exact ``target_scope_id``.
        Source-map provenance links are additive and non-confirming for secrets.
        """
        eligible: list[SensitiveCandidate] = []
        for item in candidates:
            participant = _eligible_participant(item)
            if participant is not None:
                eligible.append(participant)

        correlations: list[SensitiveCorrelation] = []
        seen: set[tuple[str, tuple[str, ...]]] = set()

        def _add(items: list[SensitiveCorrelation]) -> None:
            for correlation in items:
                dedupe_key = (
                    correlation.correlation_type.value,
                    tuple(sorted(correlation.candidate_ids)),
                )
                if dedupe_key in seen:
                    continue
                seen.add(dedupe_key)
                correlations.append(correlation)

        # --- Same asset / same object (grouped by asset identity) ---
        by_asset: dict[tuple[str | None, str | None], list[SensitiveCandidate]] = defaultdict(list)
        for candidate in eligible:
            key = (candidate.asset_id or candidate.source_url, candidate.source_url)
            by_asset[key].append(candidate)

        for scoped in by_asset.values():
            for builder in (
                self._username_password,
                self._client_id_secret,
                self._aws_pair,
                self._token_authorization,
                self._database_set,
            ):
                _add(builder(scoped, allow_cross_asset=False))

        # --- Cross-asset same target (stricter confidence / severity) ---
        by_target: dict[str, list[SensitiveCandidate]] = defaultdict(list)
        for candidate in eligible:
            if not candidate.target_scope_id:
                continue
            by_target[candidate.target_scope_id].append(candidate)

        for scoped in by_target.values():
            # Skip if everything already shares one asset (covered above).
            asset_keys = {(item.asset_id or item.source_url) for item in scoped}
            if len(asset_keys) < 2:
                continue
            for builder in (
                self._username_password,
                self._client_id_secret,
                self._aws_pair,
            ):
                _add(builder(scoped, allow_cross_asset=True))

        # --- Source-map provenance (non-confirming for credentials) ---
        if sourcemap_links:
            _add(self._source_map_provenance(eligible, sourcemap_links))

        # Deterministic ordering for report stability.
        correlations.sort(
            key=lambda item: (
                item.correlation_type.value,
                item.correlation_scope.value,
                item.correlation_id,
            ),
        )
        return correlations

    def apply_correlations(
        self,
        candidates: list[SensitiveCandidate],
        correlations: list[SensitiveCorrelation],
    ) -> list[SensitiveCandidate]:
        """Attach correlation evidence and emit confirmed pair candidates when strong."""
        by_id = {item.candidate_id: item for item in candidates}
        emitted: list[SensitiveCandidate] = []
        for correlation in correlations:
            members = [by_id[cid] for cid in correlation.candidate_ids if cid in by_id]
            if not members:
                continue
            if correlation.validation_state != ValidationState.CONFIRMED:
                continue
            for member in members:
                if PositiveEvidence.CORRELATION not in member.positive_evidence:
                    member.positive_evidence.append(PositiveEvidence.CORRELATION)
                if (
                    correlation.correlation_type != CorrelationType.SOURCE_MAP_PROVENANCE
                    and PositiveEvidence.CREDENTIAL_PAIR not in member.positive_evidence
                ):
                    member.positive_evidence.append(PositiveEvidence.CREDENTIAL_PAIR)
                if correlation.correlation_id not in member.correlation_ids:
                    member.correlation_ids.append(correlation.correlation_id)
                if correlation.confidence_contribution:
                    member.adjusted_confidence = min(
                        100.0,
                        member.confidence + correlation.confidence_contribution,
                    )
            # Provenance-only correlations do not materialize credential findings.
            if correlation.correlation_type == CorrelationType.SOURCE_MAP_PROVENANCE:
                continue
            pair_candidate = _correlation_to_candidate(correlation, members[0])
            emitted.append(pair_candidate)
        return emitted

    def _username_password(
        self,
        candidates: list[SensitiveCandidate],
        *,
        allow_cross_asset: bool,
    ) -> list[SensitiveCorrelation]:
        users = _limit_role(
            [item for item in candidates if _rule(item) in _USERNAME_RULES],
            allow_cross_asset,
        )
        passwords = _limit_role(
            [item for item in candidates if _rule(item) in _PASSWORD_RULES],
            allow_cross_asset,
        )
        return self._pair_correlations(
            users,
            passwords,
            correlation_type=CorrelationType.USERNAME_PASSWORD_PAIR,
            subtype="correlated-credentials",
            relationship="username+password",
            secret_required=True,
            allow_cross_asset=allow_cross_asset,
            severity_hint=(SeverityLevel.HIGH if allow_cross_asset else SeverityLevel.CRITICAL),
            base_confidence=88.0 if allow_cross_asset else 94.0,
            description="Username and password assignments found in a compatible relationship.",
            recommendation="Remove hardcoded credential pairs from client-side assets.",
        )

    def _client_id_secret(
        self,
        candidates: list[SensitiveCandidate],
        *,
        allow_cross_asset: bool,
    ) -> list[SensitiveCorrelation]:
        ids = _limit_role(
            [item for item in candidates if _rule(item) in _CLIENT_ID_RULES],
            allow_cross_asset,
        )
        secrets = _limit_role(
            [item for item in candidates if _rule(item) in _CLIENT_SECRET_RULES],
            allow_cross_asset,
        )
        return self._pair_correlations(
            ids,
            secrets,
            correlation_type=CorrelationType.CLIENT_ID_SECRET_PAIR,
            subtype="correlated-client-credentials",
            relationship="client_id+client_secret",
            secret_required=True,
            allow_cross_asset=allow_cross_asset,
            severity_hint=(SeverityLevel.HIGH if allow_cross_asset else SeverityLevel.CRITICAL),
            base_confidence=87.0 if allow_cross_asset else 93.0,
            description=(
                "Client ID and client secret assignments found in a compatible relationship."
            ),
            recommendation="Move OAuth client secrets to server-side configuration.",
        )

    def _aws_pair(
        self,
        candidates: list[SensitiveCandidate],
        *,
        allow_cross_asset: bool,
    ) -> list[SensitiveCorrelation]:
        access = _limit_role(
            [item for item in candidates if _rule(item) in _AWS_ACCESS_RULES],
            allow_cross_asset,
        )
        secrets = _limit_role(
            [item for item in candidates if _rule(item) in _AWS_SECRET_RULES],
            allow_cross_asset,
        )
        return self._pair_correlations(
            access,
            secrets,
            correlation_type=CorrelationType.AWS_ACCESS_KEY_SECRET_PAIR,
            subtype="correlated-aws-credentials",
            relationship="aws_access_key+aws_secret",
            secret_required=True,
            allow_cross_asset=allow_cross_asset,
            severity_hint=(SeverityLevel.HIGH if allow_cross_asset else SeverityLevel.CRITICAL),
            base_confidence=90.0 if allow_cross_asset else 96.0,
            description=(
                "AWS access key and secret key assignments found in a compatible relationship."
            ),
            recommendation="Rotate exposed AWS credentials immediately.",
            allow_provider_override=True,
        )

    def _token_authorization(
        self,
        candidates: list[SensitiveCandidate],
        *,
        allow_cross_asset: bool,
    ) -> list[SensitiveCorrelation]:
        # Token↔Authorization requires overlapping values; keep same-asset only.
        if allow_cross_asset:
            return []
        tokens = _limit_role(
            [
                item
                for item in candidates
                if _rule(item) in _TOKEN_RULES and _rule(item) != "bearer-token"
            ],
            allow_cross_asset=False,
        )
        auths = _limit_role(
            [item for item in candidates if _rule(item) in _AUTH_RULES],
            allow_cross_asset=False,
        )
        return self._pair_correlations(
            tokens,
            auths,
            correlation_type=CorrelationType.TOKEN_AUTHORIZATION_PAIR,
            subtype="correlated-token-authorization",
            relationship="token+Authorization proximity",
            secret_required=True,
            allow_cross_asset=False,
            severity_hint=SeverityLevel.HIGH,
            base_confidence=92.0,
            description="Token assignment correlated with an Authorization bearer value.",
            recommendation="Avoid embedding long-lived bearer tokens in client assets.",
            allow_provider_override=True,
            require_overlapping_values=True,
        )

    def _database_set(
        self,
        candidates: list[SensitiveCandidate],
        *,
        allow_cross_asset: bool,
    ) -> list[SensitiveCorrelation]:
        if allow_cross_asset:
            return []
        hosts = _limit_role(
            [item for item in candidates if _rule(item) in _DB_HOST_RULES],
            allow_cross_asset=False,
        )
        users = _limit_role(
            [item for item in candidates if _rule(item) in _DB_USER_RULES],
            allow_cross_asset=False,
        )
        passwords = _limit_role(
            [item for item in candidates if _rule(item) in _DB_PASSWORD_RULES],
            allow_cross_asset=False,
        )
        uris = [item for item in candidates if _rule(item) in _DB_URI_RULES]
        results: list[SensitiveCorrelation] = []

        for uri in uris:
            if uri.validation_state == ValidationState.REJECTED:
                continue
            if not _is_secret_eligible(uri, allow_provider_override=True):
                continue
            results.append(
                _build_correlation(
                    correlation_type=CorrelationType.DATABASE_CREDENTIAL_SET,
                    members=[uri],
                    subtype="correlated-database-credentials",
                    relationship="database_uri_credentials",
                    severity_hint=SeverityLevel.CRITICAL,
                    base_confidence=95.0,
                    description="Database connection URI with embedded credentials.",
                    recommendation="Rotate database credentials and remove URIs from clients.",
                    confirmed=True,
                    confidence_contribution=4.0,
                    correlation_scope=CorrelationScope.SAME_ASSET_PROXIMITY,
                ),
            )

        triple_count = 0
        for host in hosts:
            for user in users:
                for password in passwords:
                    if triple_count >= MAX_DATABASE_SET_TRIPLES:
                        return results
                    scope = _relationship_scope(host, user, allow_cross_asset=False)
                    if scope is None:
                        continue
                    if scope == CorrelationScope.SAME_ASSET_PROXIMITY:
                        if not _nearby_lines(host, user, self.max_line_distance):
                            continue
                        if not _nearby_lines(user, password, self.max_line_distance):
                            continue
                    elif scope == CorrelationScope.SAME_OBJECT:
                        if not same_object_membership(host, user):
                            continue
                        if not same_object_membership(user, password):
                            continue
                    else:
                        continue
                    members = [host, user, password]
                    confirmed = _is_secret_eligible(password, allow_provider_override=False)
                    if _has_blocking(password) and not _has_provider(password):
                        confirmed = False
                    triple_count += 1
                    results.append(
                        _build_correlation(
                            correlation_type=CorrelationType.DATABASE_CREDENTIAL_SET,
                            members=members,
                            subtype="correlated-database-credentials",
                            relationship=f"db_host+db_user+db_password ({scope.value})",
                            severity_hint=SeverityLevel.CRITICAL,
                            base_confidence=94.0,
                            description=(
                                "Database host, user, and password found in a "
                                "compatible relationship."
                            ),
                            recommendation="Remove database credentials from client-side assets.",
                            confirmed=confirmed,
                            confidence_contribution=6.0 if confirmed else 0.0,
                            rejection_reason=(
                                None if confirmed else "database_correlation_weak_password"
                            ),
                            raw_value=_pair_raw(user, password),
                            correlation_scope=scope,
                        ),
                    )
        return results

    def _source_map_provenance(
        self,
        candidates: list[SensitiveCandidate],
        links: list[SourceMapLink],
    ) -> list[SensitiveCorrelation]:
        """Link equivalent values across bundle↔map without confirming secrets."""
        results: list[SensitiveCorrelation] = []
        # Index by value digest for O(n) pairing within linked URL sets.
        by_digest: dict[str, list[SensitiveCandidate]] = defaultdict(list)
        for candidate in candidates:
            digest = _value_digest(candidate)
            if not digest:
                continue
            by_digest[digest].append(candidate)

        pair_count = 0
        for group in by_digest.values():
            if pair_count >= MAX_SOURCEMAP_PAIRS:
                break
            if len(group) < 2:
                continue
            # Stable order.
            ordered = sorted(
                group,
                key=lambda item: (item.source_url or "", item.candidate_id),
            )
            for index, left in enumerate(ordered):
                linked = linked_asset_urls(left.source_url, links)
                if not linked:
                    continue
                for right in ordered[index + 1 :]:
                    if pair_count >= MAX_SOURCEMAP_PAIRS:
                        break
                    right_url = right.source_url or ""
                    linked_ok = right_url in linked or (left.source_url or "") in linked_asset_urls(
                        right_url,
                        links,
                    )
                    shared_group = bool(
                        left.provenance_group_id
                        and left.provenance_group_id == right.provenance_group_id,
                    )
                    if not linked_ok and not shared_group:
                        continue
                    if left.candidate_id == right.candidate_id:
                        continue
                    results.append(
                        _build_correlation(
                            correlation_type=CorrelationType.SOURCE_MAP_PROVENANCE,
                            members=[left, right],
                            subtype="source-map-provenance",
                            relationship="original_source↔generated_bundle",
                            severity_hint=SeverityLevel.INFORMATIONAL,
                            base_confidence=70.0,
                            description=(
                                "Equivalent sensitive value represented in both a generated "
                                "bundle and its linked source map / original source."
                            ),
                            recommendation=(
                                "Treat original and generated representations as one exposure; "
                                "rotate if the value is a live secret."
                            ),
                            confirmed=True,
                            confidence_contribution=0.0,
                            correlation_scope=CorrelationScope.SOURCE_MAP,
                            provenance_notes=[
                                "source_map_link",
                                f"assets={(left.asset_id or left.source_url or '')[:80]}"
                                f"|{(right.asset_id or right.source_url or '')[:80]}",
                            ],
                        ),
                    )
                    pair_count += 1
        return results

    def _pair_correlations(
        self,
        lefts: list[SensitiveCandidate],
        rights: list[SensitiveCandidate],
        *,
        correlation_type: CorrelationType,
        subtype: str,
        relationship: str,
        secret_required: bool,
        allow_cross_asset: bool,
        severity_hint: SeverityLevel,
        base_confidence: float,
        description: str,
        recommendation: str,
        allow_provider_override: bool = False,
        require_overlapping_values: bool = False,
    ) -> list[SensitiveCorrelation]:
        results: list[SensitiveCorrelation] = []
        pair_budget = MAX_CROSS_ASSET_PAIRS if allow_cross_asset else MAX_SAME_ASSET_PAIRS
        for left in lefts:
            for right in rights:
                if len(results) >= pair_budget:
                    return results
                if left.candidate_id == right.candidate_id:
                    continue
                scope = _relationship_scope(left, right, allow_cross_asset=allow_cross_asset)
                if scope is None:
                    continue
                if scope == CorrelationScope.SAME_ASSET_PROXIMITY:
                    if not _nearby_lines(left, right, self.max_line_distance):
                        continue
                elif scope == CorrelationScope.SAME_OBJECT:
                    if not same_object_membership(left, right):
                        continue
                elif scope == CorrelationScope.CROSS_ASSET_SAME_TARGET:
                    if not allow_cross_asset:
                        continue
                    # Exact target scope already enforced in _relationship_scope.
                else:
                    continue
                if require_overlapping_values and not _values_overlap(left, right):
                    continue
                secret = right if secret_required else left
                confirmed = _is_secret_eligible(
                    secret,
                    allow_provider_override=allow_provider_override,
                )
                if _has_hard_shell(left) or _has_hard_shell(right):
                    confirmed = False
                if _has_blocking(secret) and not (
                    allow_provider_override and _has_provider(secret)
                ):
                    confirmed = False
                contribution = 0.0
                if confirmed:
                    contribution = 3.0 if scope == CorrelationScope.CROSS_ASSET_SAME_TARGET else 6.0
                results.append(
                    _build_correlation(
                        correlation_type=correlation_type,
                        members=[left, right],
                        subtype=subtype,
                        relationship=f"{relationship} ({scope.value})",
                        severity_hint=severity_hint,
                        base_confidence=base_confidence,
                        description=description,
                        recommendation=recommendation,
                        confirmed=confirmed,
                        confidence_contribution=contribution,
                        rejection_reason=None if confirmed else "correlation_weak_or_negative",
                        raw_value=_pair_raw(left, right),
                        correlation_scope=scope,
                    ),
                )
        return results


def _eligible_participant(candidate: SensitiveCandidate) -> SensitiveCandidate | None:
    if candidate.finding_type in {
        FindingType.EMAIL,
        FindingType.PHONE,
        FindingType.URL,
        FindingType.DOMAIN,
        FindingType.UUID,
    }:
        return None
    if candidate.validation_state == ValidationState.REJECTED:
        if _has_hard_shell(candidate):
            return None
        if _rule(candidate) not in (
            _USERNAME_RULES | _CLIENT_ID_RULES | _DB_USER_RULES | _DB_HOST_RULES
        ):
            return None
    return candidate


def _limit_role(
    items: list[SensitiveCandidate],
    allow_cross_asset: bool,
) -> list[SensitiveCandidate]:
    # Deterministic trim for both same-asset and cross-asset role buckets (SI-R7).
    limit = MAX_CROSS_ASSET_PER_ROLE if allow_cross_asset else MAX_SAME_ASSET_PER_ROLE
    ordered = sorted(
        items,
        key=lambda item: (
            item.source_url or "",
            item.line_number or 0,
            item.candidate_id,
        ),
    )
    return ordered[:limit]


def _rule(candidate: SensitiveCandidate) -> str:
    return candidate.rule_id or candidate.subtype


def _same_asset(left: SensitiveCandidate, right: SensitiveCandidate) -> bool:
    if left.asset_id and right.asset_id and left.asset_id == right.asset_id:
        return True
    return bool(left.source_url and right.source_url and left.source_url == right.source_url)


def _relationship_scope(
    left: SensitiveCandidate,
    right: SensitiveCandidate,
    *,
    allow_cross_asset: bool,
) -> CorrelationScope | None:
    if same_object_membership(left, right):
        return CorrelationScope.SAME_OBJECT
    if _same_asset(left, right):
        # Line-proximity is only valid within the same scan blob. Structural
        # snippets share an asset but have independent line numbering.
        if (
            left.scan_content_digest
            and right.scan_content_digest
            and left.scan_content_digest != right.scan_content_digest
        ):
            return None
        return CorrelationScope.SAME_ASSET_PROXIMITY
    if allow_cross_asset:
        if not left.target_scope_id or not right.target_scope_id:
            return None
        if left.target_scope_id != right.target_scope_id:
            return None
        # Distinct assets under the same exact target scope.
        if _same_asset(left, right):
            return None
        return CorrelationScope.CROSS_ASSET_SAME_TARGET
    return None


def _nearby_lines(left: SensitiveCandidate, right: SensitiveCandidate, max_distance: int) -> bool:
    if (
        left.scan_content_digest
        and right.scan_content_digest
        and left.scan_content_digest != right.scan_content_digest
    ):
        return False
    left_line = left.line_number or 0
    right_line = right.line_number or 0
    if left_line and right_line:
        return abs(left_line - right_line) <= max_distance
    return (left.evidence or "")[:80] == (right.evidence or "")[:80]


def _has_blocking(candidate: SensitiveCandidate) -> bool:
    return bool(set(candidate.negative_evidence) & _BLOCKING_NEGATIVES)


def _has_hard_shell(candidate: SensitiveCandidate) -> bool:
    return bool(
        set(candidate.negative_evidence)
        & {
            NegativeEvidence.EMPTY_VALUE,
            NegativeEvidence.RUNTIME_REFERENCE,
            NegativeEvidence.FORM_FIELD,
            NegativeEvidence.FORM_REFERENCE,
            NegativeEvidence.SELF_REFERENCE,
            NegativeEvidence.HTML_ATTRIBUTE,
            NegativeEvidence.GENERATED_TEMPLATE,
        },
    )


def _has_provider(candidate: SensitiveCandidate) -> bool:
    return bool(
        {
            PositiveEvidence.PROVIDER_SPECIFIC_FORMAT,
            PositiveEvidence.STRUCTURED_SECRET,
        }
        & set(candidate.positive_evidence),
    )


def _is_secret_eligible(
    candidate: SensitiveCandidate,
    *,
    allow_provider_override: bool,
) -> bool:
    if candidate.validation_state == ValidationState.REJECTED and not (
        allow_provider_override and _has_provider(candidate)
    ):
        return False
    if _has_blocking(candidate) and not (allow_provider_override and _has_provider(candidate)):
        return False
    if candidate.value_strength in _STRONG_STRENGTHS:
        return True
    if allow_provider_override and _has_provider(candidate):
        return True
    return is_strong_secret_value(candidate.analysis_value)


def _values_overlap(left: SensitiveCandidate, right: SensitiveCandidate) -> bool:
    left_val = (left.analysis_value or "").strip()
    right_val = (right.analysis_value or "").strip()
    if not left_val or not right_val:
        return False
    if left_val == right_val:
        return True
    return left_val in right_val or right_val in left_val


def _pair_raw(left: SensitiveCandidate, right: SensitiveCandidate) -> str:
    return f"{left.analysis_value or ''}\n{right.analysis_value or ''}"


def _value_digest(candidate: SensitiveCandidate) -> str | None:
    value = (candidate.analysis_value or "").strip()
    if len(value) < 6:
        return None
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:24]


def _stable_correlation_id(
    correlation_type: CorrelationType,
    members: list[SensitiveCandidate],
    relationship: str,
    scope: CorrelationScope,
) -> str:
    parts = [
        correlation_type.value,
        scope.value,
        relationship,
    ]
    for member in sorted(
        members,
        key=lambda item: (
            _rule(item),
            item.asset_id or "",
            item.source_url or "",
            item.line_number or 0,
            _value_digest(item) or "",
        ),
    ):
        parts.append(
            "|".join(
                [
                    _rule(member),
                    member.asset_id or "",
                    member.source_url or "",
                    str(member.line_number or 0),
                    _value_digest(member) or "",
                ],
            ),
        )
    digest = hashlib.sha256("::".join(parts).encode("utf-8", errors="replace")).hexdigest()
    return digest[:32]


def _build_correlation(
    *,
    correlation_type: CorrelationType,
    members: list[SensitiveCandidate],
    subtype: str,
    relationship: str,
    severity_hint: SeverityLevel,
    base_confidence: float,
    description: str,
    recommendation: str,
    confirmed: bool,
    confidence_contribution: float,
    rejection_reason: str | None = None,
    raw_value: str | None = None,
    correlation_scope: CorrelationScope = CorrelationScope.SAME_ASSET_PROXIMITY,
    provenance_notes: list[str] | None = None,
) -> SensitiveCorrelation:
    snippets = [item.evidence for item in members if item.evidence]
    lines = [item.line_number for item in members if item.line_number]
    anchor = members[0]
    asset_ids = sorted(
        {item.asset_id for item in members if item.asset_id},
    )
    # Redact-safe evidence only (existing evidence snippets are already sanitized upstream).
    safe_snippets = [item[:200] for item in snippets]
    return SensitiveCorrelation(
        correlation_id=_stable_correlation_id(
            correlation_type,
            members,
            relationship,
            correlation_scope,
        ),
        correlation_type=correlation_type,
        candidate_ids=[item.candidate_id for item in members],
        evidence_snippets=safe_snippets,
        confidence_contribution=confidence_contribution,
        relationship=relationship,
        source_url=anchor.source_url,
        source_file=anchor.source_file,
        asset_id=anchor.asset_id,
        validation_state=ValidationState.CONFIRMED if confirmed else ValidationState.REJECTED,
        rejection_reason=rejection_reason,
        line_number=min(lines) if lines else anchor.line_number,
        subtype=subtype,
        description=description,
        recommendation=recommendation,
        raw_value=raw_value,
        severity_hint=severity_hint,
        base_confidence=base_confidence,
        correlation_scope=correlation_scope,
        target_scope_id=anchor.target_scope_id,
        related_asset_ids=asset_ids,
        provenance_notes=list(provenance_notes or []),
    )


def _correlation_to_candidate(
    correlation: SensitiveCorrelation,
    anchor: SensitiveCandidate,
) -> SensitiveCandidate:
    """Materialize a confirmed correlation as a SensitiveCandidate for FindingTracker."""
    evidence = "\n".join(correlation.evidence_snippets)[:200] or anchor.evidence
    match = DetectorMatch(
        finding_type=FindingType.CREDENTIAL,
        subtype=correlation.subtype,
        matched_value=f"{correlation.subtype} [redacted]",
        matched_pattern=correlation.relationship,
        confidence=correlation.base_confidence,
        severity=correlation.severity_hint,
        evidence=evidence,
        line_number=correlation.line_number,
        byte_offset=0,
        column_number=1,
        category=FindingCategory.CREDENTIALS,
        rule_id=correlation.subtype,
        rule_name=correlation.correlation_type.value,
        description=correlation.description,
        recommendation=correlation.recommendation,
        raw_value=correlation.raw_value,
    )
    candidate = SensitiveCandidate(
        match=match,
        detector_id="candidate-correlator",
        source_url=correlation.source_url or anchor.source_url,
        source_file=correlation.source_file or anchor.source_file,
        relative_path=anchor.relative_path,
        asset_id=correlation.asset_id or anchor.asset_id,
        analysis_value=correlation.raw_value,
        credential_name=correlation.correlation_type.value,
        credential_category=FindingCategory.CREDENTIALS.value,
        value_strength=ValueStrength.REALISTIC,
        original_confidence=correlation.base_confidence,
        original_severity=correlation.severity_hint,
        adjusted_confidence=correlation.base_confidence,
        adjusted_severity=correlation.severity_hint,
        candidate_id=str(uuid4()),
        correlation_ids=[correlation.correlation_id],
        positive_evidence=[
            PositiveEvidence.CREDENTIAL_PAIR,
            PositiveEvidence.CORRELATION,
            PositiveEvidence.STATIC_LITERAL,
        ],
        validation_state=ValidationState.CONFIRMED,
        target_scope_id=correlation.target_scope_id or anchor.target_scope_id,
        provenance_group_id=anchor.provenance_group_id,
    )
    return candidate
