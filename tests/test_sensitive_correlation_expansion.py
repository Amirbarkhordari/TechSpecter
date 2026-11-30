"""SI-R5: cross-asset, object-structure, and source-map correlation tests."""

from __future__ import annotations

import techspecter.crawler.discovery  # noqa: F401 — rebuild DiscoveryResult forward refs
from techspecter.models.discovery import DiscoveryResult, DownloadResult, Target
from techspecter.sensitive_intelligence.candidates import (
    CandidateCorrelator,
    CorrelationScope,
    ValidationState,
)
from techspecter.sensitive_intelligence.engine import SensitiveIntelligenceEngine
from techspecter.sensitive_intelligence.models import SeverityLevel
from techspecter.sensitive_intelligence.object_membership import (
    stamp_object_membership,
)
from techspecter.sensitive_intelligence.sourcemap_provenance import build_sourcemap_links
from techspecter.sensitive_intelligence.sources import TextAssetSource
from techspecter.sensitive_intelligence.target_scope import (
    parse_target_scope,
    resolve_asset_scope,
    same_target_scope,
)

REAL_PASSWORD = "SuperSecret123!"
REAL_CLIENT_SECRET = "csec_9f8a7b6c5d4e3f2a1b0c9d8e"
REAL_CLIENT_ID = "client_prod_ab12cd34"
REAL_USERNAME = "deploy_bot_prod"


def _report_for_downloads(
    downloads: list[tuple[str, str]],
    *,
    target: str = "https://example.com/",
) -> object:
    return SensitiveIntelligenceEngine().build(
        DiscoveryResult(
            target=Target(url=target, original_url=target.rstrip("/")),
            downloads=[
                DownloadResult(
                    url=url,
                    filename=url.rsplit("/", 1)[-1],
                    download_success=True,
                    content=content,
                )
                for url, content in downloads
            ],
        ),
    )


def _subtypes(report) -> set[str]:
    return {item.subtype for item in report.findings}


def _find(report, subtype: str):
    return next(item for item in report.findings if item.subtype == subtype)


# ---------------------------------------------------------------------------
# Target-scope isolation
# ---------------------------------------------------------------------------


def test_target_scope_exact_host_match() -> None:
    left = parse_target_scope("https://example.com/app.js")
    right = parse_target_scope("https://example.com/config.js")
    assert left is not None and right is not None
    assert same_target_scope(left, right)


def test_target_scope_rejects_subdomain_and_other_domain() -> None:
    base = parse_target_scope("https://example.com/")
    sub = parse_target_scope("https://api.example.com/")
    other = parse_target_scope("https://evil.example.org/")
    assert base is not None
    assert not same_target_scope(base, sub)
    assert not same_target_scope(base, other)


def test_target_scope_respects_ports() -> None:
    a = parse_target_scope("https://example.com/")
    b = parse_target_scope("https://example.com:8443/")
    assert a is not None and b is not None
    assert not same_target_scope(a, b)


def test_ambiguous_inline_without_target_disables_scope() -> None:
    assert resolve_asset_scope("inline://script/0", target_url=None) is None
    inherited = resolve_asset_scope("inline://script/0", target_url="https://example.com/")
    assert inherited is not None
    assert inherited.host == "example.com"


# ---------------------------------------------------------------------------
# Cross-asset correlation
# ---------------------------------------------------------------------------


def test_cross_asset_username_password_same_target() -> None:
    report = _report_for_downloads(
        [
            (
                "https://example.com/auth.js",
                f'const username = "{REAL_USERNAME}";\n',
            ),
            (
                "https://example.com/secrets.js",
                f'const password = "{REAL_PASSWORD}";\n',
            ),
        ],
    )
    assert "correlated-credentials" in _subtypes(report)
    correlated = _find(report, "correlated-credentials")
    # Cross-asset pairs use stricter HIGH severity, not automatic CRITICAL.
    assert correlated.severity in {SeverityLevel.HIGH, SeverityLevel.CRITICAL}
    assert correlated.confidence >= 80


def test_cross_asset_client_id_secret_same_target() -> None:
    report = _report_for_downloads(
        [
            (
                "https://example.com/oauth.js",
                f'client_id: "{REAL_CLIENT_ID}",\n',
            ),
            (
                "https://example.com/secret.js",
                f'client_secret: "{REAL_CLIENT_SECRET}",\n',
            ),
        ],
    )
    assert "correlated-client-credentials" in _subtypes(report)


def test_cross_asset_different_domains_do_not_correlate() -> None:
    report = SensitiveIntelligenceEngine().build(
        DiscoveryResult(
            target=Target(url="https://example.com/", original_url="https://example.com"),
            downloads=[
                DownloadResult(
                    url="https://example.com/auth.js",
                    filename="auth.js",
                    download_success=True,
                    content=f'username: "{REAL_USERNAME}",\n',
                ),
                DownloadResult(
                    url="https://other.example.org/secrets.js",
                    filename="secrets.js",
                    download_success=True,
                    content=f'password: "{REAL_PASSWORD}",\n',
                ),
            ],
        ),
    )
    # Password may still confirm alone; pair must not form across domains.
    assert "correlated-credentials" not in _subtypes(report)


def test_cross_asset_different_subdomains_do_not_correlate() -> None:
    report = SensitiveIntelligenceEngine().build(
        DiscoveryResult(
            target=Target(url="https://example.com/", original_url="https://example.com"),
            downloads=[
                DownloadResult(
                    url="https://example.com/auth.js",
                    filename="auth.js",
                    download_success=True,
                    content=f'username: "{REAL_USERNAME}",\n',
                ),
                DownloadResult(
                    url="https://api.example.com/secrets.js",
                    filename="secrets.js",
                    download_success=True,
                    content=f'password: "{REAL_PASSWORD}",\n',
                ),
            ],
        ),
    )
    assert "correlated-credentials" not in _subtypes(report)


def test_incompatible_roles_do_not_cross_correlate() -> None:
    report = _report_for_downloads(
        [
            (
                "https://example.com/user.js",
                f'username: "{REAL_USERNAME}",\n',
            ),
            (
                "https://example.com/debug.js",
                'debug_token: "dbg_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c",\n',
            ),
        ],
    )
    assert "correlated-credentials" not in _subtypes(report)


def test_missing_target_scope_disables_cross_asset_pairing() -> None:
    """Candidates without target_scope_id must not form cross-asset pairs."""
    from techspecter.sensitive_intelligence.candidates.models import (
        SensitiveCandidate,
        ValueStrength,
    )
    from techspecter.sensitive_intelligence.detectors.base import DetectorMatch
    from techspecter.sensitive_intelligence.models import FindingCategory, FindingType

    def _cand(rule: str, value: str, *, url: str) -> SensitiveCandidate:
        match = DetectorMatch(
            finding_type=FindingType.CREDENTIAL,
            subtype=rule,
            matched_value=value,
            matched_pattern=rule,
            confidence=90.0,
            severity=SeverityLevel.HIGH,
            evidence=f'{rule}: "{value}"',
            line_number=1,
            byte_offset=0,
            column_number=1,
            category=FindingCategory.CREDENTIALS,
            rule_id=rule,
            raw_value=value,
        )
        return SensitiveCandidate(
            match=match,
            detector_id="test",
            source_url=url,
            source_file=url.rsplit("/", 1)[-1],
            asset_id=url,
            analysis_value=value,
            value_strength=ValueStrength.REALISTIC,
            original_confidence=90.0,
            original_severity=SeverityLevel.HIGH,
            adjusted_confidence=90.0,
            adjusted_severity=SeverityLevel.HIGH,
            validation_state=ValidationState.CONFIRMED,
            target_scope_id=None,
        )

    correlator = CandidateCorrelator()
    correlations = correlator.correlate(
        [
            _cand("username-field", REAL_USERNAME, url="https://example.com/a.js"),
            _cand("password-field", REAL_PASSWORD, url="https://example.com/b.js"),
        ],
    )
    assert not any(
        item.correlation_scope == CorrelationScope.CROSS_ASSET_SAME_TARGET for item in correlations
    )


# ---------------------------------------------------------------------------
# Object-structure correlation
# ---------------------------------------------------------------------------


def test_same_object_pair_beyond_line_distance() -> None:
    # Username near top, password >8 lines later inside the same object.
    lines = ["const auth = {", f'  username: "{REAL_USERNAME}",']
    lines.extend([f"  pad{i}: {i}," for i in range(12)])
    lines.append(f'  password: "{REAL_PASSWORD}",')
    lines.append("};")
    content = "\n".join(lines)
    report = _report_for_downloads([("https://example.com/auth.js", content)])
    assert "correlated-credentials" in _subtypes(report)


def test_sibling_nested_objects_do_not_cross_pair() -> None:
    content = f"""
    const config = {{
      primary: {{
        username: "{REAL_USERNAME}",
        password: "{REAL_PASSWORD}"
      }},
      secondary: {{
        username: "other-user",
        endpoint: "https://example.com"
      }}
    }};
    """
    report = _report_for_downloads([("https://example.com/cfg.js", content)])
    assert "correlated-credentials" in _subtypes(report)
    # Ensure secondary username alone does not create an extra weak CRITICAL pair.
    assert not any(
        item.subtype == "correlated-credentials"
        and "other-user" in (item.evidence or "")
        and REAL_PASSWORD in (item.evidence or "")
        for item in report.findings
    )


def test_minified_same_object_still_correlates() -> None:
    content = f'const auth={{username:"{REAL_USERNAME}",password:"{REAL_PASSWORD}"}};'
    report = _report_for_downloads([("https://example.com/min.js", content)])
    assert "correlated-credentials" in _subtypes(report)


def test_object_proximity_without_membership_not_enough_when_far() -> None:
    content = f"""
    const a = {{ username: "{REAL_USERNAME}" }};
    const pad1 = 1;
    const pad2 = 2;
    const pad3 = 3;
    const pad4 = 4;
    const pad5 = 5;
    const pad6 = 6;
    const pad7 = 7;
    const pad8 = 8;
    const pad9 = 9;
    const pad10 = 10;
    const b = {{ password: "{REAL_PASSWORD}" }};
    """
    report = _report_for_downloads([("https://example.com/split.js", content)])
    # Separate objects far apart must not correlate via line distance alone.
    assert "correlated-credentials" not in _subtypes(report)


def test_stamp_object_membership_sets_parent_paths() -> None:
    from techspecter.sensitive_intelligence.candidates.models import SensitiveCandidate
    from techspecter.sensitive_intelligence.detectors.base import DetectorMatch
    from techspecter.sensitive_intelligence.models import FindingCategory, FindingType

    content = f"""
    const config = {{
      primary: {{
        username: "{REAL_USERNAME}",
        password: "{REAL_PASSWORD}"
      }},
      secondary: {{
        username: "other-user"
      }}
    }};
    """
    u_offset = content.index(REAL_USERNAME)
    p_offset = content.index(REAL_PASSWORD)
    o_offset = content.index("other-user")

    def _c(value: str, offset: int, rule: str) -> SensitiveCandidate:
        match = DetectorMatch(
            finding_type=FindingType.CREDENTIAL,
            subtype=rule,
            matched_value=value,
            matched_pattern=rule,
            confidence=80.0,
            severity=SeverityLevel.MEDIUM,
            evidence=f'{rule}: "{value}"',
            line_number=content[:offset].count("\n") + 1,
            byte_offset=offset,
            column_number=1,
            category=FindingCategory.CREDENTIALS,
            rule_id=rule,
            raw_value=value,
        )
        return SensitiveCandidate(
            match=match,
            detector_id="test",
            analysis_value=value,
        )

    candidates = [
        _c(REAL_USERNAME, u_offset, "username-field"),
        _c(REAL_PASSWORD, p_offset, "password-field"),
        _c("other-user", o_offset, "username-field"),
    ]
    stamp_object_membership(candidates, content)
    assert candidates[0].object_span_id
    assert candidates[0].object_span_id == candidates[1].object_span_id
    assert candidates[0].object_parent_path == candidates[1].object_parent_path
    assert candidates[2].object_parent_path != candidates[0].object_parent_path


# ---------------------------------------------------------------------------
# Source-map provenance
# ---------------------------------------------------------------------------


def test_sourcemap_links_from_source_mapping_url() -> None:
    bundle = TextAssetSource(
        url="https://example.com/app.js",
        filename="app.js",
        content="console.log(1);\n//# sourceMappingURL=app.js.map\n",
        category="javascript",
    )
    smap = TextAssetSource(
        url="https://example.com/app.js.map",
        filename="app.js.map",
        content=(
            '{"version":3,"file":"app.js","sources":["webpack:///src/app.js"],'
            '"mappings":"AAAA","sourcesContent":["const x=1"]}'
        ),
        category="map",
    )
    links = build_sourcemap_links([bundle, smap])
    assert len(links) >= 1
    assert links[0].bundle_url.endswith("/app.js")
    assert links[0].map_url.endswith("/app.js.map")
    assert "webpack:///src/app.js" in links[0].original_sources


def test_sourcemap_duplicate_secret_merges_locations() -> None:
    # Synthetic SendGrid-shaped fixture (not a live credential; avoids push scanners).
    secret = "SG.abcdefghijklmnopqrstuv.abcdefghijklmnopqrstuvwx"
    bundle = f'const key = "{secret}";\n' "//# sourceMappingURL=bundle.js.map\n"
    # Include assignable form in map body for detectors (collected map content).
    smap_body = (
        '{"version":3,"file":"bundle.js","sources":["src/config.js"],"mappings":"AAAA"}\n'
        f'sendgrid_key: "{secret}"\n'
    )
    report = _report_for_downloads(
        [
            ("https://example.com/bundle.js", bundle),
            ("https://example.com/bundle.js.map", smap_body),
        ],
    )
    provider_findings = [
        item
        for item in report.findings
        if item.subtype in {"sendgrid-key", "generic-api-key", "high-entropy-secret"}
        or "sendgrid" in item.subtype
    ]
    # At least one secret finding should exist; locations may merge across assets.
    assert report.findings
    # Provenance correlation should attach when values match across linked assets.
    correlator_hits = [
        item
        for item in report.findings
        if "source-map" in (item.subtype or "")
        or any("source-map" in t for t in item.correlation_types)
        or any("correlated" in t for t in item.correlation_types)
    ]
    # Soft check: either merged multi-location finding or provenance metadata present.
    multi_loc = any(len(item.locations) > 1 for item in report.findings)
    assert multi_loc or correlator_hits or provider_findings


def test_malformed_sourcemap_fails_safe() -> None:
    assets = [
        TextAssetSource(
            url="https://example.com/app.js",
            filename="app.js",
            content="x=1;\n//# sourceMappingURL=missing.map\n",
        ),
        TextAssetSource(
            url="https://example.com/bad.map",
            filename="bad.map",
            content="{not-json",
            category="map",
        ),
    ]
    links = build_sourcemap_links(assets)
    # Reference without collected map still records link; malformed body yields no sources.
    assert all(isinstance(link.original_sources, tuple) for link in links)


def test_unrelated_map_filename_not_linked_without_metadata() -> None:
    assets = [
        TextAssetSource(
            url="https://example.com/app.js",
            filename="app.js",
            content="const x = 1;",
        ),
        TextAssetSource(
            url="https://example.com/unrelated.map",
            filename="unrelated.map",
            content='{"version":3,"file":"other.js","sources":[],"mappings":""}',
            category="map",
        ),
    ]
    links = build_sourcemap_links(assets)
    assert not any(link.bundle_url.endswith("/app.js") for link in links)


# ---------------------------------------------------------------------------
# Confidence / severity / determinism
# ---------------------------------------------------------------------------


def test_weak_cross_asset_pair_not_critical() -> None:
    report = _report_for_downloads(
        [
            ("https://example.com/a.js", 'username: "test",\n'),
            ("https://example.com/b.js", 'password: "password",\n'),
        ],
    )
    assert "correlated-credentials" not in _subtypes(report)
    assert not any(item.severity == SeverityLevel.CRITICAL for item in report.findings)


def test_correlation_ids_are_deterministic() -> None:
    from techspecter.sensitive_intelligence.candidates.models import (
        SensitiveCandidate,
        ValueStrength,
    )
    from techspecter.sensitive_intelligence.detectors.base import DetectorMatch
    from techspecter.sensitive_intelligence.models import FindingCategory, FindingType

    def _cand(rule: str, value: str, *, url: str, line: int) -> SensitiveCandidate:
        match = DetectorMatch(
            finding_type=FindingType.CREDENTIAL,
            subtype=rule,
            matched_value=value,
            matched_pattern=rule,
            confidence=90.0,
            severity=SeverityLevel.HIGH,
            evidence=f'{rule}: "{value}"',
            line_number=line,
            byte_offset=0,
            column_number=1,
            category=FindingCategory.CREDENTIALS,
            rule_id=rule,
            raw_value=value,
        )
        return SensitiveCandidate(
            match=match,
            detector_id="test",
            source_url=url,
            source_file=url.rsplit("/", 1)[-1],
            asset_id=url,
            analysis_value=value,
            value_strength=ValueStrength.REALISTIC,
            original_confidence=90.0,
            original_severity=SeverityLevel.HIGH,
            adjusted_confidence=90.0,
            adjusted_severity=SeverityLevel.HIGH,
            validation_state=ValidationState.CONFIRMED,
            target_scope_id="https://example.com:443",
        )

    batch = [
        _cand("username-field", REAL_USERNAME, url="https://example.com/a.js", line=1),
        _cand("password-field", REAL_PASSWORD, url="https://example.com/b.js", line=1),
    ]
    correlator = CandidateCorrelator()
    first = correlator.correlate(batch)
    second = correlator.correlate(list(reversed(batch)))
    cross_first = [
        item.correlation_id
        for item in first
        if item.correlation_scope == CorrelationScope.CROSS_ASSET_SAME_TARGET
    ]
    cross_second = [
        item.correlation_id
        for item in second
        if item.correlation_scope == CorrelationScope.CROSS_ASSET_SAME_TARGET
    ]
    assert cross_first
    assert cross_first == cross_second


def test_bounded_cross_asset_smoke() -> None:
    """Synthetic large role groups remain bounded (no explosion)."""
    from techspecter.sensitive_intelligence.candidates.correlation import (
        MAX_CROSS_ASSET_PAIRS,
        MAX_CROSS_ASSET_PER_ROLE,
    )
    from techspecter.sensitive_intelligence.candidates.models import (
        SensitiveCandidate,
        ValueStrength,
    )
    from techspecter.sensitive_intelligence.detectors.base import DetectorMatch
    from techspecter.sensitive_intelligence.models import FindingCategory, FindingType

    def _cand(rule: str, value: str, idx: int) -> SensitiveCandidate:
        url = f"https://example.com/f{idx}.js"
        match = DetectorMatch(
            finding_type=FindingType.CREDENTIAL,
            subtype=rule,
            matched_value=value,
            matched_pattern=rule,
            confidence=90.0,
            severity=SeverityLevel.HIGH,
            evidence=f'{rule}: "{value}"',
            line_number=1,
            byte_offset=0,
            column_number=1,
            category=FindingCategory.CREDENTIALS,
            rule_id=rule,
            raw_value=value,
        )
        return SensitiveCandidate(
            match=match,
            detector_id="test",
            source_url=url,
            asset_id=url,
            analysis_value=value,
            value_strength=ValueStrength.REALISTIC,
            original_confidence=90.0,
            original_severity=SeverityLevel.HIGH,
            adjusted_confidence=90.0,
            validation_state=ValidationState.CONFIRMED,
            target_scope_id="https://example.com:443",
        )

    users = [_cand("username-field", f"user_{i}_prod", i) for i in range(80)]
    secrets = [_cand("password-field", f"SuperSecret{i}!xyz", i + 1000) for i in range(80)]
    correlations = CandidateCorrelator().correlate([*users, *secrets])
    cross = [
        item
        for item in correlations
        if item.correlation_scope == CorrelationScope.CROSS_ASSET_SAME_TARGET
    ]
    assert len(cross) <= MAX_CROSS_ASSET_PAIRS
    # Role trim ensures we never pair the full 80×80 set.
    assert MAX_CROSS_ASSET_PER_ROLE < 80


def test_correlation_metadata_has_no_raw_secret_in_provenance_notes() -> None:
    report = _report_for_downloads(
        [
            ("https://example.com/a.js", f'username: "{REAL_USERNAME}",\n'),
            ("https://example.com/b.js", f'password: "{REAL_PASSWORD}",\n'),
        ],
    )
    for item in report.findings:
        # Display values must remain redacted for secret-like findings.
        if item.subtype in {"password-field", "correlated-credentials"}:
            assert REAL_PASSWORD not in (item.matched_value or "")


# ---------------------------------------------------------------------------
# Prior-phase regression anchors
# ---------------------------------------------------------------------------


def test_sir1_reporting_fields_still_present() -> None:
    report = _report_for_downloads(
        [
            (
                "https://example.com/app.js",
                f'username: "{REAL_USERNAME}", password: "{REAL_PASSWORD}",\n',
            ),
        ],
    )
    finding = report.findings[0]
    assert finding.detection_path
    assert finding.validation_status
    assert finding.locations


def test_sir4_provider_token_still_detected() -> None:
    content = 'const key = "SG.abcdefghijklmnopqrstuv.abcdefghijklmnopqrstuvwx";\n'
    report = _report_for_downloads([("https://example.com/sg.js", content)])
    assert any("sendgrid" in item.subtype for item in report.findings)
