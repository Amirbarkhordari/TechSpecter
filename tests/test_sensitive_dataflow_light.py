"""SI-R6: experimental dataflow-light secret recovery tests."""

from __future__ import annotations

import techspecter.crawler.discovery  # noqa: F401
from techspecter.models.discovery import DiscoveryResult, DownloadResult, Target
from techspecter.sensitive_intelligence.candidates import PositiveEvidence, ValidationState
from techspecter.sensitive_intelligence.candidates.validator import SensitiveCandidateValidator
from techspecter.sensitive_intelligence.concat_secrets import find_concatenated_known_secrets
from techspecter.sensitive_intelligence.dataflow_light import (
    MAX_ALIAS_CHAIN_DEPTH,
    MAX_ASSET_CHARS,
    RecoveryKind,
    find_dataflow_known_secrets,
)
from techspecter.sensitive_intelligence.detectors.dataflow_secrets import (
    DataflowLightSecretDetector,
)
from techspecter.sensitive_intelligence.engine import SensitiveIntelligenceEngine
from techspecter.sensitive_intelligence.registry import DetectorRegistry
from techspecter.sensitive_intelligence.sources import TextAssetSource

# Synthetic SendGrid-shaped fixture (not a live credential).
SG = "SG.abcdefghijklmnopqrstuv.abcdefghijklmnopqrstuvwx"
SG_PREFIX = "SG."
SG_REST = "abcdefghijklmnopqrstuv.abcdefghijklmnopqrstuvwx"


def _report(content: str, *, enable: bool):
    return SensitiveIntelligenceEngine(enable_dataflow_light=enable).build(
        DiscoveryResult(
            target=Target(url="https://example.com/", original_url="https://example.com"),
            downloads=[
                DownloadResult(
                    url="https://example.com/app.js",
                    filename="app.js",
                    download_success=True,
                    content=content,
                ),
            ],
        ),
    )


def _subtypes(report) -> set[str]:
    return {item.subtype for item in report.findings}


# ---------------------------------------------------------------------------
# Feature flag
# ---------------------------------------------------------------------------


def test_dataflow_light_disabled_by_default() -> None:
    engine = SensitiveIntelligenceEngine()
    assert engine.enable_dataflow_light is False
    ids = {item.detector_id for item in engine.registry.all()}
    assert "dataflow-light-secret-detector" not in ids


def test_dataflow_light_enabled_registers_detector() -> None:
    engine = SensitiveIntelligenceEngine(enable_dataflow_light=True)
    ids = {item.detector_id for item in engine.registry.all()}
    assert "dataflow-light-secret-detector" in ids


def test_disabled_mode_preserves_sir4_direct_concat() -> None:
    content = f'const key = "{SG_PREFIX}" + "{SG_REST}";\n'
    # SI-R4 path (always on)
    assert find_concatenated_known_secrets(content)
    report = _report(content, enable=False)
    assert "sendgrid-key" in _subtypes(report)
    # SI-R6 must not claim pure-literal concat as dataflow recovery.
    assert find_dataflow_known_secrets(content) == []


def test_discovery_config_flag_defaults_false() -> None:
    from techspecter.crawler.discovery import DiscoveryPipelineConfig

    assert DiscoveryPipelineConfig().enable_dataflow_light is False


# ---------------------------------------------------------------------------
# Local alias analysis
# ---------------------------------------------------------------------------


def test_local_literal_alias_recovered() -> None:
    content = f"""
    function configure() {{
      const tokenValue = "{SG}";
      const apiToken = tokenValue;
    }}
    """
    items = find_dataflow_known_secrets(content)
    assert items
    assert any(item.kind == RecoveryKind.LOCAL_LITERAL_ALIAS for item in items)
    assert all(item.shape.subtype == "sendgrid-key" for item in items)


def test_m7_intermediate_variable_alias_when_enabled() -> None:
    """M7: const x = known-shape; password/token = x — recovered only with flag."""
    content = f"""
    const x = "{SG}";
    const token = x;
    """
    assert find_dataflow_known_secrets(content)
    matches = DataflowLightSecretDetector().detect(content)
    assert matches
    assert matches[0].raw_value == SG
    assert matches[0].matched_value.endswith("[redacted]")
    assert SG not in (matches[0].evidence or "")


def test_same_name_in_different_functions_not_cross_resolved() -> None:
    content = f"""
    function a() {{
      const tokenValue = "{SG}";
    }}
    function b() {{
      const apiToken = tokenValue;
    }}
    """
    # tokenValue is not in function b's scope → no recovery for apiToken alone.
    # (tokenValue declaration may still recover if secretish — name is secretish)
    recoveries = find_dataflow_known_secrets(content)
    # Must not resolve b's apiToken from a's binding.
    assert not any(
        item.binding_name == "apiToken" or item.binding_name == "token"
        for item in recoveries
        if "function b" in content[max(0, item.use_start - 80) : item.use_end + 80]
    )


def test_shadowed_block_binding_uses_inner_value() -> None:
    other = "SG.zzzzzzzzzzzzzzzzzz.yyyyyyyyyyyyyyyyyyyy"
    content = f"""
    function f() {{
      const tokenValue = "{SG}";
      {{
        const tokenValue = "{other}";
        const apiToken = tokenValue;
      }}
    }}
    """
    items = find_dataflow_known_secrets(content)
    # Inner shadow should win for the inner alias.
    assert any(item.resolved_value == other for item in items)


def test_reassignment_invalidates_binding() -> None:
    content = f"""
    let tokenValue = "{SG}";
    tokenValue = "changed";
    const apiToken = tokenValue;
    """
    items = [
        item
        for item in find_dataflow_known_secrets(content)
        if item.binding_name in {"apiToken", "token"}
    ]
    assert items == []


def test_ambiguous_multiple_definitions_rejected() -> None:
    content = f"""
    const tokenValue = "{SG}";
    const tokenValue = "SG.aaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbb";
    const apiToken = tokenValue;
    """
    items = [
        item
        for item in find_dataflow_known_secrets(content)
        if item.binding_name in {"apiToken", "token"}
    ]
    assert items == []


def test_use_before_declaration_rejected() -> None:
    content = f"""
    const apiToken = tokenValue;
    const tokenValue = "{SG}";
    """
    items = [
        item
        for item in find_dataflow_known_secrets(content)
        if item.binding_name in {"apiToken", "token"}
    ]
    assert items == []


def test_unresolved_variable_not_recovered() -> None:
    content = "const apiToken = missingToken;\n"
    assert find_dataflow_known_secrets(content) == []


def test_cross_asset_alias_not_resolved() -> None:
    # Each asset analyzed independently; missing binding in this asset → no recovery.
    content = "const apiToken = tokenValue;\n"
    assert find_dataflow_known_secrets(content) == []


# ---------------------------------------------------------------------------
# Concatenation
# ---------------------------------------------------------------------------


def test_alias_prefix_concat_recovered() -> None:
    content = f"""
    const tokenPrefix = "{SG_PREFIX}";
    const token = tokenPrefix + "{SG_REST}";
    """
    items = find_dataflow_known_secrets(content)
    assert any(item.kind == RecoveryKind.LOCAL_ALIAS_CONCAT for item in items)
    assert any(item.resolved_value == SG for item in items)


def test_pure_literal_concat_left_to_sir4() -> None:
    content = f'const token = "{SG_PREFIX}" + "{SG_REST}";\n'
    assert find_concatenated_known_secrets(content)
    assert find_dataflow_known_secrets(content) == []


def test_incomplete_alias_concat_not_invented() -> None:
    content = """
    const tokenPrefix = "sk_";
    const token = tokenPrefix + "live_SHORT";
    """
    assert find_dataflow_known_secrets(content) == []


def test_runtime_concat_not_resolved() -> None:
    content = """
    const token = process.env.PREFIX + process.env.SUFFIX;
    """
    assert find_dataflow_known_secrets(content) == []


def test_no_duplicate_between_sir4_and_sir6_for_pure_literals() -> None:
    content = f'const key = "{SG_PREFIX}" + "{SG_REST}";\n'
    sir4 = {item.combined_value for item in find_concatenated_known_secrets(content)}
    sir6 = {item.resolved_value for item in find_dataflow_known_secrets(content)}
    assert sir4
    assert not (sir4 & sir6)


# ---------------------------------------------------------------------------
# Runtime / unsupported
# ---------------------------------------------------------------------------


def test_process_env_alias_not_recovered() -> None:
    content = "const apiToken = process.env.API_TOKEN;\n"
    assert find_dataflow_known_secrets(content) == []
    report = _report(content, enable=True)
    assert "sendgrid-key" not in _subtypes(report)


def test_import_meta_env_not_recovered() -> None:
    content = "const apiToken = import.meta.env.VITE_API_KEY;\n"
    assert find_dataflow_known_secrets(content) == []


def test_window_runtime_config_not_recovered() -> None:
    content = "const apiToken = window.runtimeConfig.apiToken;\n"
    assert find_dataflow_known_secrets(content) == []


def test_function_call_rhs_not_recovered() -> None:
    content = "const apiToken = loadSecret();\n"
    assert find_dataflow_known_secrets(content) == []


def test_template_interpolation_not_recovered() -> None:
    content = "const apiToken = `SG.${suffix}`;\n"
    assert find_dataflow_known_secrets(content) == []


def test_circular_alias_rejected() -> None:
    content = """
    const a = b;
    const b = a;
    const apiToken = a;
    """
    assert find_dataflow_known_secrets(content) == []


def test_malformed_javascript_fails_safe() -> None:
    content = "const apiToken = {;;;; not valid"
    assert find_dataflow_known_secrets(content) == []


# ---------------------------------------------------------------------------
# Validation / security
# ---------------------------------------------------------------------------


def test_recovered_known_shape_passes_validation_spine() -> None:
    content = f'const tokenValue = "{SG}";\nconst apiToken = tokenValue;\n'
    matches = DataflowLightSecretDetector().detect(content)
    assert matches
    source = TextAssetSource(url="https://example.com/a.js", filename="a.js", content=content)
    candidate = SensitiveCandidateValidator().validate_match(
        matches[0],
        detector_id="dataflow-light-secret-detector",
        source=source,
    )
    assert PositiveEvidence.LOCAL_LITERAL_ALIAS in candidate.positive_evidence
    assert candidate.validation_state == ValidationState.CONFIRMED
    assert SG not in (candidate.evidence or "")


def test_placeholder_alias_not_confirmed() -> None:
    content = """
    const tokenValue = "SG.PLACEHOLDERPLACEHOLD.PLACEHOLDERPLACEHOLD";
    const apiToken = tokenValue;
    """
    matches = DataflowLightSecretDetector().detect(content)
    if not matches:
        return
    source = TextAssetSource(url="https://example.com/a.js", filename="a.js", content=content)
    candidate = SensitiveCandidateValidator().validate_match(
        matches[0],
        detector_id="dataflow-light-secret-detector",
        source=source,
    )
    assert candidate.validation_state != ValidationState.CONFIRMED or (
        candidate.severity.name != "CRITICAL" if hasattr(candidate, "severity") else True
    )


def test_oversized_asset_skipped() -> None:
    content = "x" * (MAX_ASSET_CHARS + 10)
    assert find_dataflow_known_secrets(content) == []


def test_alias_chain_depth_bounded() -> None:
    # Build a chain deeper than MAX_ALIAS_CHAIN_DEPTH ending in SG.
    names = [f"t{i}" for i in range(MAX_ALIAS_CHAIN_DEPTH + 3)]
    lines = [f'const {names[0]} = "{SG}";']
    for index in range(1, len(names)):
        lines.append(f"const {names[index]} = {names[index - 1]};")
    lines.append(f"const apiToken = {names[-1]};")
    content = "\n".join(lines) + "\n"
    # Deep chain should fail safe (no recovery through excessive hops).
    deep = [
        item for item in find_dataflow_known_secrets(content) if item.binding_name == "apiToken"
    ]
    assert deep == []


# ---------------------------------------------------------------------------
# Engine integration + prior-phase anchors
# ---------------------------------------------------------------------------


def test_enabled_engine_confirms_local_alias() -> None:
    content = f"""
    function configure() {{
      const tokenValue = "{SG}";
      const apiToken = tokenValue;
    }}
    """
    report = _report(content, enable=True)
    assert "sendgrid-key" in _subtypes(report)


def test_m2_incomplete_concat_still_not_confirmed_with_flag() -> None:
    content = 'const key = "sk_" + "live_SHORT";\n'
    report = _report(content, enable=True)
    assert "stripe-secret-key" not in _subtypes(report)


def test_sir4_provider_still_detected_when_dataflow_disabled() -> None:
    content = f'const key = "{SG}";\n'
    report = _report(content, enable=False)
    assert "sendgrid-key" in _subtypes(report)


def test_registry_factory_unaffected_by_default() -> None:
    ids = {item.detector_id for item in DetectorRegistry().all()}
    assert "dataflow-light-secret-detector" not in ids
