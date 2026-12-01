# Sensitive Intelligence Test Coverage Matrix

| Field | Value |
|---|---|
| Audit date | 2026-11-29 |
| Environment | Windows; Python 3.12.10 |
| Command | `pytest` on 11 sensitive-related modules |
| Result | **193 passed** in ~3.95s (exit 0) |

Related: [SENSITIVE_INTELLIGENCE_AUDIT.md](SENSITIVE_INTELLIGENCE_AUDIT.md) · [SENSITIVE_DETECTOR_INVENTORY.md](SENSITIVE_DETECTOR_INVENTORY.md)

---

## 1. Test Inventory by File

| File | Role | Approx. tests | Kind |
|---|---|---|---|
| `tests/test_sensitive_intelligence.py` | Rule-engine detectors + tracker + engine basics (SI-R8 migrated) | ~10 | Unit / light integration |
| `tests/test_sensitive_legacy_cleanup.py` | SI-R8 production path isolation / removed legacy modules | ~7 | Unit / structural |
| `tests/test_sensitive_rc1_integration.py` | SI RC1 integrated E2E synthetic corpus | ~31 | Integration / regression |
| `tests/test_sensitive_rule_engine.py` | Catalog validators, rules, JS intel, categories | 10 | Unit |
| `tests/test_sensitive_candidate_validation.py` | Candidate spine confirmation boundary | 9 | Unit / regression |
| `tests/test_sensitive_context_value_analysis.py` | Placeholders, runtime, context kinds | ~45 (parametrized) | Unit / regression |
| `tests/test_sensitive_correlation_policies.py` | Five correlation types + policies + severity | 10 | Unit / regression |
| `tests/test_sensitive_correlation_expansion.py` | SI-R5 cross-asset / object / source-map correlation | ~25 | Unit / regression |
| `tests/test_sensitive_dataflow_light.py` | SI-R6 experimental dataflow-light (flag, alias, concat) | ~33 | Unit / regression |
| `tests/test_sensitive_performance.py` | SI-R7 scan dedupe, bounds, metrics, benchmark smoke | ~13 | Unit / smoke |
| `tests/test_sensitive_final_regression.py` | FP/TP corpus, correlation matrix, provenance, NODE_ENV | ~68 (parametrized) | Regression |
| `tests/test_generic_sensitive_evidence_contracts.py` | Metadata vs value contracts | 20 | Contract / regression |
| `tests/test_sensitive_extractor.py` | Artifact extractor secrets/build/debug | 2 | Unit (parallel path) |
| `tests/test_sensitive_analyzers.py` | Artifact sensitive analyzers | 15 | Unit (parallel path) |
| `tests/test_sensitive_analysis_integration.py` | Analysis pipeline sensitive sections | 3 | Integration (parallel path) |
| `tests/test_sensitive_cli.py` | `sensitive` CLI | 2 | Integration |
| `tests/sensitive_fixtures.py` | Fixtures for artifact analyzers | — | Fixture |

**Total collected for this audit set: 193.**

Also related (not in the 193 count above, but SI-adjacent): fingerprint CLI display tests may filter sensitive findings (`test_fingerprint_cli*.py`) — verify separately when changing CLI filtering.

---

## 2. Coverage by Capability Group

### Detectors / rules

| Capability | Covered? | Key tests |
|---|---|---|
| AWS / JWT / PEM / GitHub validators | Yes | `test_validators_*`, TP corpus, contracts |
| Secrets catalog rules | Partial–strong | Rule engine + final TP |
| Credentials field + URI rules | Yes | Rule engine, correlation, contracts |
| Sensitive configuration | Yes | Rule engine, `internal-hostname`, NODE_ENV noise |
| Developer artifacts | Partial | Rule engine detects comments; limited FP corpus for comment volume |
| Entropy detector | Indirect | Via high-entropy / generic paths in validation suites |
| Contact detectors | Yes | Candidate-only + reporting exclusion |
| Legacy Secret/Credential/Comment | **Removed (SI-R8)**; coverage migrated to rule-engine | `test_sensitive_intelligence.py` + `test_sensitive_legacy_cleanup.py` |

### Candidate validation / context / value / evidence

| Capability | Covered? | Key tests |
|---|---|---|
| Placeholder rejection | Strong | Context analysis + final FP corpus |
| Runtime / self / form rejection | Strong | Same |
| Documentation / fixture rejection | Strong | Same |
| Realistic / structured confirmation | Strong | Candidate validation + contracts |
| Metadata-as-value rejection | Strong | `test_generic_sensitive_evidence_contracts.py` |
| Positive/negative evidence application | Strong | Context/value/correlation suites |

### Correlation

| Type | Covered? | Key tests |
|---|---|---|
| USERNAME_PASSWORD_PAIR | Yes | `test_strong_username_password_correlation_confirms`, final matrix |
| CLIENT_ID_SECRET_PAIR | Yes | Correlation policies + matrix |
| AWS_ACCESS_KEY_SECRET_PAIR | Yes | Same |
| TOKEN_AUTHORIZATION_PAIR | Yes | Same |
| DATABASE_CREDENTIAL_SET | Yes | Same |
| Cross-asset correlation | **SI-R5 covered** | `test_cross_asset_*` / target-scope isolation in `test_sensitive_correlation_expansion.py` |
| Source-map original ↔ bundle correlation | **Partial SI-R5** | Explicit link + duplicate location merge / provenance; no external map fetch |

### Severity / confidence / quality gates

| Capability | Covered? | Key tests |
|---|---|---|
| Weak pairs not CRITICAL | Yes | `test_severity_calibration_no_critical_for_weak_pairs`, matrix |
| Policy family differences | Yes | `test_detector_policies_differ_by_family` |
| Confidence level mapping | Yes | `test_confidence_level_mapping` |

### Deduplication / reporting / provenance

| Capability | Covered? | Key tests |
|---|---|---|
| Tracker dedupe | Yes | Candidate validation + final regression |
| Provenance chain | Yes | `test_confirmed_finding_keeps_full_provenance_chain` |
| Contact exclusion from export/CLI | Yes | Final reporting test |
| JSON roundtrip counts | Yes | `test_json_report_roundtrip_preserves_counts` |
| Export field completeness (description/evidence enums) | **Weak / missing** | No test asserting positive/negative evidence in exports |

### JavaScript-specific

| Capability | Covered? | Key tests |
|---|---|---|
| `__NEXT_DATA__` extraction | Yes | `test_javascript_intel_extracts_next_data` |
| `process.env` / env config | Partial | Final regression env assignments |
| Minified bundle behavior | **Weak** | Real-world local `_validation_p5` only (untracked) |
| Source-map content scanning | Indirect | MAP category collected; limited dedicated tests |
| Template literals / concatenation | **Missing** | Recommend future scenarios |
| Module exports / CommonJS secrets | **Missing** | Recommend future scenarios |

### Parallel artifact path

| Capability | Covered? | Key tests |
|---|---|---|
| Extractor / analyzers / pipeline / CLI | Yes | extractor, analyzers, integration, sensitive CLI |
| Equivalence with SI engine | **Missing** | No cross-path consistency tests |

---

## 3. False-Positive Regression Mapping

| Issue class | Fixed in tests? | Representative tests |
|---|---|---|
| Empty / null / undefined assignments | Yes | Final FP corpus |
| Placeholder / instructional tokens | Yes | Placeholders + FP corpus |
| Runtime / env / getter references | Yes | Runtime tests + FP corpus |
| Form / HTML password attributes | Yes | Same |
| Documentation / mock / fixture prefixes | Yes | Same |
| Contact/UUID noise as secrets | Yes | FP corpus + reporting |
| Framework NODE_ENV string noise | Yes | `test_framework_node_env_noise_is_not_environment_config` |
| Metadata / redaction labels as values | Yes | Evidence contracts |
| Weak correlated pairs escalating to CRITICAL | Yes | Correlation matrix + severity tests |

**Remaining risk:** novel placeholders, non-English instructional text, minified keys without recognizable names, public hostnames matching `internal-hostname` heuristics (observed as confirmed medium findings in local `_validation_p5` for `time_ir` / `hafezsecure` — classification correctness is **context-dependent**, not proven wrong).

---

## 4. Missing Regression Scenarios (Recommended)

| ID | Scenario | Why |
|---|---|---|
| M1 | Secret in template literal `` `sk_live_${x}` `` vs static | **SI-R3 covered** — `test_m1_*` in `test_sensitive_context_intelligence.py` |
| M2 | Concatenated string secret `"sk_" + "live_..."` | **SI-R4 + SI-R6** — incomplete joins rejected (`test_m2_*`, `test_m2_incomplete_concat_still_not_confirmed_with_flag`); complete known-shape literal concat via SI-R4 |
| M3 | Unicode / `\uXXXX` escaped secret | Decoding gap |
| M4 | Secret only in source-map original content with bundle duplicate | **Partial SI-R5** — provenance links + tracker merge when both collected |
| M5 | Cross-file username + password (adjacent assets) | **SI-R5 covered** — same exact target scope only (`test_cross_asset_username_password_same_target`) |
| M6 | Custom API key prefix unknown to catalog | **Partial SI-R4** — documented prefixes added; unknown custom prefixes still rely on entropy/`generic-api-key` |
| M7 | Intermediate variable assignment `const x = "secret"; password = x` | **SI-R6 covered (flag on)** — `test_m7_intermediate_variable_alias_when_enabled` / local alias suite in `test_sensitive_dataflow_light.py` |
| M8 | SI engine vs SecretPatternAnalyzer disagreement on same content | Dual-path consistency |
| M9 | Large minified single-line file (performance + line numbers) | **SI-R3 covered** — `test_m9_large_minified_single_line_preserves_line_provenance` |
| M10 | Basic Auth / internal endpoint triage correctness vs severity | Real-world classification |

---

## 5. Execution Record

Historical baseline (pre SI-R1…R8 expansion):

```
Date: 2026-11-29 23:52:48 -05:00
Python: 3.12.10
Command: python -m pytest tests/test_sensitive_*.py tests/test_generic_sensitive_evidence_contracts.py -q --tb=no
Result: 193 passed, 1 warning (pytest cache permission), ~3.95s
Exit code: 0
```

SI-R8 verification: re-run focused SI suites and full `pytest` on
`feature/sensitive-intelligence-si-r8`; record fresh counts in the phase report.
Do not reuse stale counts without re-running.
