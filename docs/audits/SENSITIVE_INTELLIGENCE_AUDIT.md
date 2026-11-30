# TechSpecter JavaScript Sensitive Intelligence Engine — Technical Audit

| Field | Value |
|---|---|
| Project | TechSpecter |
| Repository | https://github.com/Amirbarkhordari/TechSpecter |
| Audit date | 2026-11-29 |
| Branch | `main` |
| HEAD | `e1c422a` (*docs: add comprehensive living TechSpecter documentation*) |
| Known release | `1.0.0-rc1` (`techspecter/_version.py`); Git tags present: `v0.2.0`, `v0.4.0`, `v0.7.0`, `pre-universal-detection` (**no** `v1.0.0-rc1` tag) |
| Working tree (at audit) | Clean for tracked files; untracked local validation artifacts `_validation_p4/`, `_validation_p5/` |
| Python | 3.12.10 (system); repo `.venv` pointer broken to missing path |
| Audit type | Implementation-driven; **no application/test/config changes** |
| Companion docs | [Detector inventory](SENSITIVE_DETECTOR_INVENTORY.md) · [Test coverage](SENSITIVE_TEST_COVERAGE.md) · [Roadmap](SENSITIVE_INTELLIGENCE_ROADMAP.md) |

**Authority:** Source under `techspecter/` supersedes README/topic docs. This audit distinguishes **verified facts**, **reproduced local observations**, **historical issues**, **potential risks**, and **proposed improvements**.

---

## Table of Contents

1. [Repository and Scope](#1-repository-and-scope)
2. [Module and Execution Map](#2-module-and-execution-map)
3. [End-to-End Lifecycle](#3-end-to-end-lifecycle)
4. [Detector Inventory Summary](#4-detector-inventory-summary)
5. [Sensitive Data Taxonomy](#5-sensitive-data-taxonomy)
6. [Candidate Validation Architecture](#6-candidate-validation-architecture)
7. [Context Intelligence](#7-context-intelligence)
8. [Value Intelligence](#8-value-intelligence)
9. [Positive and Negative Evidence](#9-positive-and-negative-evidence)
10. [Correlation Intelligence](#10-correlation-intelligence)
11. [False Positives](#11-false-positives)
12. [False Negatives / Coverage Gaps](#12-false-negatives--coverage-gaps)
13. [JavaScript-Specific Behavior](#13-javascript-specific-behavior)
14. [Confidence and Severity](#14-confidence-and-severity)
15. [Deduplication and Finding Lifecycle](#15-deduplication-and-finding-lifecycle)
16. [Reporting and Provenance](#16-reporting-and-provenance)
17. [Performance](#17-performance)
18. [Testing](#18-testing)
19. [Real-World Local Outputs](#19-real-world-local-outputs)
20. [Architectural Weaknesses](#20-architectural-weaknesses)
21. [Diagrams](#21-diagrams)
22. [Unverified Areas](#22-unverified-areas)

---

## 1. Repository and Scope

### 1.1 Configuration (verified)

- Package: `techspecter` / hatchling / `requires-python >=3.11`
- SI runtime deps: same core stack (typer, httpx, pydantic, orjson, …) — no dedicated SI-only dependency
- Tests: pytest + pytest-asyncio; SI suite does not require network

### 1.2 Audit scope

**In scope:** JavaScript (and other textual) sensitive intelligence via:

- `techspecter/sensitive_intelligence/**`
- Discovery intake that feeds SI (`crawler/discovery.py`, `asset_discovery`, `javascript` content)
- Reporting mapping for SI
- Parallel artifact secret analyzers (documented as separate path)
- Relevant tests and local untracked validation JSON (observation only)

**Out of scope for this audit:** Implementing fixes; live network rescans; modifying detectors.

---

## 2. Module and Execution Map

### 2.1 Primary SI package

| Module | Responsibility |
|---|---|
| `engine.py` → `SensitiveIntelligenceEngine` | Orchestration |
| `sources.py` → `collect_text_assets` | Textual asset intake |
| `javascript_intel.py` → `extract_javascript_config_snippets` | Regex/JSON config extraction |
| `registry.py` → `DetectorRegistry` | Detector registration |
| `detectors/*` | Raw match producers |
| `rules/*` | Catalog + `RuleEngine` |
| `candidates/*` | Validation spine |
| `tracker.py` → `FindingTracker` | Dedupe + records |
| `models.py` | Finding/report models |
| `report.py`, `cli_display.py`, `cli_render.py` | Rendering/export |
| `correlator.py` | **Legacy** helper (not engine path) |

### 2.2 Upstream dependency chain (verified)

```
DiscoveryPipeline.run (crawler/discovery.py)
  ├── download HTML/JS, asset inventory, metadata
  └── if collect_sensitive_intelligence:
        SensitiveIntelligenceEngine().build(DiscoveryResult)
```

Default: `DiscoveryPipelineConfig.collect_sensitive_intelligence = True`.

### 2.3 Parallel path (verified, separate)

`AnalysisService` / artifact analyzers (`SecretPatternAnalyzer`, `ApiKeyAnalyzer`, `SensitiveArtifactExtractor`) scan artifacts **without** `SensitiveCandidateValidator`. CLI commands `artifacts` / `sensitive` use this path; `sensitive-intelligence` / discovery-integrated fingerprint path use the SI engine.

---

## 3. End-to-End Lifecycle

### 3.1 Stage table

| # | Stage | Implementation | Input → Output | Notes |
|---|---|---|---|---|
| 1 | JS asset discovery | `DiscoveryPipeline`, `JavaScriptPipeline`, `AssetDiscoveryPipeline` | URL → downloads/index/inventory | Passive only |
| 2 | Fetch / content | `AsyncHttpClient`, asset collector | URL → text bodies | Failures recorded; SI only sees available content |
| 3 | Normalization | Limited | `normalized_content` optional via JS index | No dedicated SI decoder for `\u` escapes |
| 4 | Source maps | Collected as `AssetCategory.MAP` when downloaded | map text → scanned as text | No original↔bundle correlation in SI |
| 5 | JS content prep | `collect_text_assets` + `extract_javascript_config_snippets` | DiscoveryResult → contents | Snippets may duplicate scan work |
| 6 | Detector execution | `registry.all()` × `detect(content)` | content → `DetectorMatch` | All 12 detectors per content blob |
| 7 | Raw matches | `DetectorMatch` | evidence ±30 chars | Not findings |
| 8 | Candidate build | `build_candidate` | match → `SensitiveCandidate` | analysis_value / credential_name |
| 9 | Context analysis | `ContextAnalyzer.analyze` | snippet heuristics | Regex, not AST |
| 10 | Value analysis | `ValueAnalyzer.analyze` | value strength / evidence | Entropy supporting only |
| 11–12 | Evidence | enums on candidate | positives/negatives lists | Additive lists; hard rejects |
| 13 | Validation / policy | `SensitiveCandidateValidator` | state + confidence | Content contract + policies |
| 14 | Quality gate | `SensitiveMatchQualityGate.evaluate` | confirm/reject/candidate_only | Final gate |
| 15 | Correlation | `CandidateCorrelator` | batch → correlations + synthetic pairs | Same asset, ≤8 lines |
| 16 | Severity calibration | `calibrate_candidate` | adjusted severity/confidence | After gate |
| 17–19 | Tracker / dedupe | `FindingTracker.add_confirmed_candidate` | confirmed → `SensitiveFindingRecord` | Content hash key |
| 20–21 | Normalize / report | `build_report_sensitive_intelligence`, CLI renderers | report models / console | Some fields dropped |

**Architectural gap:** No separate “plugin execution” stage inside SI — plugins are analysis-framework concerns. No AST stage.

### 3.2 Sequence diagram

```mermaid
sequenceDiagram
    participant DP as DiscoveryPipeline
    participant Eng as SensitiveIntelligenceEngine
    participant Src as collect_text_assets
    participant JS as extract_javascript_config_snippets
    participant Reg as DetectorRegistry
    participant Val as SensitiveCandidateValidator
    participant Ctx as ContextAnalyzer
    participant VA as ValueAnalyzer
    participant QG as SensitiveMatchQualityGate
    participant Cor as CandidateCorrelator
    participant Cal as calibrate_candidate
    participant FT as FindingTracker
    participant Rep as build_report_sensitive_intelligence

    DP->>Eng: build(DiscoveryResult)
    Eng->>Src: collect_text_assets(discovery)
    loop each TextAssetSource
        Eng->>JS: extract_javascript_config_snippets(content)
        loop content + snippets
            loop each detector
                Reg->>Val: validate_match(DetectorMatch, source)
                Val->>Ctx: analyze(candidate)
                Val->>VA: analyze(candidate)
                Val->>QG: evaluate(candidate)
            end
            Eng->>Cor: correlate(batch) / apply_correlations
            Eng->>Cal: calibrate_candidate(...)
            Eng->>FT: add_confirmed_candidate(...)
        end
    end
    Eng->>Rep: SensitiveIntelligenceReport → export mapping
```

---

## 4. Detector Inventory Summary

See full tables in [SENSITIVE_DETECTOR_INVENTORY.md](SENSITIVE_DETECTOR_INVENTORY.md).

| Kind | Count (verified) |
|---|---|
| Default-executed detectors | 12 |
| Catalog `DetectionRule`s | 53 |
| Legacy detectors present, not registered | 3 |
| Correlation types | 5 |
| Parallel artifact secret analyzers | Separate path (not SI registry) |

---

## 5. Sensitive Data Taxonomy

Legend: **Implemented** = catalog rule or detector produces matches that can become findings after spine. **Partial** = candidate_only or weak policy. **Not implemented** = no verified rule/detector.

### A. Secrets and API credentials

| Item | Status | Responsible | Evidence / validation | Severity policy | Tests |
|---|---|---|---|---|---|
| Cloud API keys (AWS, GCP, Azure, Stripe, Slack, …) | Implemented | secrets-rule-engine rules | Provider validators where wired; provider-structured policy | Often CRITICAL/HIGH | Rule + TP corpus |
| GitHub/GitLab tokens | Implemented | rules + validators | Format validators | CRITICAL | Contracts |
| JWT / bearer / basic-auth / session | Implemented | rules | JWT payload validator for jwt-token | HIGH/MEDIUM | TP + contracts |
| Generic API keys | Implemented | `generic-api-key` + entropy | REALISTIC minimum for generic-token | Ceiling HIGH | Context/value |
| PEM / SSH private keys | Implemented | rules + `validate_pem` | Structured | CRITICAL | Contracts |
| Webhook secrets (generic) | Partial | generic patterns / entropy | Heuristic | Variable | Limited dedicated |
| Custom unknown prefixes | **Not implemented** | — | — | — | Missing M6 |

### B. Authentication / authorization

| Item | Status | Notes |
|---|---|---|
| Username/password pairs | Implemented | Field rules + `USERNAME_PASSWORD_PAIR` |
| Client id/secret | Implemented | Field rules + correlation |
| OAuth-looking fields | Partial | client-id/secret; not full OAuth flow analysis |
| Session secrets | Implemented | `session-token` rule |
| Auth headers | Partial | bearer / basic-auth / token-authorization correlation |

### C. Cloud and infrastructure

| Item | Status | Notes |
|---|---|---|
| AWS key pairs | Implemented | Rules + AWS correlation |
| DB URIs | Implemented | mongo/postgres/mysql/redis rules |
| Internal IP / hostname | Implemented | sensitive-config rules; **FP risk** on public names |
| Private endpoints | Partial | endpoint rules heuristic |

### D. Application configuration

| Item | Status | Notes |
|---|---|---|
| Environment config | Implemented | `environment-config` + JS intel `process.env` scan |
| Debug/staging/backup endpoints | Implemented | config rules |
| Feature flags | Implemented | low severity |
| Third-party / monitoring config | Partial | via generic URL/config; not dedicated SI detectors |

### E. Developer / build artifacts

| Item | Status | Notes |
|---|---|---|
| TODO/FIXME/HACK comments | Implemented | developer-artifacts rules |
| Console debug / stack traces | Implemented | rules |
| Source maps as scan targets | Implemented as text assets | Content scanned; originals not reconstructed |
| Build metadata | Parallel path stronger | Artifact analyzers; SI comments only |

---

## 6. Candidate Validation Architecture

### 6.1 Contracts

| Type | Role |
|---|---|
| `DetectorMatch` | Raw evidence only (`detectors/base.py`) |
| `SensitiveCandidate` | Confirmation boundary (`candidates/models.py`) |
| `SensitiveFindingRecord` | Deduped confirmed finding (`models.py`) |
| `ValidationState` | pending / confirmed / candidate_only / rejected |

### 6.2 Answers to audit questions

1. **Match → candidate:** `build_candidate` copies attribution, resolves `analysis_value` / `credential_name`.
2. **Preserved:** finding_type, subtype, patterns, evidence snippet, line/offset, rule metadata, source URL/file/asset_id, confidences.
3. **Context extracted:** Regex on evidence+raw+analysis_value; kinds in `ContextKind`.
4. **Value normalization:** Placeholder normalization; analysis_value prefers raw/assigned literal; redacted labels excluded.
5. **Placeholders:** `placeholders.py` exact set + instructional prefixes/suffixes + masks.
6. **Metadata vs values:** `content_contract.py` — metadata tokens cannot be secrets; redaction markers stripped.
7. **Negatives:** Accumulated lists; hard-reject set in validator; policy disqualifiers; quality gate reject signals.
8. **Strong negative vs weak positive:** Hard negatives generally reject; provider-structured can survive some soft negatives but not empty/form/html/self/template blockers (`policy_blocks_confirmation`, quality gate).
9. **Ambiguous cases:** `CANDIDATE_ONLY` (contacts, generic IPs, pending_unresolved).
10. **Conflicting detectors:** Possible; tracker key is type+subtype+content hash — different subtypes can both confirm.
11. **Bypass:** `FindingTracker.add_match` (legacy); artifact analyzers; not default engine path.
12. **Consistent contract:** Strong within SI spine; **inconsistent** with artifact path and legacy detectors.

---

## 7. Context Intelligence

### Verified capabilities

Uses **regular expressions and string heuristics** on detector evidence snippets (±30 characters from `BaseSensitiveDetector`), plus joined raw/analysis values.

Considers (heuristically): assignment-like patterns, empty assignments, HTML password attributes, documentation markers, test/fixture name signals, config object markers, runtime/form/self/template helpers (`runtime.py`).

### Not verified / not present

- JavaScript AST / parser for SI context (**verified absent**)
- Tokenization beyond regex
- Full surrounding statement windows
- Source-map original symbol binding
- Cross-statement dataflow

`javascript_intel.py` uses regex object capture + `json.loads` flatten + `process.env.NAME` regex — **not AST**.

**Context lost:** Minified code where key and value exceed snippet distance; nested objects outside non-greedy `.*?` captures; comments vs code distinction beyond markers.

**Test examples:** `test_context_kinds_for_static_runtime_placeholder_and_form`, runtime rejection parametrization in `test_sensitive_context_value_analysis.py`.

---

## 8. Value Intelligence

### Verified checks

- Empty / null-like literals
- Placeholder / example sets
- Weak generics (`_is_weak_generic`)
- Runtime / form / template / self-reference
- Provider format (JWT/PEM/AWS/GitHub validators + prefix list)
- Realistic shape heuristics
- Shannon entropy ≥ 4.0 and length ≥ 16 as **supporting** `HIGH_ENTROPY` positive (not sole proof)
- Pair analysis for correlated subtypes via `pair_values`

### Generic vs type-specific

Provider-structured rules prefer format validators. Generic password/token policies require `ValueStrength.REALISTIC` minimum. Entropy alone does not confirm without passing gate positives.

**FP risk:** Realistic-looking random strings with secret-like keys. **FN risk:** Short but real secrets; unfamiliar formats; encoded values not decoded.

---

## 9. Positive and Negative Evidence

### Positives (enum)

`STATIC_LITERAL`, `STATIC_ASSIGNMENT`, `REALISTIC_SECRET_SHAPE`, `HIGH_ENTROPY`, `PROVIDER_SPECIFIC_FORMAT`, `CREDENTIAL_PAIR`, `CORRELATION`, `CONFIGURATION_ASSIGNMENT`, `STRUCTURED_SECRET`.

### Negatives (enum)

`EMPTY_VALUE`, `PLACEHOLDER_VALUE`, `EXAMPLE_VALUE`, `WEAK_GENERIC_VALUE`, `RUNTIME_REFERENCE`, `FORM_REFERENCE`, `FORM_FIELD`, `DOCUMENTATION_CONTEXT`, `TEST_FIXTURE`, `GENERATED_TEMPLATE`, `HTML_ATTRIBUTE`, `SELF_REFERENCE`, `CONTACT_ONLY`, `METADATA_AS_VALUE`, `MISSING_SOURCE_VALUE`, `CREDENTIAL_NAME_AS_VALUE`.

### Evaluation style (verified)

- **Rule-based lists**, not numeric weighted scoring model
- Validator subtracts confidence: −25 per hard reject negative, −10 soft, +5 per positive
- Policies add discrete adjustments; correlations add `confidence_contribution`
- Quality gate uses set intersection with structured positives / reject signals
- Evidence can be duplicated in lists if multiple analyzers add the same enum (set used at decision points)

**Not exported** to `ReportSensitiveFinding` — internal only (**reporting gap**).

---

## 10. Correlation Intelligence

### Implemented types (all five historical types present)

| Type | Conditions (summary) | Severity/confidence |
|---|---|---|
| `USERNAME_PASSWORD_PAIR` | username/db-user + password nearby ≤8 lines | High base conf; calibrate |
| `CLIENT_ID_SECRET_PAIR` | client-id + client-secret nearby | Similar |
| `AWS_ACCESS_KEY_SECRET_PAIR` | aws-access-key + aws-secret-key; provider override | Higher base |
| `TOKEN_AUTHORIZATION_PAIR` | token-like + bearer/jwt/basic; requires value overlap | |
| `DATABASE_CREDENTIAL_SET` | DB URI alone or host+user+password nearby | |

**Scope:** Same `(asset_id or source_url)` only — **not** cross-asset, **not** source-map linked, **not** AST object-graph.

Weak/placeholder/runtime pairs do not escalate to CRITICAL (`test_negative_evidence_blocks_correlation_override`, correlation matrix).

No other `CorrelationType` enum members exist.

---

## 11. False Positives

| Issue | Origin | Stage | Mitigation | Status | Proof |
|---|---|---|---|---|---|
| Placeholder credentials | Field/generic rules | Value/placeholders | Exact/instructional sets | **Fixed** (tested) | FP corpus |
| Redaction/metadata as value | Detectors | Content contract | Reject metadata tokens | **Fixed** | Contracts tests |
| Runtime / form / HTML | Assignments | Context/runtime | Negatives + hard reject | **Fixed** | Context + FP corpus |
| Docs / fixtures / mocks | Comments/names | Context markers | Negatives | **Fixed** | FP corpus |
| Contact/UUID as secrets | Contact detectors | Policy candidate_only | Not confirmed; CLI filters | **Fixed** | Reporting tests |
| NODE_ENV framework noise | environment-config | Rules + regression | Specific corpus | **Fixed** | Final regression |
| Weak pair CRITICAL | Correlator | Severity calibrate | Caps | **Fixed** | Severity tests |
| Internal hostname/IP on live sites | Config rules | Confirmation | Ceiling MEDIUM; coarse heuristics | **Remaining risk** | Local `_validation_p5` confirms findings — not proven incorrect without site context |

**Historical vs current:** Hardening commits `ee149ce`→`e6c102b`/`4b3afcd` encoded in tests; do not treat pre-hardening FPs as current without failing tests.

---

## 12. False Negatives / Coverage Gaps

| Scenario | Stage | Supported? | Impact | Nature |
|---|---|---|---|---|
| Unfamiliar API key prefixes | Rules | No | High coverage gap | **Potential** |
| Secrets without secret-like keys | Rules/entropy | Partial (entropy) | Medium | Potential |
| Nested objects outside JS intel capture | JS intel / detectors | Partial | Medium | Potential |
| Split / concatenated secrets | Detectors | No | Medium | Potential |
| Minified single-line density | Context window | Partial | Medium | Potential |
| Template literals / `${}` | Context | Often negative | FN if real dynamic construction | Potential |
| Encoded `\u` / base64 wrappers | Normalization | Partial (base64 heuristic) | Medium | Potential |
| Intermediate variables | Dataflow | No | High for some apps | Potential |
| Source-map-only secrets | Intake | Map text scanned if downloaded; originals not rebuilt | Medium | Potential |
| Cross-file credential pairs | Correlation | No | Medium | Potential |

None of the above are claimed as **confirmed production FNs** without a failing assertion; they are **verified architectural gaps**.

---

## 13. JavaScript-Specific Behavior

| Characteristic | Support |
|---|---|
| External JS assets | Yes — downloads / inventory / index |
| Inline scripts | Yes — `inline://script/{index}` |
| Multiple scripts | Yes — per-asset loop |
| Bundled / minified | Scanned as text; context weak |
| Source maps | Text scanned if present; no remapping correlation |
| Nested config objects | Partial via `javascript_intel` |
| Object destructuring | Not structurally understood |
| Template literals | Heuristic template negative |
| Escaped / unicode | Not systematically decoded |
| Concatenated strings | Not joined |
| Dynamic assignments | Runtime negative often |
| ESM / CommonJS | No module-aware analysis |
| Framework bootstrap (`__NEXT_DATA__`, etc.) | Regex extraction yes |
| Webpack outputs | Generic text scan only |

---

## 14. Confidence and Severity

| Aspect | Behavior |
|---|---|
| Types | `float` 0–100; `ConfidenceLevel` bands via `BaseSensitiveDetector.confidence_level` |
| Initial | Rule/detector assigned |
| Adjustments | Negatives/positives counts; policy `confidence_adjustment`; correlation contributions |
| Severity | Starts from match; calibrate escalates/clamps via policy floor/ceiling and value strength |
| Independence | Severity ≠ confidence; both adjusted but separate fields |
| Inconsistency risk | Same string matched by two rules/subtypes can differ; entropy vs catalog confidence differs |

**Verified:** Weak values cannot remain CRITICAL after calibration paths tested. Provider formats can be HIGH+.

**Risk:** Config `internal-*` confirms at MEDIUM with relatively high confidence (e.g. 90–95 in local outputs) — severity reflects category sensitivity more than exploit proof.

---

## 15. Deduplication and Finding Lifecycle

| Concept | Implementation |
|---|---|
| Candidate id | UUID per candidate |
| Finding id | UUID per first insert |
| Dedupe key | `finding_type|subtype|sha256(secret)[:32]` (`finding_content_key`) |
| Merge | Append locations; `occurrence_count++`; confidence `min(100, max+2)` |
| Non-confirmed | Ignored by tracker |
| Legacy key | `type|subtype|matched_value` in `add_match` |

**Duplicate causes still possible:** Different subtypes for same secret; SI vs artifact path; snippet vs full content double detection before tracker (same subtype merges). URL representation differences merge if secret hash matches.

**Not deduped:** Same secret different `finding_type`/`subtype`; cross-engine duplicates.

---

## 16. Reporting and Provenance

### Present on `SensitiveFindingRecord`

finding_id, type, category, subtype, severity, confidence, confidence_level, matched_value (often redacted), matched_pattern, detector_name, rule_id/name, description, recommendation, evidence snippet, locations (file/url/path/asset/line/column/offset), source_files, relative_paths, occurrence_count, detected_at.

### Present on export `ReportSensitiveFinding`

Subset: drops **description**, **recommendation**, **rule_id/rule_name**, **category**, validation state, positive/negative evidence, correlation ids.

### Redaction

`finding_display_value` / `redact_secret_for_display` for secret-like categories; plaintext allowed for config/developer/contact categories (≤120 chars).

### Leak risks (potential)

- Evidence snippets may contain nearby secret material
- Debug logs may include subtypes/paths
- Config/developer plaintext values in reports
- Untracked validation JSON may contain findings (operator-controlled)

---

## 17. Performance

**Verified structural characteristics (no invented benchmarks):**

- Complexity roughly **O(assets × (1 + snippets) × detectors × content_length)** for regex scans
- Additional JS intel regex passes per asset
- Correlation roughly **O(n²)** within each content batch’s candidate list
- No SI-specific cache; detectors re-scan overlapping snippet content
- Large bundles amplify line-number quality issues (single long line)

Existing project performance tooling targets analysis pipeline generally, not SI-specific benchmarks. **Recommendation:** future smoke fixtures for multi-MB minified JS (roadmap SI-R7).

---

## 18. Testing

Full matrix: [SENSITIVE_TEST_COVERAGE.md](SENSITIVE_TEST_COVERAGE.md).

**Executed 2026-11-29:** 193 passed on SI-related modules (Python 3.12.10).

Strengths: FP corpus, contracts, correlation matrix, provenance. Gaps: cross-path consistency, minified/dataflow/source-map scenarios, export field completeness.

---

## 19. Real-World Local Outputs

**Source:** Untracked `_validation_p5/*.json` (not in git). **Not** a live rescan.

| Target file | Findings | Notes (redacted) |
|---|---|---|
| `arvancloud.json` | 0 | Empty confirmed set |
| `challenginno.json` | 0 | Empty |
| `hafezsecure.json` | 1 | `sensitive_config` / `internal-ip` / medium / conf 95 / detector `sensitive-config-rule-engine` |
| `time_ir.json` | 1 | `internal-hostname` / medium / conf 90 / occurrence_count 3 across chunk filenames |

`_validation_p4` JSON files showed 0 findings in the same summary shape (schema/run differences possible).

**Interpretation:** After hardening, these captures show sparse confirmations dominated by infrastructure heuristics — consistent with FP-reduction success for secrets, and residual config-classification risk. **Do not treat as complete production quality proof.**

---

## 20. Architectural Weaknesses

| ID | Priority | Description | Evidence | Impact | Recommended direction | Tests needed | Complexity |
|---|---|---|---|---|---|---|---|
| SI-W1 | Critical | Dual detection paths (SI spine vs artifact analyzers) can disagree; artifact path bypasses validation | Inventory §5; analysis analyzers | Incorrect or unvalidated “secret” findings in analysis reports | SI-R1 dual-path labeling or shared spine | Cross-path tests | Medium |
| SI-W2 | Critical | Export omits explanation fields; evidence enums lost | `report.py` `_map_finding` vs `SensitiveFindingRecord` | Operators lack validation rationale; triage errors | SI-R1 export enrichment | Export contract tests | Low–Medium |
| SI-W3 | High | Context limited to ±30 char snippets; no AST/dataflow | `base.py`, `context.py` | FN/FP in minified JS | SI-R3 | M1/M2/M9 | High |
| SI-W4 | High | Config hostname/IP heuristics over-confirm risk | `_validation_p5`; `internal-*` rules | Noisy medium findings | SI-R2 | Public vs private corpora | Medium |
| SI-W5 | High | Correlation same-asset only | `correlation.py` `_nearby` | Missed multi-file creds | SI-R5 | Cross-asset fixtures | High |
| SI-W6 | Medium | Legacy detectors/correlator/add_match remain | files + tests | Confusion; accidental bypass | SI-R8 | Migrate tests | Low–Medium |
| SI-W7 | Medium | Catalog gaps for custom/encoded secrets | taxonomy | Coverage holes | SI-R4 | Per-rule TP/FP | Medium |
| SI-W8 | Medium | JS intel non-greedy JSON extraction fragile | `javascript_intel.py` | Missed bootstrap secrets | SI-R3 | Large `__NEXT_DATA__` | Medium |
| SI-W9 | Medium | Dedup by subtype allows parallel findings for one secret | `finding_content_key` | Report noise | Consider canonical subtype merge | Dedupe tests | Medium |
| SI-W10 | Low | Full multi-detector rescan performance | `engine.py` loop | Scalability | SI-R7 | Timing smoke | Medium–High |
| SI-W11 | Low | Legacy unit tests exercise non-production detectors | `test_sensitive_intelligence.py` | False confidence | SI-R8 | Retarget tests | Low |

---

## 21. Diagrams

### 21.1 Detector / plugin execution (SI engine)

```mermaid
flowchart TB
    content[Asset content + JS snippets] --> d1[secrets-rule-engine]
    content --> d2[credentials-rule-engine]
    content --> d3[sensitive-config-rule-engine]
    content --> d4[developer-artifacts-rule-engine]
    content --> d5[EntropySecretDetector]
    content --> d6[Email/Phone/Username/Url/Domain/Ip/Uuid detectors]
    d1 --> DM[DetectorMatch]
    d2 --> DM
    d3 --> DM
    d4 --> DM
    d5 --> DM
    d6 --> DM
```

### 21.2 Candidate validation flow

```mermaid
flowchart TB
    DM[DetectorMatch] --> BC[build_candidate]
    BC --> CTX[ContextAnalyzer.analyze]
    CTX --> VAL[ValueAnalyzer.analyze]
    VAL --> CC[_enforce_content_contract]
    CC --> POL[_apply_policy]
    POL --> QG[SensitiveMatchQualityGate.evaluate]
    QG --> ST{ValidationState}
    ST -->|confirmed| FT[FindingTracker]
    ST -->|rejected / candidate_only| DROP[Not reported as finding]
```

### 21.3 Evidence evaluation flow

```mermaid
flowchart LR
    CTX[Context heuristics] --> POS[PositiveEvidence list]
    CTX --> NEG[NegativeEvidence list]
    VAL[Value heuristics] --> POS
    VAL --> NEG
    CC[Content contract] --> NEG
    POL[Policy / hard reject] --> STATE[ValidationState]
    POS --> QG[Quality gate]
    NEG --> QG
    QG --> STATE
```

### 21.4 Correlation flow

```mermaid
flowchart TB
    batch[Validated candidates in one content scan] --> buck[Bucket by asset_id/source_url]
    buck --> rules[Pair rules: user/pass, client, AWS, token, DB]
    rules --> near{_nearby max 8 lines}
    near -->|eligible| conf[SensitiveCorrelation CONFIRMED]
    near -->|weak/blocked| skip[No escalation]
    conf --> apply[apply_correlations: boost + synthetic pair candidate]
```

### 21.5 Finding lifecycle and reporting

```mermaid
flowchart TB
    conf[Confirmed SensitiveCandidate] --> disp[finding_display_value]
    disp --> key[finding_content_key]
    key --> FT{FindingTracker}
    FT -->|new| REC[SensitiveFindingRecord]
    FT -->|existing| MERGE[Merge locations / occurrence]
    REC --> CLI[cli_render / cli_display]
    REC --> MAP[build_report_sensitive_intelligence]
    MAP --> EXP[JSON/HTML/SARIF/CSV exporters]
```

---

## 22. Unverified Areas

- Live re-validation of public sites (not performed this audit)
- Whether `_validation_p5` was generated with exact HEAD `e1c422a` tooling
- macOS SI behavior
- Production log redaction across all logging handlers
- Full line-by-line review of all 53 regex patterns for ReDoS (structural risk noted, not measured)
- Equivalence rate between SI engine and artifact `SecretPatternAnalyzer` on shared corpora

---

## Document Control

This audit is a blueprint for the next SI improvement cycle. Implementation work must follow `.cursor/rules/techspecter-documentation.mdc` and update `docs/PROJECT_DOCUMENTATION.md` when code changes land.
