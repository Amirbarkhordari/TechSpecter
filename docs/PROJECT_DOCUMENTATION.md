# TechSpecter — Comprehensive Project Documentation

## Document Metadata

| Field | Value |
|---|---|
| Project name | TechSpecter |
| Repository | https://github.com/Amirbarkhordari/TechSpecter |
| Document purpose | Canonical engineering reference for architecture, engines, history, testing, CLI, and operational behavior |
| Last updated | 2026-12-01 |
| Documentation version | 1.2.1 |
| Current project status | **v1.0.0-rc1** (release candidate); Sensitive Intelligence SI-R1…SI-R8 integrated on `release/sensitive-intelligence-rc1` (verify with `git rev-parse HEAD`) |
| Source of truth | This document is the living engineering source of truth. Topic docs under `docs/` remain useful deep-dives. `README.md` remains the public-facing introduction. Implementation in `techspecter/` always supersedes outdated prose. Deep subsystem audits live under `docs/audits/` and are referenced below — they do not replace this document. |

---

## Table of Contents

1. [Project Identity and Overview](#1-project-identity-and-overview)
2. [Repository Audit Summary](#2-repository-audit-summary)
3. [Complete Architecture](#3-complete-architecture)
4. [Detection and Analysis Workflows](#4-detection-and-analysis-workflows)
5. [Historical Development and Phase Tracking](#5-historical-development-and-phase-tracking)
6. [Technical Decisions and Architectural Principles](#6-technical-decisions-and-architectural-principles)
7. [False Positives, Accuracy, and Quality Assurance](#7-false-positives-accuracy-and-quality-assurance)
8. [Testing and Quality Standards](#8-testing-and-quality-standards)
9. [Installation, Usage, and CLI Reference](#9-installation-usage-and-cli-reference)
10. [Repository Structure](#10-repository-structure)
11. [Security, Privacy, and Operational Considerations](#11-security-privacy-and-operational-considerations)
12. [Current Project Status and Roadmap](#12-current-project-status-and-roadmap)
13. [Related Documentation Index](#13-related-documentation-index)
14. [Verification Notes](#14-verification-notes)

---

## 1. Project Identity and Overview

### 1.1 What TechSpecter Is

**TechSpecter** is an open-source **Web Technology Fingerprinting and JavaScript Security Intelligence Framework**. It performs **passive** analysis of publicly reachable web resources: HTML, JavaScript bundles, CSS, manifests, source maps, HTTP metadata, and related assets.

Package metadata (`pyproject.toml`) describes it as:

> PassivePassive web application analysis framework for technology fingerprinting, HTTP observation, metadata intelligence, and structured reporting.**

Current version string: `1.0.0rc1` (`techspecter/_version.py`), displayed as `1.0.0-rc1`.

### 1.2 Problems It Addresses

Modern web applications expose technology stacks, third-party packages, build tooling, and sensitive-looking material through client-side assets. Manual DevTools inspection does not scale. TechSpecter automates reconnaissance-grade observation and organizes results into attributed, exportable intelligence.

### 1.3 Primary Objectives

| Objective | Implementation reality |
|---|---|
| Discover public web assets | `asset_discovery/` + `crawler/` + `javascript/` pipelines |
| Identify technologies with evidence | Internal fingerprint + evidence-driven candidate engines |
| Attribute versions safely | `versioning/` with independent confidence axes |
| Surface sensitive exposure indicators | `sensitive_intelligence/` candidate validation spine |
| Produce structured reports | `reporting/` exporters + Rich CLI rendering |
| Remain passive | HTTP GET of linked public resources only |

### 1.4 Intended Users

- Security engineers performing external attack-surface review and exposure triage
- Developers checking stack visibility and pre-release exposure
- Researchers needing reproducible, evidence-backed web profiling

### 1.5 Core Capabilities (Verified)

| Capability | Status | Primary modules |
|---|---|---|
| JavaScript / resource discovery | Implemented | `crawler/`, `javascript/`, `downloader/`, `parser/` |
| Asset inventory | Implemented | `asset_discovery/` |
| Technology fingerprinting (catalog signatures) | Implemented | `fingerprinting/`, `fingerprints/` (**66** JSON signatures) |
| Evidence-driven technology candidates | Implemented | `fingerprinting/detection/candidates/` |
| Open package / evidence-native identities | Implemented | candidate generator + mappings |
| External providers (optional) | Implemented | `providers/` — Wappalyzer, Retire.js |
| Version attribution & resolution | Implemented | `versioning/` |
| Technology intelligence reporting | Implemented | `technology_intelligence/` |
| Sensitive / secret intelligence | Implemented | `sensitive_intelligence/` |
| HTTP / metadata / artifact analysis | Implemented | `analysis/` |
| Plugin SDK | Implemented | `plugins/` |
| Multi-format reporting | Implemented | `reporting/` — JSON, Markdown, HTML, CSV, SARIF |
| Standalone `inventory` CLI | **Partial** | Function exists in `cli.py` but is **not registered** with `@app.command` |

### 1.6 Technical Philosophy

- **Passive observation only** — no exploitation, probing, or authenticated testing
- **Evidence before confirmation** — candidates are not findings; unvalidated matches are not output as confirmed technologies or secrets
- **Generic mechanisms over one-off fixes** — ownership, validation, correlation, and quality gates are reusable
- **Independent confidence axes** — technology ≠ version ≠ ownership confidence
- **Provenance preserved** — source URL/file/asset IDs travel with evidence and findings
- **Deterministic, testable behavior** — regression suites encode real-world hardening decisions

### 1.7 Architectural Principles (Summary)

See [Section 6](#6-technical-decisions-and-architectural-principles). In short: Clean Architecture boundaries between discovery, evidence collection, candidate generation, validation, engines, providers, and reporting; dependency injection at pipeline construction sites; strong typing via Pydantic/`StrEnum`/dataclasses; SOLID-oriented single-responsibility modules.

### 1.8 Intended Use Cases

- Passive fingerprint** of a public URL for stack and sensitive exposure overview
- **discover** for JavaScript resource inventory
- **analyze / metadata / artifacts / sensitive** for focused analyzer suites
- **benchmark** against optional Wappalyzer results
- CI-oriented export (`--format json|sarif|...`) for triage pipelines

### 1.9 Internal Engine vs External Providers

| Role | Component | Notes |
|---|---|---|
| **Primary detection architecture** | TechSpecter internal engine | `TechSpecterProvider`, `FingerprintEngine`, evidence collectors, `CandidateDetectionPipeline`, `MatchQualityGate`, technology/version/sensitive engines |
| **Secondary compatibility providers** | Wappalyzer, Retire.js | Optional; require external CLI tools; normalized via `ProviderNormalizer` / `ProviderMerger`; failures are health-reported without aborting the scan |

Wappalyzer is **not** the TechSpecter detection engine. It is an optional external provider used for comparison and supplemental matches when available.

### 1.10 Capability Relationship

```mermaid
flowchart LR
    A[Asset Discovery] --> B[Evidence Collection]
    B --> C[Technology Identification]
    C --> D[Version Attribution]
    A --> E[Sensitive Intelligence]
    C --> F[Technology Intelligence]
    D --> F
    E --> G[Reporting]
    F --> G
    A --> G
```

Asset discovery feeds both technology and sensitive analysis. Technology identification consumes structured evidence. Version attribution is technology-scoped and independent of detection confidence. Sensitive intelligence analyzes downloaded text only. Reporting normalizes all sections for CLI and exporters.

---

## 2. Repository Audit Summary

Audit performed against local clone of `https://github.com/Amirbarkhordari/TechSpecter` on **2026-11-29**.

| Item | Finding |
|---|---|
| Branch | `main` (tracks `origin/main`) |
| HEAD | `e132961` — *fix: use match provenance to resolve equal-strength version conflicts* |
| Tags present | `v0.2.0`, `v0.4.0`, `v0.7.0`, `pre-universal-detection` |
| Missing tag | `v1.0.0-rc1` (version string exists; Git tag / GitHub Release not present) |
| Python package modules | ~555 `.py` files under `techspecter/` |
| Test modules | 136 files under `tests/` |
| License | MIT (`LICENSE`); no `NOTICE` file |
| CI | `.github/workflows/ci.yml`, `codeql.yml`, `dependency-review.yml`, `sbom.yml` |
| Existing docs | 26 topic markdown files under `docs/` (not replaced by this document) |

---

## 3. Complete Architecture

### 3.A Asset Discovery and Inventory

**Package:** `techspecter/asset_discovery/`

| Component | Path | Responsibility |
|---|---|---|
| `AssetDiscoveryPipeline` | `pipeline.py` | End-to-end discover → download → inventory |
| `AssetDiscoveryEngine` | `discovery.py` | Collect references from HTML/JS/metadata/headers |
| `AssetCollector` | `collector.py` | Concurrent download with status tracking; skips non-text media |
| `AssetInventoryBuilder` | `inventory.py` | Deduplicate and build `AssetInventory` |
| `AssetClassifier` | `classifier.py` | Category inference |
| Sources | `sources/css.py`, `sources/manifest.py` | Recursive CSS/manifest reference extraction |

**Models** (`models.py`):

- `AssetCategory` — javascript, css, json, map, manifest, worker, service_worker, wasm, font, xml, text, image, unknown
- `AssetDownloadStatus` — downloaded, skipped, failed, timeout, forbidden, rate_limited, not_attempted
- `AssetDiscoverySource` — html, css, javascript, manifest, http_header, well_known, service_worker, robots, sitemap, source_map, import_map
- `AssetRecord`, `AssetInventory`, `AssetReference`, summaries

**Discovery behavior:**

1. Parse HTML and linked resources from the discovery pipeline context.
2. Normalize URLs; record `original_url` vs resolved `url`.
3. Classify by extension / content-type / context.
4. Deduplicate via inventory keys (`inventory_key`).
5. Download textual assets (binary/media skipped for technology evidence).
6. Store SHA-256, size, HTTP status, relationships, and optional `text_bodies`.
7. Recursively expand CSS/manifest references up to `max_recursive_rounds` (default 3).
8. Individual download failures are recorded; the pipeline continues (`test_asset_download_resilience.py`).

**Source maps:** discovered as `AssetCategory.MAP` / `AssetDiscoverySource.SOURCE_MAP`; also analyzed by fingerprinting JS intelligence and metadata analyzers.

**Downstream connection:** `DiscoveryPipeline` attaches `asset_inventory` to `DiscoveryResult`. Fingerprinting/evidence collectors and `SensitiveIntelligenceEngine` consume downloaded text via discovery + inventory.

**CLI note:** `inventory_command` in `cli.py` implements inventory UX but lacks `@app.command("inventory")` — **not currently exposed**. Asset inventory is still produced during `fingerprint` / discovery when `collect_asset_inventory=True` (default).

### 3.B Technology Intelligence Engine

Technology detection spans several cooperating layers:

#### Evidence layer

| Type | Module |
|---|---|
| `Evidence`, `EvidenceCollection`, `EvidenceType`, `EvidenceSource` | `fingerprinting/evidence/models.py` |
| Collectors / analyzers | `fingerprinting/analyzers/` — JS, CSS, HTML, package, bundle, network |
| `EvidencePipeline` | `fingerprinting/pipeline/evidence_pipeline.py` |
| Compatibility collection | `fingerprinting/compatibility.py` → `FingerprintCompatibilityLayer` |

Supported evidence types include HTTP headers/metadata, HTML elements/markers, script references/content, filenames, source maps, bundle markers, package markers/references, runtime patterns, CSS markers, import/export, AST extraction, banners, manifests, and version candidates.

#### Candidate detection spine

| Class | Module | Role |
|---|---|---|
| `EvidenceIndexer` / `EvidenceIndex` | `detection/candidates/indexer.py` | Index evidence for generation |
| `CandidateGenerator` | `detection/candidates/generator.py` | Produce `TechnologyCandidate`s from structured evidence |
| `TechnologyCandidate` | `detection/candidates/models.py` | Intermediate discovery result |
| `CandidateValidator` | `detection/candidates/validator.py` | Confirm or reject candidates |
| `CandidateDetectionPipeline` | `detection/candidates/pipeline.py` | Index → generate → validate → merge |
| `TechnologyMerger` | `detection/merger.py` | Merge confirmed matches |

**Lifecycle distinction:**

1. **Evidence collection** — technology-agnostic observations (`technology` often `None`).
2. **Candidate generation** — hypothesize identities (`catalog`, `package:<name>`, `runtime:<name>`, `bundle:<name>`, `css:<name>`, `html:<name>`, `http:<product>`).
3. **Candidate validation** — require strong structured evidence; reject noise.
4. **Final identification** — confirmed `TechnologyMatch` after merger + quality gate.

Generic `STRING_LITERAL` evidence alone never creates or confirms technologies.

#### Signature / fingerprint path

| Class | Module |
|---|---|
| `FingerprintEngine` | `fingerprinting/engine.py` |
| `SignatureLoader` / JSON DB | `fingerprinting/loader.py`, `fingerprints/*.json` |
| Matchers | `fingerprinting/matchers/` |
| `EvidenceDetectionPipeline` | `fingerprinting/detection/pipeline.py` |
| Scoring / correlation / FP reduction | `detection/scoring.py`, `correlation.py`, `filters.py` |
| `MatchQualityGate` | `fingerprinting/match_quality.py` |

**66** bundled technology signatures (excluding `schema.json`).

#### Technology intelligence packaging

| Class | Module |
|---|---|
| `TechnologyIntelligenceEngine` | `technology_intelligence/engine.py` |
| `EvidenceCorrelationEngine` | `technology_intelligence/correlation.py` |
| `EvidenceTracker`, `AssetAttributor` | `tracker.py`, `attribution.py` |
| Report models | `technology_intelligence/models.py`, `report.py` |

#### Orchestration

`UnifiedDetectionService` (`providers/service.py`):

1. Run `DiscoveryPipeline`
2. Collect evidence via compatibility layer
3. Run provider manager (`techspecter`, optional `wappalyzer`, `retirejs`)
4. Run evidence-based detection + candidate detection
5. Merge with quality gate (`merge_detection_results`)
6. Attach technology intelligence

False-positive prevention: `CandidateValidator`, `MatchQualityGate`, `FalsePositiveReducer`, package-identity hardening, open-discovery ambiguity rules, and regression tests (see Section 7).

### 3.C Version Attribution Engine

**Package:** `techspecter/versioning/` (+ fingerprinting version helpers)

| Component | Path | Role |
|---|---|---|
| `VersionEvidence`, `ExtractedVersion`, enums | `versioning/models.py` | Core data contracts |
| `VersionOwnershipAssessment` / ownership classifiers | `versioning/ownership.py` | Technology-scoped ownership |
| `confirm_or_keep_candidate`, confidence axes | `versioning/attribution.py` | Confirmation helpers |
| Confidence helpers | `versioning/confidence.py` | Evidence quality scoring |
| `resolve_primary_version` / `PrimaryVersionResolution` | `versioning/resolution.py` | Primary/alternate/conflict resolution |
| Adapters | `versioning/adapters.py` | Unify detection paths |
| `VersionDetectionEngine` | `versioning/engine.py` | JS extractor orchestration |
| Extractors | `versioning/extractors/` | React, Vue, Angular, Next.js, jQuery, Webpack, Vite, etc. |
| `VersionCandidate` / collector | `fingerprinting/detection/version/candidates.py` | Detection-path candidates |
| `VersionResolutionEngine` | `fingerprinting/detection/version_resolver.py` | Fingerprinting-path resolver |

**`VersionEvidenceType` values:** banner, runtime_constant, metadata, package_identifier, package_manifest, framework_object, build_metadata, source_map, asset_filename, technology_marker, reference, generic_literal, unknown.

**Ownership classes:** owned, associated, incidental, unknown.

**Conflict classes:** no_conflict, weak_alternate, strong_conflict, ambiguous, weak_only.

**Three independent confidence axes:**

| Axis | Meaning |
|---|---|
| Technology detection confidence | Strength that the technology is present |
| Version confidence | Strength of the version observation |
| Ownership confidence | Strength that the version belongs to that technology |

**Resolution rules (implemented):**

- Primary version chosen by ownership + evidence quality + corroboration — **not** numeric newest
- Alternate versions retained when attributable
- Equal-strength conflicts can use **match provenance** tie-breaking (`e132961`)
- Weak/reference evidence may remain candidate-only
- Shared assets do **not** imply shared version ownership
- Invalid versions rejected (`is_valid_version`)

### 3.D Sensitive Intelligence Engine

**Package:** `techspecter/sensitive_intelligence/`

#### Detectors (default registry)

`DetectorRegistry.default_detectors()` registers:

| Detector | ID / class | Finding type |
|---|---|---|
| Rule engine (secrets) | `secrets-rule-engine` (`RuleEngineDetector`) | SECRET |
| Rule engine (credentials) | `credentials-rule-engine` | CREDENTIAL |
| Rule engine (sensitive config) | `sensitive-config-rule-engine` | SENSITIVE_CONFIG |
| Rule engine (developer artifacts) | `developer-artifacts-rule-engine` | COMMENT |
| `EntropySecretDetector` | entropy-based secrets | SECRET |
| `EmailDetector` | contact | EMAIL |
| `PhoneDetector` | contact | PHONE |
| `UsernameDetector` | usernames | USERNAME |
| `UrlDetector` | URLs | URL |
| `DomainDetector` | domains | DOMAIN |
| `IpDetector` | IPs | IP |
| `UuidDetector` | UUIDs | UUID |

**SI-R8:** Legacy `SecretDetector` / `CredentialDetector` / `CommentDetector` modules and `correlator.py` were **removed**. Default scans use only `RuleEngineDetector` category adapters plus specialized detectors (`EncodedSecretDetector`, `ConcatSecretDetector`, `EntropySecretDetector`, contact/URL/IP/UUID detectors). Optional SI-R6 `DataflowLightSecretDetector` remains default-off. Deprecated `FindingTracker.add_match` is quarantined behind `allow_unvalidated_legacy=True` and is not used by the engine.

#### Candidate validation spine

| Module | Responsibility |
|---|---|
| `DetectorMatch` | Raw detector evidence only |
| `SensitiveCandidate` | Intermediate confirmation boundary |
| `builder.py` | Match → candidate |
| `context.py` (`ContextAnalyzer`) | Context classification |
| `value.py` (`ValueAnalyzer`) | Value strength classification |
| `placeholders.py` / `runtime.py` | Placeholder / runtime / form / template detection |
| `content_contract.py` | Metadata vs source-derived value separation |
| `policies.py` | Detector-specific confirmation policy |
| `correlation.py` (`CandidateCorrelator`) | Candidate-scoped correlation |
| `severity.py` | Confidence/severity calibration |
| `validator.py` (`SensitiveCandidateValidator`) | Validation orchestration |
| `quality_gate.py` (`SensitiveMatchQualityGate`) | Final confirm / reject / candidate_only |
| `FindingTracker` | Deduplicate confirmed findings → `SensitiveFindingRecord` |
| `SensitiveIntelligenceEngine` | Full orchestration |

**Validation states:** pending, confirmed, candidate_only, rejected.

**Correlation types (implemented in `CorrelationType`):**

| Enum | Value |
|---|---|
| `USERNAME_PASSWORD_PAIR` | `username_password_pair` |
| `CLIENT_ID_SECRET_PAIR` | `client_id_secret_pair` |
| `AWS_ACCESS_KEY_SECRET_PAIR` | `aws_access_key_secret_pair` |
| `TOKEN_AUTHORIZATION_PAIR` | `token_authorization_pair` |
| `DATABASE_CREDENTIAL_SET` | `database_credential_set` |

**False-positive / non-secret handling:** empty values, placeholders, examples, weak generics, runtime references, form fields, documentation, test fixtures, generated templates, HTML attributes, self-references, contact-only, **metadata-as-value**, missing source value, credential-name-as-value. Redaction markers and rule metadata are never treated as secret payloads (`content_contract.py`).

**Finding categories:** secrets, credentials, sensitive_configuration, developer_artifacts, contact_information, other.

**Important:** detections are **passive indicators for triage**, not proof of validity, exploitability, or unauthorized access.

### 3.E Provider Architecture

**Package:** `techspecter/providers/`

| Component | Role |
|---|---|
| `DetectionProvider` / `BaseDetectionProvider` | Provider contract |
| `TechSpecterProvider` | Primary internal provider |
| `WappalyzerProvider` + backends / compatibility layer | Optional external |
| `RetireJsProvider` + backends | Optional external |
| `ProviderManager` | Enablement, execution, health |
| `ExternalProviderPolicy` / `ExternalProviderRunner` / lifecycle | Resilience for externals |
| `ProviderNormalizer` | Normalize external output |
| `ProviderMerger` | Merge provider results |
| `ProviderConfidenceEngine` | Confidence breakdown |
| `ProviderOutputValidator` | Validate provider payloads |
| `ProviderVersionResolver` | Version metadata from providers |
| `UnifiedDetectionService` | Full multi-provider orchestration |

Provider IDs: `techspecter`, `wappalyzer`, `retirejs` (plus CLI alias `all`).

External provider failure → health status + skip; TechSpecter path continues.

### 3.F Reporting Architecture

**Package:** `techspecter/reporting/`

| Component | Role |
|---|---|
| `ReportEngine` | Build `Report` from detection/analysis |
| `ReportService` | Service façade |
| Exporters | `json`, `markdown`, `html`, `csv`, `sarif` |
| Models | `reporting/models.py` |

**Report sections / structures (implemented fields):**

| Conceptual section | Model |
|---|---|
| Asset Inventory | `ReportAssetInventory` / `ReportAssetEntry` |
| Technology Detection | `ReportTechnology`, `TechnologyGroup`, `ReportFinding` |
| Technology Evidence / Intelligence | `ReportTechnologyIntelligence`, `ReportTechnologyEvidence` |
| Sensitive Data / Secrets / Credentials | `ReportSensitiveIntelligence`, `ReportSensitiveFinding` (typed via finding_type/category) |

**Finding fields that exist** (sensitive export example): finding_id, finding_type, subtype, severity, confidence, confidence_level, matched_value, matched_pattern, detector_name, source_files, occurrence_count, evidence_count, line_numbers, byte_offsets, locations, evidence.

Technology fields include id, name, category, version, confidence, source_file, evidence, version_source, version_confidence, detection_reason, detected_by, detection_methods, etc.

CLI rendering also uses specialized modules (`sensitive_intelligence/cli_display.py`, `cli_render.py`, `asset_discovery/report.py`, `technology_intelligence/report.py`).

---

## 4. Detection and Analysis Workflows

### 4.1 Overall TechSpecter Execution Lifecycle

```mermaid
flowchart TB
    URL[Target URL] --> DP[DiscoveryPipeline.run]
    DP --> HTML[HtmlDownloader + parsers]
    HTML --> JSP[JavaScriptPipeline]
    JSP --> ADP[AssetDiscoveryPipeline]
    ADP --> INV[AssetInventory]
    DP --> SI[SensitiveIntelligenceEngine.build]
    INV --> SI
    URL --> UDS[UnifiedDetectionService.analyze_url]
    UDS --> DP
    UDS --> EV[EvidenceCollection]
    UDS --> PM[ProviderManager.run_all]
    UDS --> CDP[CandidateDetectionPipeline]
    UDS --> MER[merge_detection_results + MatchQualityGate]
    MER --> TI[TechnologyIntelligenceEngine]
    MER --> VER[Version attribution / resolution]
    TI --> REP[ReportEngine / CLI render]
    SI --> REP
    INV --> REP
```

### 4.2 Asset Discovery and Analysis

**Input:** base URL, HTML, HTTP client, optional JS index / metadata / Link header.

**Stages:** `AssetDiscoveryEngine.collect_references` → `populate_inventory` → `AssetCollector.enrich_inventory` → recursive expand → `AssetInventoryBuilder.build`.

**Output:** `AssetInventory` with records, summaries, download statuses, optional `text_bodies`.

**Error handling:** per-asset download status; pipeline does not abort on individual failures.

### 4.3 Technology Detection Pipeline

```mermaid
flowchart TB
    D[DiscoveryResult] --> C[FingerprintCompatibilityLayer.collect_evidence]
    C --> EC[EvidenceCollection]
    EC --> IDX[EvidenceIndexer.index]
    IDX --> GEN[CandidateGenerator.generate]
    GEN --> CAND[TechnologyCandidate list]
    CAND --> VAL[CandidateValidator.validate]
    VAL --> CONF[Confirmed TechnologyMatch]
    VAL --> REJ[Rejected candidates]
    CONF --> TM[TechnologyMerger.merge_matches]
    EC --> EDP[EvidenceDetectionPipeline / signature path]
    PM[Providers: TechSpecter / Wappalyzer / Retire.js] --> MER[merge_detection_results]
    TM --> MER
    EDP --> MER
    MER --> QG[MatchQualityGate]
    QG --> OUT[FingerprintAnalysisResult]
```

**Validation logic:** structured evidence requirements, identity hardening, multi-signal rules for ambiguous names, quality gate thresholds.

### 4.4 Version Attribution Pipeline

```mermaid
flowchart TB
    E[VersionEvidence / extractors] --> VC[VersionCandidate]
    VC --> OWN[classify_version_evidence_ownership]
    OWN --> STATE[confirm_or_keep_candidate]
    STATE --> GROUP[score_version_groups]
    GROUP --> RES[resolve_primary_version]
    RES --> PRIM[primary_version]
    RES --> ALT[alternate_versions]
    RES --> CC[conflict_class]
```

**Key API:** `techspecter.versioning.resolve_primary_version` (canonical). Adapters unify JS extractor and evidence paths (`adapters.py`).

### 4.5 Sensitive Intelligence Pipeline

```mermaid
flowchart TB
    DR[DiscoveryResult] --> TA[collect_text_assets]
    TA --> DET[DetectorRegistry detectors]
    DET --> DM[DetectorMatch]
    DM --> BLD[build_candidate]
    BLD --> CTX[ContextAnalyzer]
    CTX --> VALA[ValueAnalyzer]
    VALA --> POL[DetectorPolicy]
    POL --> SCV[SensitiveCandidateValidator]
    SCV --> COR[CandidateCorrelator]
    COR --> SEV[calibrate_candidate]
    SEV --> QG[SensitiveMatchQualityGate]
    QG --> FT[FindingTracker]
    FT --> RPT[SensitiveIntelligenceReport]
```

**Output:** `SensitiveFindingRecord` list + summary. Only `ValidationState.CONFIRMED` enters the tracker as findings.

### 4.6 Reporting Pipeline

```mermaid
flowchart TB
    FAR[FingerprintAnalysisResult / AnalysisResult] --> RE[ReportEngine]
    AI[AssetInventory] --> RE
    TI[TechnologyIntelligenceReport] --> RE
    SI[SensitiveIntelligenceReport] --> RE
    RE --> R[Report]
    R --> EXP[JsonExporter / MarkdownExporter / HtmlExporter / CsvExporter / SarifExporter]
    R --> CLI[Rich CLI renderers]
```

---

## 5. Historical Development and Phase Tracking

Statuses below are verified against current source + git history. Commit SHAs were confirmed present on `main`.

### 5.1 Early Foundation (bootstrap → v1.0.0-rc1)

| Phase (historical) | Focus | Representative commits | Current status |
|---|---|---|---|
| Bootstrap | Project structure, CLI | `455850d`, `4b91a98` | Complete |
| JS discovery | Discovery engine | `657478a`, `2fbc5a0` | Complete |
| Fingerprinting phases 1–4.5 | Evidence architecture, JS intelligence, explainable detection, signatures, quality | `17515ac` … `28e2e98` | Complete |
| Providers | Unified providers + stabilization | `73ab531`, `d2ec0c8`, `a7d4dc1` | Complete |
| Version Phase 6 | JS version detection engine | `9bb65ba`, `c853042` | Complete (later superseded by generic attribution work) |
| Asset / tech / sensitive Phase 7.x–8 | Inventory, tech intelligence, secrets | `c57e09b`, `7c71a33`, `7bf8b2b`, `fb1d2dd` | Complete |
| Production / release | Hardening, RC polish | `c0e49f0`, `3ce535a`, `e79f1f6` | Complete as RC |

ROADMAP.md marks phases 1–9 complete for the RC narrative. Post-RC hardening milestones below refined accuracy.

### 5.2 Technology Intelligence Hardening Milestones

| Commit | Title | Objective | Important modules | Tests | Status |
|---|---|---|---|---|---|
| `0805e46` | feat: add evidence-driven technology candidates | Candidate spine: index → generate → validate | `detection/candidates/*`, provider service | `test_evidence_candidates.py` | **Complete** |
| `b7ae222` | feat: enable open package technology discovery | Open-world `package:<name>` identities | generator/mappings/validator | `test_open_package_discovery.py` | **Complete** |
| `d6e7edd` | feat: expand evidence-driven technology detection | CSS/HTML/HTTP/runtime/bundler expansion | analyzers + generator | `test_evidence_driven_expansion.py` | **Complete** |
| `7467359` | fix: harden technology detection and real-world validation | Reject invalid package/CSS identities; skip non-text downloads | validator, collector, CLI JSON UTF-8 | `test_package_identity_hardening.py` | **Complete** |

**Regression risks addressed:** generic package FPs, relative imports as packages, filename-only bundle markers, prose/CSS-class identities.

### 5.3 Sensitive Intelligence Hardening Milestones

| Commit | Title | Objective | Important modules | Tests | Status |
|---|---|---|---|---|---|
| `ee149ce` | feat: add sensitive candidate validation spine | Candidates as confirmation boundary | `candidates/*` spine | `test_sensitive_candidate_validation.py` | **Complete** |
| `f8bb2d1` | feat: strengthen sensitive context and value validation | Placeholder/runtime/context semantics | context, value, placeholders, runtime | `test_sensitive_context_value_analysis.py` | **Complete** |
| `14971fc` | feat: add sensitive correlation and severity calibration | Correlation types + policies + severity | correlation, policies, severity | `test_sensitive_correlation_policies.py` | **Complete** |
| `e6c102b` | fix: harden sensitive intelligence for real-world validation | Real-world regression corpus; download resilience | engine, asset discovery, CLI | `test_sensitive_final_regression.py` | **Complete** |
| `4b3afcd` (shared) | sensitive evidence contract hardening | Metadata vs value contract | `content_contract.py` | `test_generic_sensitive_evidence_contracts.py` | **Complete** |

### 5.4 Version Attribution Milestones

| Commit | Title | Objective | Important modules | Tests | Status |
|---|---|---|---|---|---|
| `448fd9c` | feat: establish generic version evidence attribution foundation | Ownership + attribution states | attribution, ownership, models | `test_version_attribution_foundation.py` | **Complete** |
| `8f6302a` | feat: add generic primary version resolution | Primary/alternate ranking | `resolution.py` | `test_version_primary_resolution.py` | **Complete** |
| `4c31355` | feat: unify canonical version resolution across detection paths | Single canonical resolver across paths | adapters, engine | `test_canonical_version_resolution.py` | **Complete** |
| `4b3afcd` | fix: harden generic version attribution and sensitive evidence contracts | Confidence/contract hardening | confidence, content_contract | dual contract tests | **Complete** |
| `e132961` | fix: use match provenance to resolve equal-strength version conflicts | Provenance tie-break | `resolution.py` | `test_generic_version_attribution_contracts.py` | **Complete** (HEAD) |

### 5.5 Supporting Commits (knowledge decoupling)

| Commit | Notes | Status |
|---|---|---|
| `98b7bd2` | Decouple technology knowledge from detection | Complete |
| `a43c53f` / `96a23e2` | Isolate / reject invalid technology versions | Complete |
| `ce8981f` | Restore fingerprint and sensitive finding propagation | Complete |

---

## 6. Technical Decisions and Architectural Principles

### 6.1 Cross-Cutting Practices

| Practice | How it appears in TechSpecter |
|---|---|
| SOLID | Single-responsibility engines/validators/exporters; open extension via plugins/providers/analyzers |
| Clean Architecture | Discovery → evidence → candidates → validation → domain reports → exporters |
| Separation of concerns | Technology, version, sensitive, asset, and reporting packages are distinct |
| Dependency Injection | Pipelines accept optional clients, engines, registries, configs |
| Strong typing | Pydantic models, `StrEnum`, dataclasses, mypy strict config |
| Evidence-driven detection | No catalog membership without evidence |
| Generic reusable logic | Ownership, resolution, candidate gates shared across technologies |
| Confidence-based validation | Thresholds + quality gates |
| Provenance tracking | source_url/file/asset_id/evidence_id retained |
| False-positive prevention | Negative evidence, identity hardening, quality gates |
| Centralized resolution | Canonical version resolver; configuration manager |
| Regression-driven development | Dedicated regression tests for real-world failures |
| Backward compatibility | Legacy fingerprint APIs + analysis framework wrappers |

### 6.2 Explicit Design Constraints

1. **Avoid technology-specific hardcoded fixes** — prefer generic validators/ownership rules.
2. **Prefer generic detection and validation mechanisms.**
3. **Separate evidence collection from final detection decisions.**
4. **Do not treat an unvalidated candidate as a confirmed finding** (tech or sensitive).
5. **Keep technology, version, and ownership confidence independent.**
6. **Preserve evidence provenance.**
7. **Do not let weak evidence override strong evidence.**
8. **Do not allow metadata labels or redaction placeholders to become actual sensitive values.**
9. **Prefer deterministic and testable behavior.**
10. **Avoid unnecessary duplication across engines** (adapters, shared contracts).

### 6.3 Configuration Architecture

`ConfigurationManager` layers: **Defaults → File (YAML/JSON) → Environment → CLI overrides → validated `TechSpecterConfig`**.

Legacy `get_settings()` remains for downloader/logging mapping.

### 6.4 Plugin & Analysis Framework

`techspecter/analysis/` provides generic analyzers (HTTP, metadata, artifact) orchestrated by `AnalysisPipeline` / `AnalysisService`. `techspecter/plugins/` provides SDK lifecycle, loading, validation, and builtin analyzer plugins.

---

## 7. False Positives, Accuracy, and Quality Assurance

### 7.1 Mechanisms

| Mechanism | Location |
|---|---|
| Technology candidate validation | `CandidateValidator` |
| Match quality gate | `MatchQualityGate` |
| False-positive reducer | `detection/filters.py` |
| Sensitive negative evidence | `NegativeEvidence` + validator precedence |
| Context/value analyzers | `ContextAnalyzer`, `ValueAnalyzer` |
| Detector policies | `policies.py` |
| Content contract | `content_contract.py` |
| Version ownership gating | `ownership.py`, `attribution.py` |
| Primary resolution margins / corroboration | `resolution.py` |

### 7.2 Historical Regression Cases (verified covered or hardened)

| Case | Mitigation status |
|---|---|
| Generic package identity false positives | Hardened (`7467359`, `test_package_identity_hardening.py`) |
| Relative path handling (`./`, `../`) | Rejected as package identities |
| Source-map evidence | Supported with ownership/quality rules |
| Weak version evidence | May stay candidate-only; cannot override strong evidence |
| Conflicting version candidates | Conflict classes + provenance tie-break |
| Primary version provenance | Implemented (`e132961`) |
| Sensitive metadata vs actual values | `content_contract.py` + contract tests |
| Generic local identifiers | Weak/generic negative evidence |
| Debug-build references | Covered in sensitive/context regressions |
| Internal hostname classification | Domain/IP detectors + policies/regression corpus |

Do **not** assume these are unresolved — current tests encode the fixes. Residual risk remains for novel real-world sites (passive detection is heuristic).

### 7.3 Known Limitations

- Passive analysis cannot confirm secret validity or exploitability
- External providers optional and environment-dependent
- Signature catalog is finite; open identities require structured evidence
- `inventory` CLI currently unregistered despite implemented function
- Some lint/type issues exist on `main` (see Section 8) despite passing tests

---

## 8. Testing and Quality Standards

### 8.1 Framework and Layout

| Item | Detail |
|---|---|
| Framework | pytest (+ pytest-asyncio, respx, pytest-cov) |
| Location | `tests/` (136 modules) |
| Fixtures | `conftest.py`, `*_fixtures.py` modules |
| Markers | No formal unit/integration/regression pytest markers; classification by naming/docstrings |
| Coverage | CI runs `--cov=techspecter --cov-report=term-missing`; **no** `--cov-fail-under` / `.coveragerc` |

### 8.2 Conventions

- **Unit:** component tests (models, matchers, validators, plugins, config)
- **Integration:** pipelines and CLI wiring with mocked I/O
- **Regression:** evidence candidates, package hardening, sensitive final corpus, version attribution contracts, detection accuracy

### 8.3 Static Analysis / Formatting

Configured in `pyproject.toml`:

- **ruff** — py311, line-length 100, select E,F,I,UP,B,SIM
- **black** — line-length 100, py311
- **mypy** — strict, python 3.11; `bs4.*` ignore_missing_imports

CI workflow (`.github/workflows/ci.yml`): ruff → black --check → mypy techspecter → pytest+cov on Python 3.11/3.12/3.13; Windows+Ubuntu CLI smoke; build+twine.

### 8.4 Validation Results (Executed 2026-11-29)

Environment: Windows, system Python **3.12.10** (repo `.venv` was broken — pointed at missing `C:\Users\Amir\...\Python312`). Commands run via `python -m ...` after `pip install -e ".[dev]"`.

| Command | Result | Notes |
|---|---|---|
| `ruff check .` | **FAIL** (exit 1) | 74 issues; includes real `F821` undefined `response` in `asset_discovery/collector.py` plus style/SIM findings |
| `black --check .` | **FAIL** (exit 1) | 39 files would be reformatted |
| `mypy techspecter` | **FAIL** (exit 1) | 34 errors in 6 files (generator typing, versioning engine, analysis_contexts, collector, detection_pipeline, versioning `__init__`) |
| `python -m pytest -v` | **PASS** (exit 0) | **1003 passed**, 1 warning (pytest cache permission), ~50.06s |

These results supersede any historical pass counts. Lint/type failures are **pre-existing on current `main`** and were not introduced by this documentation work.

---

## 9. Installation, Usage, and CLI Reference

### 9.1 Requirements

- Python **3.11, 3.12, or 3.13** (`requires-python = ">=3.11"`)
- Network access to target URLs
- Optional: Wappalyzer / Retire.js CLIs for external providers

### 9.2 Dependencies

Runtime (`pyproject.toml` / `requirements.txt`): typer, rich, httpx, beautifulsoup4, lxml, pydantic, orjson, pyyaml.

Dev extras: pytest, pytest-asyncio, pytest-cov, respx, ruff, mypy, black, types-PyYAML, build.

### 9.3 Installation (verified method)

```powershell
git clone https://github.com/Amirbarkhordari/TechSpecter.git
cd TechSpecter
python -m venv .venv
.\.venv\Scripts\activate   # Windows
python -m pip install --upgrade pip
pip install -e ".[dev]"
techspecter --version
techspecter doctor
```

**Not yet available:** `pip install techspecter` from PyPI (RC; publication planned). Prefer install from source.

### 9.4 Entry Points

- Console script: `techspecter` → `techspecter.cli:main`
- Module: `python -m techspecter`

### 9.5 Global Options

`--version` / `-V`, `--config`, `--debug`, `--verbose`, `--quiet` / `-q`

### 9.6 Commands (Registered)

| Command | Purpose | Key options |
|---|---|---|
| `doctor` | Environment diagnostics | `--json` |
| `discover` | Discover JS / resources | `--json` |
| `fingerprint` | Full tech + sensitive-oriented scan | `--json`, `--format`, `--output`, `--compact`, `--group-by-category`, `--verbose-output`, `--debug-fingerprint`, `--show-assets`, `--verbose`, `--compare-wappalyzer`, `--wappalyzer-result`, `--provider`, `--disable-provider`, `--min-confidence`, `--disable-analyzer`, `--enable-analyzer`, `--config` |
| `benchmark` | Optional Wappalyzer comparison | `--wappalyzer-result`, `--json`, `--format`, `--output` |
| `analyze` | HTTP-focused analysis | `--json`, `--format`, `--output`, HTTP analyzer flags, analyzer enable/disable, `--config` |
| `metadata` | Metadata analyzers | well-known/manifest/robots/sitemap/security-txt/html-meta/framework-meta/sourcemaps/service-workers flags |
| `artifacts` | Artifact / cloud / identity analyzers | cloud/identity/graphql/openapi/firebase/oauth/third-party/analytics/monitoring/secret/config/build/debug/backup/classification/risk-summary flags |
| `sensitive` | Sensitive artifact analyzer suite | secret/config/build/debug/backup/classification/risk-summary flags |
| `sensitive-intelligence` | Dedicated sensitive intelligence engine | `--json`, `--output` |
| `plugins list\|show\|validate\|doctor\|info` | Plugin SDK commands | `--load`, `--directory` |

**Not registered:** `inventory` (implementation present without decorator).

### 9.7 Output Formats

Fingerprint/report exports: `json`, `markdown`, `html`, `csv`, `sarif` (`OutputFormat` in `cli.py`).

### 9.8 Example Executions

```bash
techspecter doctor
techspecter discover https://example.com --json
techspecter fingerprint https://example.com
techspecter fingerprint https://example.com --debug-fingerprint
techspecter fingerprint https://example.com --format json --output report.json
techspecter fingerprint https://example.com --provider techspecter
techspecter sensitive-intelligence https://example.com --json
techspecter analyze https://example.com --headers --security-headers
techspecter plugins list
```

### 9.9 Troubleshooting

| Issue | Guidance |
|---|---|
| Broken venv pointing at old Python path | Recreate venv with a local Python 3.11+ |
| External provider skipped | Install Wappalyzer/Retire.js CLI or disable via `--disable-provider` |
| Validation / URL errors | Ensure absolute `http://` or `https://` URL |
| Lint fails on clean checkout | Known pre-existing ruff/black/mypy debt on `main` (tests still pass) |

---

## 10. Repository Structure

```
TechSpecter/
├── .cursor/rules/                 # Persistent Cursor rules (living docs rule)
├── .github/workflows/             # CI, CodeQL, dependency-review, SBOM
├── docs/                          # Engineering docs (this file = canonical)
├── examples/                      # Usage examples
├── screenshots/                   # Visual assets
├── scripts/                       # Helper scripts
├── signatures/                    # Signature-related assets (if present)
├── techspecter/                   # Main Python package
│   ├── analysis/                  # Generic analysis framework (HTTP/metadata/artifact)
│   ├── asset_discovery/           # Passive inventory engine
│   ├── benchmark/                 # Wappalyzer comparison helpers
│   ├── configuration/             # ConfigurationManager + models
│   ├── core/                      # Core shared utilities
│   ├── crawler/                   # DiscoveryPipeline orchestration
│   ├── detector/                  # Legacy/compat detector helpers
│   ├── downloader/                # HTTP client + HTML download
│   ├── fingerprinting/            # Primary tech fingerprint + evidence/candidates
│   ├── fingerprints/              # JSON technology signatures (66)
│   ├── javascript/                # JS discovery v2 pipeline / index
│   ├── models/                    # Shared discovery models
│   ├── parser/                    # HTML / metadata / sourcemap parsing
│   ├── performance/               # Caches and executors
│   ├── plugins/                   # Plugin SDK + builtins
│   ├── providers/                 # TechSpecter / Wappalyzer / Retire.js
│   ├── report/                    # Legacy report helpers
│   ├── reporting/                 # ReportEngine + exporters
│   ├── rules/                     # Generic rule engine
│   ├── sensitive_intelligence/    # Secrets/sensitive candidate engine
│   ├── technology_intelligence/   # Evidence attribution packaging
│   ├── utils/                     # Logging, URL, errors
│   ├── versioning/                # Version attribution + extractors
│   ├── cli.py                     # Typer CLI
│   ├── config.py                  # Legacy settings bridge
│   └── _version.py                # Version string
├── tests/                         # Pytest suite
├── tools/                         # SBOM and release tooling
├── pyproject.toml                 # Build, deps, tool config
├── README.md                      # Public introduction
├── CHANGELOG.md / ROADMAP.md / SECURITY.md / ...
└── LICENSE                        # MIT
```

---

## 11. Security, Privacy, and Operational Considerations

### 11.1 Target Processing

TechSpecter validates the target URL, performs HTTP(S) retrieval of the page and linked public assets, and analyzes downloaded content locally in-process.

### 11.2 Network Interaction

- Passive HTTP client (`AsyncHttpClient`) with concurrency limits
- Well-known and metadata collectors may request additional public paths
- No authentication flows, no credential stuffing, no exploit payloads

### 11.3 Passive Analysis Boundaries

In scope: publicly reachable resources linked or referenced from the target. Out of scope: vulnerability exploitation, active probing, authenticated sessions, port scanning beyond target HTTP(S) resources.

### 11.4 Sensitive Information Handling

- Findings may include secret-looking strings from public assets
- Display paths may redact values; content contract prevents metadata/redaction labels from becoming values
- Operators should treat report output as sensitive and control distribution
- Detection ≠ confirmed live credential or breach

### 11.5 Logging and Temp Files

Logging controlled via configuration / CLI quiet/debug flags. No telemetry/phone-home (SECURITY.md / ROADMAP non-goals). Temporary/cache artifacts may appear under local caches (`.pytest_cache`, analysis caches); not shipped as product telemetry.

### 11.6 Third-Party Providers

Wappalyzer and Retire.js execute as optional external tools under policy/lifecycle controls. Their availability and accuracy are independent of TechSpecter’s internal engine.

### 11.7 Limitation Statement

**Passive observations are not confirmed security vulnerabilities.** A sensitive-looking match indicates possible exposure for triage, not proven exploitability or unauthorized access.

---

## 12. Current Project Status and Roadmap

### 12.1 Implemented Components (Verified)

- Discovery, asset inventory, fingerprinting, evidence-driven candidates, open package discovery
- Provider framework with TechSpecter primary + optional externals
- Version attribution foundation, primary resolution, canonical adapters, provenance tie-break
- Sensitive candidate spine, correlation, severity calibration, content contract
- Technology intelligence packaging and multi-format reporting
- Analysis framework (HTTP/metadata/artifact) and plugin SDK
- CI workflows and release-engineering scaffolding

### 12.2 Completed Milestones

See Section 5. All listed tech/sensitive/version hardening commits are present and reflected in code/tests.

### 12.3 Partially Implemented / Known Gaps

| Item | Status |
|---|---|
| `techspecter inventory` CLI | Function exists; command decorator missing |
| PyPI publication | Planned; not available |
| Git tag `v1.0.0-rc1` / GitHub Releases | Version string present; tag/release missing |
| CHANGELOG Unreleased | Post-RC hardening commits not fully listed |
| ruff / black / mypy cleanliness | Currently failing on `main` (tests pass) |
| Coverage gate | No fail-under threshold |
| Legacy sensitive detectors | **Removed in SI-R8** (rule-engine path only) |

### 12.4 Technical Debt

- Dead/unreachable code after early `return` in `asset_discovery/collector.py` (`response` undefined — ruff F821 / mypy)
- Formatting drift (39 files vs black)
- mypy errors in candidate generator and versioning/fingerprinting pipeline modules
- Doc drift: some topic docs still advertise `inventory` CLI and PyPI-first quickstart

### 12.5 Areas Requiring Further Validation

- Broader live-target corpora beyond current regression fixtures
- macOS CI matrix (README notes expected support; primary CI is Ubuntu/Windows)
- External provider environments in clean CI images

### 12.6 Planned Improvements (from ROADMAP — not commitments beyond that doc)

- Stable v1.0.0, PyPI, signed artifacts, SBOM attachments
- Additional passive analyzers via plugins
- Enhanced report templates
- Large-target performance profiles

Non-goals remain: active scanning, exploitation, brute force, telemetry.

---

## 13. Related Documentation Index

| Document | Role |
|---|---|
| `docs/PROJECT_DOCUMENTATION.md` | **Canonical living engineering reference (this file)** |
| `README.md` | Public overview and quick start |
| `docs/ARCHITECTURE.md` | Architecture deep-dive (partially historical phrasing remains) |
| `docs/ASSET_DISCOVERY.md` | Asset inventory details (**note:** CLI inventory drift) |
| `docs/TECHNOLOGY_INTELLIGENCE.md` | Tech intelligence packaging |
| `docs/TECHNOLOGY_DETECTION.md` | Detection overview |
| `docs/FINGERPRINTING_EVIDENCE.md` | Evidence model |
| `docs/SENSITIVE_INTELLIGENCE.md` | Sensitive engine deep-dive |
| `docs/VERSION_DETECTION.md` | Version engine deep-dive |
| `docs/UNIFIED_PROVIDERS.md` / `PROVIDER_STABILIZATION.md` | Providers |
| `docs/CONFIGURATION.md` | Config layers |
| `docs/PLUGIN_SDK.md` / `DEVELOPER.md` | Extensibility |
| `ROADMAP.md` / `CHANGELOG.md` / `SECURITY.md` | Product status / history / security process |
| `docs/audits/SENSITIVE_INTELLIGENCE_AUDIT.md` | **Comprehensive SI engine audit** (architecture, FP/FN, evidence, reporting) |
| `docs/audits/SENSITIVE_DETECTOR_INVENTORY.md` | Complete SI detector/rule/plugin inventory |
| `docs/audits/SENSITIVE_TEST_COVERAGE.md` | SI test coverage matrix + verified run results |
| `docs/audits/SENSITIVE_INTELLIGENCE_ROADMAP.md` | SI improvement phases SI-R1…SI-R8 (implemented on feature branches) |

### 13.1 Sensitive intelligence audit pointer

Use the 2026-11-29 audit set under `docs/audits/` as the verified implementation blueprint for remaining SI work. It documents the candidate validation spine, dual analysis path (SI engine vs artifact analyzers), correlation limits, and prioritized roadmap phases **SI-R1…SI-R8**.

**SI-R1 (Reporting Integrity and Dual-Path Clarity) is implemented** (commit `94b2086` on `feature/sensitive-intelligence-si-r1`): export explanation/provenance fields, secret evidence sanitization, explicit `detection_path` / `validation_status`, artifact findings labeled `unvalidated`, and guarded legacy `FindingTracker.add_match`.

**SI-R2 (False-Positive Hardening for Config Heuristics) is implemented** (commit `076f25a` on `feature/sensitive-intelligence-si-r2`): reusable IP/hostname classification, multi-signal confirmation for infrastructure config rules, CDN/public demotion.

**SI-R3 (Context Intelligence Beyond ±30 Character Snippets) is implemented** (commit `8550bf3` on `feature/sensitive-intelligence-si-r3`): bounded evidence windows, structural JS/JSON extraction, nested/minified/`__NEXT_DATA__` handling.

**SI-R4 (Detection Coverage Expansion) is implemented** on `feature/sensitive-intelligence-si-r4`: justified provider formats (SendGrid/Shopify/npm/HF/DigitalOcean + Stripe rk_/whsec_, OpenAI sk-proj-, Slack xoxe-, AWS ASIA), bounded encoded-secret decode, conservative same-expression concat, entropy UUID/hash exclusions, and corpus in `tests/test_sensitive_detection_coverage.py`. Candidate validation remains mandatory.

**SI-R5 (Correlation Across Assets and Structures) is implemented** on `feature/sensitive-intelligence-si-r5`: exact target-scope cross-asset pairing, same-object structural correlation (SI-R3 spans), source-map provenance links, deterministic correlation IDs, and corpus in `tests/test_sensitive_correlation_expansion.py`. Correlation remains evidence enrichment — never a substitute for candidate validation.

**SI-R6 (Dataflow-Light Secret Recovery) is implemented (experimental, default off)** on `feature/sensitive-intelligence-si-r6`: bounded same-function literal alias / alias-concat recovery behind `enable_dataflow_light` / `--enable-dataflow-light`, known-shape gate, runtime/`process.env` rejection, and corpus in `tests/test_sensitive_dataflow_light.py`.

**SI-R7 (Performance and Scalability) is implemented** on `feature/sensitive-intelligence-si-r7`: per-asset scan-target digest dedupe, `ScanWorkIndex` detect cache, size guards with explicit `scan_completeness`, bounded same-asset correlation budgets, and smoke harness `python -m techspecter.sensitive_intelligence.benchmark`. Sequential execution retained (no parallelism).

**SI-R8 (Maintainability and Legacy Cleanup) is implemented** on `feature/sensitive-intelligence-si-r8`: removed unused legacy detectors (`secrets`/`credentials`/`comments`) and `correlator.py`; migrated basic tests to rule-engine detectors; production import-path isolation tests in `tests/test_sensitive_legacy_cleanup.py`; quarantined `FindingTracker.add_match`.

**Sensitive Intelligence Release Candidate:** `release/sensitive-intelligence-rc1` integrates SI-R1…SI-R8 on the SI-R8 ancestry tip (`68d8480…` plus RC verification/docs/corpus). Version string remains `1.0.0rc1` / display `1.0.0-rc1`. Not merged to `main`; awaiting human release review.

---

## 14. Verification Notes

| Claim area | Verification method |
|---|---|
| Module/class names | Direct source inspection under `techspecter/` |
| Correlation types | `CorrelationType` enum in `candidates/models.py` |
| Default sensitive detectors | `registry.default_detectors()` |
| CLI commands | `cli.py` `@app.command` registrations |
| Milestone SHAs | `git log` / `git show` on `main` |
| Signature count | 66 JSON fingerprints excluding `schema.json` |
| Test results | Executed 2026-11-29 — 1003 passed (full suite); SI subset re-run 2026-11-29 — 193 passed |
| Lint/type | Executed 2026-11-29 — failures documented honestly |
| SI audit docs | Added 2026-11-29 under `docs/audits/` |

**Document inconsistency note (verified 2026-11-29):** An earlier revision of this file listed HEAD `e132961`; current `main` includes later commits (including PR #7 merge and this documentation). Always prefer `git rev-parse HEAD`.

**Unverified / unknown:** GitHub Releases UI content beyond “no releases” observation from audit notes; macOS runtime beyond “expected to work”; PyPI package absence assumed from project RC messaging (not re-queried against live PyPI in this documentation pass).

---

*End of canonical project documentation. Future changes to TechSpecter must update this file in the same task and commit per `.cursor/rules/techspecter-documentation.mdc`.*
