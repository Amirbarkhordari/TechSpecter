# Sensitive Intelligence Improvement Roadmap

| Field | Value |
|---|---|
| Based on audit | [SENSITIVE_INTELLIGENCE_AUDIT.md](SENSITIVE_INTELLIGENCE_AUDIT.md) |
| Date | 2026-11-29 |
| Status | **SI-R1…SI-R8 complete**; integrated Release Candidate on `release/sensitive-intelligence-rc1` (2026-12-01). SI-R6 remains experimental/default-off. Not merged to `main`. |

Priority order: correctness → FP reduction without FN increase → coverage → context/value intelligence → correlation → provenance/reporting → performance → maintainability.

---

## Phase SI-R1 — Reporting Integrity and Dual-Path Clarity

**Status:** **Implemented** (2026-11-30) on `feature/sensitive-intelligence-si-r1`.

**Objective:** Ensure findings cannot leak raw secrets inappropriately and dual detection paths do not silently disagree.

**Problems addressed:** Export drops description/recommendation; positive/negative evidence not reported; artifact analyzers bypass candidate spine; legacy `add_match` bypass exists.

**Affected modules:** `sensitive_intelligence/report.py`, `reporting/models.py`, `tracker.py`, `candidates/content_contract.py`, `analysis/artifact/helpers.py`, `analysis/artifact/sensitive_extractor.py`, `reporting/engine.py`, docs + `tests/test_sensitive_reporting_integrity.py`.

**Architectural changes delivered:**
- Extended `ReportSensitiveFinding` / `SensitiveFindingRecord` with explanation and provenance fields.
- Explicit `detection_path` + `validation_status` for SI-confirmed vs artifact-unvalidated findings.
- Evidence/snippet sanitization for secret-like categories; artifact secret metadata redaction.
- `FindingTracker.add_match` guarded (`allow_unvalidated_legacy=True` required).

**Required tests:** Covered by `tests/test_sensitive_reporting_integrity.py` plus updated contract/regression suites.

**Acceptance criteria:** Confirmed SI findings export provenance + explanation; artifact path findings labeled; legacy bypass not reachable from CLI engines.

**Regression risks:** CLI/JSON consumers expecting current schema; fingerprint CLI filters.

**Dependencies:** None.

**Deliverables:** Schema update, docs, regression tests.

**Complexity:** Medium.

---

## Phase SI-R2 — False-Positive Hardening for Config Heuristics

**Status: Implemented** on `feature/sensitive-intelligence-si-r2` (2026-11-30).

**Objective:** Reduce incorrect confirmation of internal-looking hostnames/IPs/endpoints without losing true internal exposures.

**Problems addressed:** Real-world `_validation_p5` confirms `internal-hostname` / `internal-ip` at MEDIUM; public vs private classification heuristics are coarse.

**Affected modules:** `classification/ip.py`, `classification/hostname.py`, `candidates/infrastructure.py`, `candidates/policies.py`, `candidates/validator.py`, `candidates/models.py` (evidence enums).

**Architectural changes (as shipped):**
- Reusable IP classification via `ipaddress` (RFC1918, public, loopback, link-local, reserved/documentation/CGNAT).
- Hostname classification (internal TLD, `.local`, CDN/hosting suffixes, public, single-label).
- Multi-signal confirmation for `internal-ip` / `internal-hostname` / `staging-endpoint` / `db-host-field`.
- CDN edge / public / documentation / fixture infrastructure references → `candidate_only` (not confirmed).
- Severity ceiling remains MEDIUM; no weak-signal severity inflation.

**Required tests:** `tests/test_sensitive_infrastructure_classification.py` corpus; private RFC1918 + `.internal` + `test_internal_hostname_development_domain_remains_detectable` preserved.

**Acceptance criteria:** Zero confirmed findings on agreed public-hostname/CDN/loopback fixtures; TP internal fixtures still confirm.

**Regression risks:** Under-detection of staging hostnames (mitigated: internal/local staging URLs still confirm).

**Dependencies:** SI-R1 (preserved).

**Deliverables:** Classification helpers + policy/validator updates + FP corpus.

**Complexity:** Medium.

---

## Phase SI-R3 — Context Intelligence Beyond ±30 Character Snippets

**Status: Implemented** on `feature/sensitive-intelligence-si-r3` (2026-11-30).

**Objective:** Improve assignment/object-key understanding without claiming full AST initially.

**Problems addressed:** Context uses detector evidence windows; nested objects, destructuring, intermediate variables missed; `javascript_intel` non-greedy `.*?` JSON extraction fragile on minified bundles.

**Affected modules (as shipped):** `context_window.py`, `structural.py`, `javascript_intel.py`, `detectors/base.py`, `rules/engine.py`, `candidates/context.py`, `candidates/models.py`, `candidates/validator.py` / `quality_gate.py` (unresolved-reference reject).

**Architectural changes (as shipped):**
- Bounded expandable evidence windows (line-aware + radius fallback; default radius 160, max snippet 480).
- Balanced brace object extraction with string/comment awareness (not a full JS AST).
- Nested string-property walking for minified/unquoted-key objects.
- `__NEXT_DATA__` HTML script-tag + assignment extraction with nested braces.
- Structural evidence: `NESTED_OBJECT_PROPERTY` / `STRUCTURAL_ASSIGNMENT`; unresolved refs remain non-confirming.
- Context extraction never bypasses candidate validation.

**Required tests:** `tests/test_sensitive_context_intelligence.py` (nested/minified/NEXT_DATA/destructure/M1/M2/M9 + SI-R1/R2 regressions).

**Acceptance criteria:** Documented scenarios in M1/M2/M9 from coverage matrix pass (mapped in SI docs).

**Regression risks:** Performance on large assets; new FPs from wider context (mitigated by existing FP controls + unresolved/weak-proximity signals).

**Dependencies:** SI-R2 (preserved).

**Deliverables:** Context extraction improvements + tests.

**Complexity:** High.

---

## Phase SI-R4 — Detection Coverage Expansion (Catalog + Formats)

**Status: Implemented** on `feature/sensitive-intelligence-si-r4` (2026-11-30).

**Objective:** Expand supported secret formats while keeping confirmation spine mandatory.

**Problems addressed:** Custom prefixes, encoded forms, unfamiliar cloud tokens, split secrets.

**Affected modules (as shipped):** `rules/catalog.py`, `rules/validators.py`, `known_shapes.py`, `encoding.py`, `concat_secrets.py`, `detectors/encoded_secrets.py`, `detectors/concat_secrets.py`, `detectors/entropy_secrets.py`, `candidates/policies.py`, `candidates/placeholders.py`, `candidates/validator.py` / `quality_gate.py`, `registry.py`.

**Architectural changes (as shipped):**
- Additive provider rules with offline validators (SendGrid, Shopify, npm, Hugging Face, DigitalOcean; Stripe rk_/whsec_; OpenAI sk-proj-; Slack xoxe-; AWS ASIA).
- Bounded single-depth decode (base64 / URL / JSON-escape) only when decoded text matches a known shape.
- Conservative same-expression string-literal concatenation for known shapes only (no variable dataflow).
- Entropy exclusions for UUID/hash/build-id identifiers; placeholder/example bodies block structured confirmation.
- Candidate validation spine remains mandatory for all new paths.

**Required tests:** `tests/test_sensitive_detection_coverage.py` (TP/FP/encoding/concat/entropy + SI-R1/R2/R3 checks).

**Acceptance criteria:** Each new rule has TP/FP tests; no CRITICAL from placeholders.

**Regression risks:** Generic pattern overmatch (mitigated by validators + placeholder hard-block).

**Dependencies:** SI-R3 (preserved).

**Deliverables:** Rule pack + encoding/concat detectors + tests.

**Complexity:** Medium (per rule Low–Medium).

---

## Phase SI-R5 — Correlation Across Assets and Structures

**Status: Implemented** on `feature/sensitive-intelligence-si-r5` (2026-11-30).

**Objective:** Correlate related credentials beyond same-asset ±8 lines while preserving validation and severity ceilings.

**Problems addressed:** Same-asset only; no object-property graph; no source-map original↔bundle linking.

**Affected modules (as shipped):** `candidates/correlation.py`, `candidates/models.py` (`CorrelationScope`, `SOURCE_MAP_PROVENANCE`), `engine.py` (target-scoped multi-asset batching), `target_scope.py`, `object_membership.py`, `sourcemap_provenance.py`, `tracker.py` (merge correlation metadata), `tests/test_sensitive_correlation_expansion.py`.

**Architectural changes (as shipped):**
- Exact scheme+host+port target-scope identity; ambiguous/missing scope disables cross-asset pairing.
- Same-target cross-asset credential pairs (username/password, client id/secret, AWS) with stricter HIGH severity / lower confidence contribution.
- Same-object membership via SI-R3 spans (parent-path isolation for nested siblings); preferred over ±8-line proximity.
- Scan-content digest prevents false proximity across structural snippet blobs.
- Source-map links from explicit `sourceMappingURL` / map `file` metadata only; provenance correlations do not materialize credential findings.
- Deterministic correlation IDs; bounded cross-asset role/pair budgets.

**Required tests:** `tests/test_sensitive_correlation_expansion.py` (+ existing correlation/policy suites).

**Acceptance criteria:** Cross-target isolation; object-boundary respect; weak pairs non-CRITICAL; SI-R1…R4 regressions green.

**Regression risks:** Over-correlation escalating severity (mitigated by scope/strength gates).

**Dependencies:** SI-R1 (provenance fields), SI-R3, SI-R4 preserved.

**Deliverables:** Correlator v2 + tests + docs.

**Complexity:** High.

---

## Phase SI-R6 — Dataflow-Light Secret Recovery (Optional)

**Status: Implemented (experimental, default off)** on `feature/sensitive-intelligence-si-r6` (2026-11-30).

**Objective:** Recover secrets assigned through simple intermediate variables / concatenations.

**Problems addressed:** `const x = "..."; password = x`; alias+literal concat beyond SI-R4 pure-literal joins.

**Affected modules (as shipped):** `dataflow_light.py`, `detectors/dataflow_secrets.py`, `engine.py` (`enable_dataflow_light`), `crawler/discovery.py` / CLI `--enable-dataflow-light`, `candidates/models.py` (`LOCAL_LITERAL_ALIAS` / `LOCAL_ALIAS_CONCAT`), `candidates/validator.py`, `candidates/severity.py`, `tests/test_sensitive_dataflow_light.py`.

**Architectural changes (as shipped):**
- Feature flag default **false**; detector registered only when enabled.
- Same-function / block-local `const`/`let`/`var` literal aliases; alias+literal concat; known-shape gate.
- Pure literal `"a"+"b"` left to SI-R4 (no duplicate recoveries).
- Reassignment / ambiguous redefinition / use-before-decl / cycles / `process.env` / `import.meta.env` / `window.*` rejected.
- Bounds: asset 500k chars, 200 decls/scope, alias depth 4, 4 concat fragments, 512 combined chars, 16 nesting, 100 recoveries.
- Evidence weaker alone; validation spine mandatory; no CRITICAL from dataflow-only without corroboration.

**Required tests:** `tests/test_sensitive_dataflow_light.py` (flag, M7 alias, M2 incomplete concat, runtime rejection).

**Acceptance criteria:** Simple local aliases detected when enabled; no confirm for `process.env` aliases; disabled mode preserves SI-R4.

**Regression risks:** High FN/FP tradeoff — kept behind flag + quality gate.

**Dependencies:** SI-R3, SI-R4 known shapes / concat.

**Deliverables:** Experimental analyzer + flag + tests + docs.

**Complexity:** High.

---

## Phase SI-R7 — Performance and Scalability

**Status: Implemented** on `feature/sensitive-intelligence-si-r7` (2026-11-30).

**Objective:** Bound cost of multi-detector full-content scans on large bundles.

**Problems addressed:** Every detector scans every asset + JS snippets; O(detectors × content); correlation O(n²) within asset batch; overlapping identical snippets.

**Affected modules (as shipped):** `engine.py`, `scan_work_index.py`, `scan_bounds.py`, `candidates/correlation.py` (same-asset budgets), `models.py` (completeness/metrics), `benchmark.py`, `tests/test_sensitive_performance.py`.

**Architectural changes (as shipped):**
- Per-asset content-digest scan-target dedupe (body preferred; identical snippets skipped).
- `ScanWorkIndex`: asset-scoped `(detector_id, digest)` detect cache; reset between assets.
- Size guards: truncate scan targets above 2_000_000 chars; unique-snippet cap; explicit `scan_completeness` / diagnostics (never silent).
- Same-asset correlation role/pair budgets (`MAX_SAME_ASSET_PER_ROLE=100`, `MAX_SAME_ASSET_PAIRS=500`, DB triples 200).
- **No** cross-asset/target persistent cache; **no** parallelism (sequential retained after smoke measurements).
- SI-R6 flag remains default-off.

**Required tests:** `tests/test_sensitive_performance.py` + harness `python -m techspecter.sensitive_intelligence.benchmark`.

**Acceptance criteria:** Measured work reduction via `work_metrics`; no SI-R1…R6 detection regressions; full pytest green.

**Regression risks:** Aggressive snippet caps → mitigated by always scanning full body first + partial status.

**Dependencies:** SI-R5/R6 preserved.

**Deliverables:** Engine optimizations + smoke benchmark harness + docs.

**Complexity:** Medium–High.

---

## Phase SI-R8 — Maintainability and Legacy Cleanup

**Status:** **Implemented** on `feature/sensitive-intelligence-si-r8`.

**Objective:** Remove or clearly quarantine dead paths.

**Problems addressed:** Legacy detectors, legacy correlator, dual docs drift.

**Affected modules (as shipped):** removed `detectors/secrets.py`, `detectors/credentials.py`, `detectors/comments.py`, `correlator.py`; migrated `tests/test_sensitive_intelligence.py`; added `tests/test_sensitive_legacy_cleanup.py`.

**Architectural changes:**
- Deleted unused legacy `SecretDetector` / `CredentialDetector` / `CommentDetector` (never registered in `default_detectors()`).
- Deleted unused `correlator.py` (`correlate_credential_pairs` + re-export shim). Production correlation remains `candidates.correlation.CandidateCorrelator` only.
- Migrated basic SI unit tests to `RuleEngineDetector` / confirmed-candidate tracker path.
- Retained deprecated `FindingTracker.add_match(..., allow_unvalidated_legacy=True)` as an explicit quarantine (cannot bypass validation without the flag; not used by engine/CLI).

**Required tests:** Migrated coverage + production import-path isolation tests green.

**Acceptance criteria:** Default path only; legacy modules not importable; legacy detector IDs not registered — **met**.

**Regression risks:** Test-only behavioral drift — mitigated by migrating assertions to rule-engine detectors.

**Deliverables:** Cleanup branch + doc updates.

---

## Suggested Sequencing

```mermaid
flowchart LR
    R1[SI-R1 Reporting / dual-path] --> R2[SI-R2 Config FP hardening]
    R2 --> R3[SI-R3 Context intelligence]
    R3 --> R4[SI-R4 Coverage rules]
    R3 --> R5[SI-R5 Correlation v2]
    R5 --> R6[SI-R6 Light dataflow]
    R4 --> R7[SI-R7 Performance]
    R5 --> R7
    R1 --> R8[SI-R8 Legacy cleanup]
```

---

## Non-Goals for This Roadmap

- Active validation of credentials against live services
- Exploitation or authenticated testing
- Replacing the candidate confirmation boundary with raw detector output
