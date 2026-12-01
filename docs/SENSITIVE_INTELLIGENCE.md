# Secret & Sensitive Intelligence Engine (Phase 8)

Phase 8 delivers a production-grade **Secret & Sensitive Intelligence Engine** that passively analyzes assets already collected by TechSpecter. It does **not** perform vulnerability scanning, exploitation, active probing, or additional downloads.

## Architecture

```
DiscoveryPipeline.run()
  ├── AssetDiscoveryPipeline → AssetInventory (+ text_bodies)
  └── SensitiveIntelligenceEngine.build()
        ├── collect_text_assets()          # reuse downloaded assets only
        ├── extract_javascript_config_snippets()
        ├── DetectorRegistry → DetectorMatch (evidence only)
        │     (RuleEngineDetector + specialized detectors; SI-R6 optional)
        ├── SensitiveCandidateValidator
        │     ├── build SensitiveCandidate
        │     ├── ContextAnalyzer / ValueAnalyzer
        │     ├── positive / negative evidence
        │     └── SensitiveMatchQualityGate
        ├── CandidateCorrelator (candidates/correlation.py)
        ├── FindingTracker.add_confirmed_candidate (validated only)
        └── SensitiveIntelligenceReport
```

`DetectorMatch` is **not** automatically a confirmed finding. Confirmation requires the
candidate validation spine (`candidates/`).

### Candidate validation spine

| Module | Responsibility |
|--------|----------------|
| `candidates/models.py` | `SensitiveCandidate`, evidence enums, `ValueStrength`, `ContextKind`, `SensitiveCorrelation` |
| `candidates/builder.py` | `DetectorMatch` → candidate (+ credential name for correlation) |
| `candidates/content_contract.py` | Global metadata vs source-derived value separation |
| `candidates/context.py` | Static / runtime / empty / placeholder / docs / fixture / form context |
| `candidates/value.py` | Empty / placeholder / weak / runtime / provider / realistic classification |
| `candidates/placeholders.py` | Centralized placeholder normalization + detection |
| `candidates/runtime.py` | Centralized runtime / self / empty / form / template detection |
| `candidates/policies.py` | Detector-specific confirmation requirements (consume evidence, no re-parsing) |
| `candidates/correlation.py` | Candidate-scoped correlation (username/password, client, AWS, token, DB) |
| `candidates/severity.py` | Central confidence/severity calibration after validation/correlation |
| `candidates/validator.py` | Confirmation policy + negative-evidence precedence + SI-R2 multi-signal infrastructure policy |
| `candidates/infrastructure.py` | IP/hostname classification evidence for config candidates (SI-R2) |
| `candidates/quality_gate.py` | Final confirm / reject / candidate-only gate |
| `classification/` | Reusable IP (`ipaddress`) and hostname/CDN classifiers (SI-R2) |

**Flow:** detectors emit `DetectorMatch` → candidates are validated → eligible candidates are
correlated within the same asset/source/proximity scope → severity is calibrated → only
confirmed candidates enter `FindingTracker`.

### Metadata vs extracted content (data contract)

Rule/detector metadata is **not** secret content:

| Metadata (never a secret value) | Extracted content (source-derived) |
|--------------------------------|-------------------------------------|
| `rule_id`, `detector_id` | `raw_value` / matched span from the asset |
| `finding_type`, `subtype` | `analysis_value` (literal/secret payload) |
| `credential_category`, rule name | evidence snippet pointing at source text |
| `credential_name` (field label) | `credential_value` / analysis payload |

`credential_name` may support correlation, but it is never itself the secret.
Confirmation requires source-derived content evidence. Redacted display labels such as
`"{subtype} [redacted]"` are detector-facing safety markers and must not become the
confirmed finding value. `FindingTracker` persists a display form of the source-derived
payload and deduplicates by content identity.

**Correlation** is evidence, not automatic confirmation. Weak/placeholder/runtime pairs cannot
escalate to Critical merely because related fields are nearby. Strong pairs add
`CORRELATION` / `CREDENTIAL_PAIR` evidence and may emit a single deduplicated pair finding.

**Detector policies** declare minimum value strength, disqualifying negatives, candidate-only
allowance, and severity floors/ceilings per rule family (generic password, JWT/PEM/AWS,
internal config, contact). Policies do not duplicate JWT/PEM/AWS/GitHub/entropy validators.

### Package layout

| Module | Responsibility |
|--------|----------------|
| `models.py` | Finding types, categories, severity, confidence, report models |
| `candidates/` | Candidate validation spine (see above) |
| `rules/` | Extensible rule engine (`DetectionRule`, validators, catalog, `RuleEngine`) |
| `javascript_intel.py` | Extract `__NEXT_DATA__` / config objects via balanced structural scan (SI-R3) |
| `context_window.py` | Bounded expandable evidence windows beyond legacy ±30/±40 (SI-R3) |
| `structural.py` | Lightweight brace-balanced object + nested property walker (not a full AST) |
| `classification/` | IP/hostname classifiers (SI-R2) |
| `candidates/correlation.py` | Production `CandidateCorrelator` (SI-R5) |
| `registry.py` | Pluggable detector registration |
| `engine.py` | Orchestration |
| `tracker.py` | Deduplicate confirmed findings only |
| `report.py` | Full CLI section: **Secret & Sensitive Intelligence** |
| `cli_display.py` | Fingerprint CLI filtering and concise rendering |
| `display_utils.py` | Safe Rich markup escaping for evidence output |

## Rule engine

Rules are declarative and extensible. Each `DetectionRule` includes:

| Field | Purpose |
|-------|---------|
| `rule_id` | Stable identifier |
| `name` | Human-readable name |
| `category` | `secrets`, `credentials`, `sensitive_configuration`, `developer_artifacts` |
| `pattern` | Compiled regular expression |
| `severity` | `critical`, `high`, `medium`, `low`, `informational` |
| `confidence` | Base confidence score (0–100) |
| `description` | What was found |
| `recommendation` | Remediation guidance |
| `validator` | Optional callable to reduce false positives |

Add a rule without modifying the engine:

```python
from techspecter.sensitive_intelligence.rules.engine import RuleEngine
from techspecter.sensitive_intelligence.rules.models import DetectionRule, RuleCategory

engine = RuleEngine()
engine.register(my_rule)
```

Built-in catalog: `techspecter/sensitive_intelligence/rules/catalog.py` (40+ rules).

## Supported categories

### Secrets

AWS keys, Google/Firebase API keys, GitHub/GitLab tokens, Azure keys, Stripe/Twilio/Slack/Discord/OpenAI/Anthropic keys, JWT, bearer/basic/session tokens, PEM/RSA/SSH private keys, certificates, GCP service accounts, generic API keys, high-entropy secrets.

### Credentials

MongoDB/PostgreSQL/MySQL/Redis/LDAP/SMTP URIs, hardcoded usernames/passwords, connection strings, correlated username/password pairs.

### Sensitive configuration

Internal/admin/debug/staging/backup endpoints, internal IPs and hostnames, feature flags, environment configuration (`process.env`, `REACT_APP_*`).

### Developer artifacts

TODO, FIXME, BUG, HACK, NOTE, XXX, stack traces, debug markers, `console.debug` statements.

## JavaScript intelligence

The engine recursively inspects extracted configuration from:

- `window.__NEXT_DATA__`
- `window.__INITIAL_STATE__`
- `window.__ENV__`
- `window.config`
- `runtimeConfig`
- `process.env.*`

Extracted JSON values are scanned for sensitive keys and secret-like values.

## Evidence model

Every confirmed SI finding includes:

- Category, finding type, subtype, severity, confidence, confidence level
- Source file, relative path, asset ID, line number, column, byte offset
- Matched pattern, matched value (redacted for secrets/credentials), evidence snippet
- Rule metadata (`rule_id`, `rule_name`, description, recommendation)
- `detection_path` (`sensitive_intelligence_engine`)
- `validation_status` (`confirmed` for tracker-emitted findings)
- Positive/negative evidence summaries (enum values, not raw payloads)
- Correlation IDs/types when present

### Detection vs validation (SI-R1)

| Concept | Meaning |
|---|---|
| Detection | A detector emitted a `DetectorMatch` (raw evidence only) |
| Candidate validation | Context/value/policy/quality-gate confirmation spine |
| Confirmed finding | Passed validation and entered `FindingTracker` via `add_confirmed_candidate` |
| Unvalidated finding | Produced without the SI spine (legacy bypass or artifact pipeline) |

**Raw `DetectorMatch` ≠ confirmed finding.**

### Dual detection paths

1. **Sensitive Intelligence Engine** (`sensitive_intelligence_engine`) — discovery-integrated / `sensitive-intelligence` CLI. Findings that reach reports are `validation_status=confirmed` after the candidate spine.
2. **Analysis Artifact Pipeline** (`analysis_artifact_pipeline`) — `artifacts` / `sensitive` analysis analyzers (`SecretPatternAnalyzer`, `ApiKeyAnalyzer`, etc.). Findings are explicitly labeled `validation_status=unvalidated` and `si_candidate_validated=false`. They are **not** SI-confirmed.

### Redaction guarantees and limitations

- Secret/credential `matched_value` uses `redact_secret_for_display`.
- Evidence snippets for secret-like categories are sanitized (`sanitize_evidence_snippet`) so neighboring literals/JWTs/provider shapes are scrubbed.
- Artifact secret references no longer export raw payloads via `metadata.value` or evidence snippets.
- Limitations: non-secret categories (config/developer/contact) may still show plaintext values by design; redaction is not a substitute for access control on report files.

### Legacy `FindingTracker.add_match` (quarantined)

Deprecated production bypass retained for controlled compatibility tests only.
Callers must pass `allow_unvalidated_legacy=True`. Without the flag, `add_match`
raises `RuntimeError`. Records created this way are labeled
`validation_status=unvalidated` and never become SI-confirmed findings.
`SensitiveIntelligenceEngine` does not call this API.

### SI-R8 legacy cleanup

Removed (unused; never default-registered / never production-imported):

| Removed | Replacement |
|---|---|
| `detectors/secrets.py` (`SecretDetector`) | `secrets-rule-engine` (`RuleEngineDetector`) |
| `detectors/credentials.py` (`CredentialDetector`) | `credentials-rule-engine` |
| `detectors/comments.py` (`CommentDetector`) | `developer-artifacts-rule-engine` |
| `correlator.py` (`correlate_credential_pairs` + re-export) | `candidates.correlation.CandidateCorrelator` |

Production import-path guarantees are asserted in
`tests/test_sensitive_legacy_cleanup.py`.

### Infrastructure classification (SI-R2)

Sensitive configuration heuristics for IPs/hostnames use reusable classifiers under
`sensitive_intelligence/classification/` and multi-signal confirmation in
`candidates/infrastructure.py` + `candidates/validator.py` (`_policy_internal_config`).

**IP classes (`classify_ip`, via `ipaddress`):**

| Class | Behavior |
|---|---|
| Private RFC1918 (`10/8`, `172.16/12`, `192.168/16`) | Confirmable when infrastructure/config assignment corroboration exists |
| Public | Not confirmed as internal infrastructure |
| Loopback / link-local / unspecified / multicast / reserved / documentation / CGNAT | Not confirmed without strong infrastructure context; typically `candidate_only` |
| IPv6 | Loopback/`::1` and documentation (`2001:db8::/32`) classified; ULA treated as private-like. Generic IPv6 is not expanded into new detector rules in SI-R2 |

**Hostname classes (`classify_hostname`):**

| Class | Behavior |
|---|---|
| Internal TLD (`.internal`, `.corp`, `.lan`, …) | Strong internal signal; confirmable with light corroboration |
| Local TLD (`.local`, `localhost`) | Requires URL/config assignment or multi-label development host (e.g. `next.time.local`) |
| CDN / hosting provider suffixes | Negative evidence (`cdn_or_hosting_context`); not confirmed as internal exposure |
| Public DNS-like hosts | Not auto-confirmed as internal hostnames |
| Single-label | Ambiguous; not confirmed without infrastructure context |

**Multi-signal confirmation:** network rules (`internal-ip`, `internal-hostname`, `staging-endpoint`, `db-host-field`) require independent positive evidence (private IP / internal hostname **and** infrastructure or configuration assignment). Weak lexical matches alone do not become high-severity findings; severity ceiling remains **MEDIUM**. Insufficient context yields `candidate_only` rather than silent confirmation.

**Path/pattern markers** (`internal-api-endpoint`, `debug-endpoint`, `backup-endpoint`, `environment-config`, `feature-flag`) keep marker-style confirmation (not hostname/IP classification).

**Limitations:** classification reduces common CDN/public/false-positive classes; it does not claim zero false positives on all real-world bundles. IPv6 detector coverage beyond classification helpers is unchanged.

### Context intelligence (SI-R3)

SI-R3 improves assignment/object understanding **without** a full JavaScript AST and **without** treating wider context as confirmation.

**Evidence windows (`context_window.build_evidence_window`):**
- Prefer containing line(s) (±1 surrounding line by default).
- Fallback character radius **160** (replacing legacy ±30/±40), capped at **480** snippet chars.
- Asset scan soft-cap **2_000_000** chars; match offsets/line/column preserved.

**Structural extraction (`structural.py` + `javascript_intel.py`):**
- Balanced `{...}` extraction with awareness of quotes, escapes, line/block comments, and template literals (interpolation is not treated as a resolved secret).
- Nested string-property walking for minified / unquoted-key objects (depth ≤ 32, nodes ≤ 8000, object ≤ 500k chars).
- `__NEXT_DATA__` from JS assignment **and** `<script id="__NEXT_DATA__">` JSON tags.
- Simple destructuring `const { a, b } = source` recognized as names-only markers (no invented values).
- `process.env.*` remains name-only (not literal secrets).

**Evidence distinctions:**
- `NESTED_OBJECT_PROPERTY` / `STRUCTURAL_ASSIGNMENT` — structural key:value association.
- `UNRESOLVED_REFERENCE` — runtime/destructure without literal RHS (hard-reject for confirmation).
- `WEAK_TEXTUAL_PROXIMITY` — nearby sensitive words without structural assignment (does not escalate).

**Context extraction ≠ confirmation.** Detector matches still pass the candidate-validation spine. SI-R1/SI-R2 guarantees remain mandatory.

**Unsupported / deferred:** full AST; unrestricted dataflow (SI-R6); cross-asset correlation graphs (SI-R5); complete ES language coverage (regex literals as comments, exotic unicode escapes, etc. fail safely).

**Coverage matrix mapping (executed in `tests/test_sensitive_context_intelligence.py`):**
| ID | Scenario | Test | Status |
|---|---|---|---|
| M1 | Template interpolation vs static secret | `test_m1_template_literal_interpolation_not_confirmed`, `test_m1_static_literal_secret_remains_detectable` | Covered |
| M2 | Concatenated `"sk_" + "live_..."` | `test_m2_concatenated_string_secret_behavior` | Covered (incomplete joins not confirmed; SI-R4 may confirm complete known shapes) |
| M9 | Large minified single-line provenance | `test_m9_large_minified_single_line_preserves_line_provenance` | Covered |

### Detection coverage expansion (SI-R4)

SI-R4 adds narrowly scoped, documented provider formats and bounded reconstruction helpers. **Decode/concat/prefix recognition is not confirmation.**

**New / extended catalog formats:**
| Format | Notes |
|---|---|
| SendGrid `SG.….…` | New `sendgrid-key` + validator |
| Shopify `shpat_` / `shpca_` / `shpss_` | New `shopify-token` |
| npm `npm_` | New `npm-token` |
| Hugging Face `hf_` | New `huggingface-token` |
| DigitalOcean `dop_v1_` | New `digitalocean-token` |
| Stripe `rk_(live\|test)_`, `whsec_` | Extended / new webhook rule |
| OpenAI `sk-proj-…` | Extended beside legacy `T3BlbkFJ` shape |
| Slack `xoxe-` | Extended charset class |
| AWS `ASIA…` | Extended beside `AKIA` |

**Encoding (bounded):** assignment-bound base64 / URL / JSON-escape decode, depth **1**, max encoded **8192** chars, max decoded **4096** chars; only emits when decoded text matches `known_shapes`.

**Split secrets:** same-expression adjacent quoted literals only (`"a"+"b"`); max **4** fragments / **512** combined chars; no `process.env` / variable tracking (SI-R6).

**Entropy:** still supporting evidence (MEDIUM ceiling via generic-token policy); UUID / hex hash / build-id assignments excluded.

**Placeholder policy:** provider-prefixed documentation markers (`CHANGEME`, `PLACEHOLDER`, repeated `EXAMPLEEXAMPLE`, …) reject structured confirmation so placeholders do not become CRITICAL.

**Deferred:** unrestricted dataflow (SI-R6), unicode-only M3 beyond JSON-escape, speculative custom prefixes without documented formats, live API validation.

### Correlation expansion (SI-R5)

SI-R5 extends `CandidateCorrelator` beyond same-asset ±8-line proximity. **Correlation enriches evidence; it does not replace candidate validation or quality gates.**

| Relationship | Behavior |
|---|---|
| Same-asset proximity | Existing ±8-line pairs (unchanged semantics) |
| Same-object membership | SI-R3 object spans + equal parent path; works beyond ±8 lines; nested siblings stay isolated |
| Cross-asset same target | Exact `scheme://host:port` match with the authorized target only; username/password, client id/secret, AWS pairs; stricter HIGH severity / lower confidence contribution |
| Source-map provenance | Explicit `sourceMappingURL` / map `file` links only; stamps provenance; does **not** materialize credential findings |

**Target isolation:** different registrable domains, subdomains, or ports do not correlate. Missing/ambiguous scope disables cross-asset pairing. Scan sessions are independent (`build()` has no global graph).

**Safety:** weak/placeholder pairs stay non-CRITICAL; one confirmed neighbor cannot promote an unvalidated candidate; scan-content digests prevent false proximity across structural snippet blobs; correlation IDs are deterministic content hashes; cross-asset role/pair counts are bounded (`MAX_CROSS_ASSET_PER_ROLE` / `MAX_CROSS_ASSET_PAIRS`).

**Tests:** `tests/test_sensitive_correlation_expansion.py` (plus existing correlation/policy suites).

**Deferred to later phases:** multi-hop object graphs / cross-session correlation (SI-R7+), inventing provenance without map metadata.

### Dataflow-light recovery (SI-R6, experimental)

SI-R6 is **optional and default-off**. Enable via:

- `SensitiveIntelligenceEngine(enable_dataflow_light=True)`
- `DiscoveryPipelineConfig(enable_dataflow_light=True)`
- CLI: `techspecter sensitive-intelligence URL --enable-dataflow-light`

When enabled, `DataflowLightSecretDetector` resolves only unambiguous **same-function / same-block** literal aliases and alias+literal concatenations that match `known_shapes`. Pure `"a"+"b"` joins remain SI-R4-only (no duplicate recoveries).

| Supported | Rejected |
|---|---|
| `const x = "SG.…"; const token = x` | `process.env` / `import.meta.env` / `window.*` |
| `const p = "SG."; const t = p + "…"` | Function calls, templates, unresolved ids |
| `const` / `let` block scope; `var` function scope (approx.) | Cross-function / cross-asset aliases |
| | Reassignment, ambiguous redefs, cycles, use-before-decl |

Evidence: `LOCAL_LITERAL_ALIAS` / `LOCAL_ALIAS_CONCAT` (weaker alone). Candidate validation remains mandatory. Bounds documented in `dataflow_light.py`.

**Tests:** `tests/test_sensitive_dataflow_light.py` (M7 alias; M2 incomplete concat still rejected).

**Deferred:** full JS scope/AST, interprocedural/dataflow across modules (SI-R8 cleanup).

### Performance and scalability (SI-R7)

SI-R7 bounds multi-detector scan cost without weakening detection or validation.

| Mechanism | Behavior |
|---|---|
| Scan-target digest dedupe | Within one asset, identical body/snippet blobs are scanned once (body first) |
| `ScanWorkIndex` | Caches `detector.detect` by `(detector_id, digest)` for one asset only; cleared per asset |
| Size guards | Max scan target 2_000_000 chars (truncate + `scan_completeness=partial`); unique snippet cap 96 |
| Correlation budgets | Same-asset role lists ≤100, pairs ≤500; DB triples ≤200; cross-asset budgets unchanged |
| Parallelism | **Not implemented** — sequential asset processing retained |

Reports expose additive fields: `scan_completeness`, `scan_diagnostics`, `work_metrics` (`detector_invocations`, `snippets_deduped`, …). Candidate validation remains mandatory. SI-R6 stays default-off.

**Benchmark:** `python -m techspecter.sensitive_intelligence.benchmark` (synthetic fixtures; relative timings; no absolute CI thresholds).

**Tests:** `tests/test_sensitive_performance.py`.

## Validation

Optional validators in `rules/validators.py`:

- JWT structure and header decode
- PEM private key / certificate headers
- AWS access key format
- GitHub token format

Validated matches receive a small confidence boost; invalid matches are discarded.

## Reporting

### JSON export contract (`ReportSensitiveFinding`)

Existing fields remain. SI-R1 adds optional explanation/provenance fields:

`category`, `rule_id`, `rule_name`, `description`, `recommendation`, `detection_path`, `validation_status`, `positive_evidence`, `negative_evidence`, `correlation_ids`, `correlation_types`, `relative_paths`.

Missing optional values serialize as `null` / empty lists and must not crash consumers.

### Default CLI output

The **Secret & Sensitive Intelligence** section uses dot-aligned summaries:

```
Secrets ..................... 0
Credentials ................. 0
Sensitive Configuration ..... 3
Developer Artifacts ......... 0
```

Findings are **grouped by category** with compact list entries, followed by **Detailed Findings** blocks containing severity, confidence, source file, asset ID, line number, matched value, context snippet, and recommendation.

Values are normalized (trimmed, control characters removed, max 100 characters with `...` truncation). Duplicate findings are merged with occurrence count and affected files.

### Asset Inventory CLI

Fingerprint scans show a concise asset summary by default. Use `--show-assets` or `--verbose` to print the full asset table. Failed downloads are grouped by reason (404, 403, Timeout, Connection Error, etc.).

### Security Summary

When sensitive findings exist, the Security Summary section reports them instead of printing "No passive security findings reported."

### Fingerprint CLI

The fingerprint command shows security-relevant findings only (secrets, credentials, sensitive configuration, security-related developer markers). Contact information (emails, phones, domains) is hidden from the fingerprint CLI but preserved in export models.

## Performance

- Reuses `AssetInventory.text_bodies` and existing downloads — no re-fetching
- Skips binary assets (images, fonts, WASM)
- Deduplicates identical values across files

## Testing

| Test file | Coverage |
|-----------|----------|
| `tests/test_sensitive_intelligence.py` | Rule-engine detectors, tracker dedupe, engine, export (SI-R8 migrated) |
| `tests/test_sensitive_legacy_cleanup.py` | SI-R8 production path isolation / removed legacy modules |
| `tests/test_sensitive_rc1_integration.py` | SI RC1 integrated synthetic E2E corpus (TP/FP/correlation/partial) |
| `tests/test_sensitive_rule_engine.py` | Rule engine, validators, JS intel, correlation |
| `tests/test_sensitive_candidate_validation.py` | Candidate spine confirmation / rejection |
| `tests/test_sensitive_context_value_analysis.py` | Context and value analyzers |
| `tests/test_sensitive_correlation_policies.py` | Correlation + detector policies + severity |
| `tests/test_sensitive_final_regression.py` | Phase 5 final FP/TP/correlation/reporting corpus |
| `tests/test_fingerprint_cli_display.py` | Fingerprint CLI filters |
| `tests/test_cli_report_rendering.py` | CLI summaries, grouping, value trimming, security summary |

Run:

```bash
python -m pytest tests/test_sensitive_*.py tests/test_generic_sensitive_evidence_contracts.py -q
python -m techspecter.sensitive_intelligence.benchmark
```

**Release Candidate:** SI-R1…SI-R8 are integrated on `release/sensitive-intelligence-rc1` (product version remains `1.0.0-rc1`). Not merged to `main` until human release review.

### Real-world validation lessons (Phase 5 Step 5)

Passive live checks against public sites reinforced that:

- Relative / schemeless asset URLs must be resolved or skipped before download — never passed to the HTTP client.
- Framework identifiers such as bare `NODE_ENV` in React/Next warning strings are not environment configuration findings; structured `process.env.*` / `import.meta.env.*` / `NODE_ENV="…"` assignments remain in scope.
- Internal hostnames (for example `*.local` development domains) and RFC1918 addresses in public assets can be legitimate medium-severity configuration findings.

CLI: `techspecter sensitive-intelligence <url> [--json] [--output path]`.

## Limitations

- No active secret validation (revocation checks) — passive pattern matching only
- Legacy `techspecter sensitive` artifact analyzers remain separate from this engine
- SARIF/HTML export wiring for sensitive findings is prepared but not fully integrated into `ReportEngine`
- Entropy-based detection may still produce low-confidence findings on minified bundles
- Not every false positive class is eliminated; detector-specific edge cases remain
- Dynamic runtime-only secrets and assets that cannot be downloaded are out of scope
- Coverage is not universal across all technologies or configuration styles
- Non-secret category evidence windows (e.g. `internal-hostname`) may retain adjacent literals; secret/credential categories sanitize evidence
- SI-R7 unique-snippet caps can mark `scan_completeness=partial` on snippet-heavy assets
- SI-R6 dataflow-light remains experimental and default-off

## Related docs

- [Asset Discovery](ASSET_DISCOVERY.md) — upstream asset pipeline (Phase 7.1)
- [Technology Intelligence](TECHNOLOGY_INTELLIGENCE.md) — sibling Phase 7.2 module
