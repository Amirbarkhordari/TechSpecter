# Sensitive Detector and Plugin Inventory

| Field | Value |
|---|---|
| Audit date | 2026-11-29 |
| Repository HEAD | `e1c422a` (`main`) |
| Source of truth | `techspecter/sensitive_intelligence/registry.py`, detectors, rules, analysis artifact analyzers |

Related: [SENSITIVE_INTELLIGENCE_AUDIT.md](SENSITIVE_INTELLIGENCE_AUDIT.md)

---

## 1. Default Registry Detectors (Executed)

`DetectorRegistry.default_detectors()` returns **12** detectors. All are executed by `SensitiveIntelligenceEngine.build` for every textual scan target.

| # | Registered name (`detector_id`) | Class | File | Category / finding_type | Method | Input | Output | Validation path | Confidence | Severity | FP controls | Tests | Limitations |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `secrets-rule-engine` | `RuleEngineDetector` | `rules/engine.py` | SECRETS / `SECRET` | Regex catalog `scan_category(SECRETS)` + optional validators | `str` content | `list[DetectorMatch]` | Full candidate spine | Rule base ± validator +3; then spine | Rule severity → calibrate | Placeholders/runtime/content contract/policies | `test_sensitive_rule_engine.py`, final regression | Regex-only; no AST |
| 2 | `credentials-rule-engine` | `RuleEngineDetector` | `rules/engine.py` | CREDENTIALS / `CREDENTIAL` | Regex catalog | `str` | `DetectorMatch` | Full spine | Same | Same | Same | Same + correlation tests | Field rules may emit identifiers that stay candidate_only |
| 3 | `sensitive-config-rule-engine` | `RuleEngineDetector` | `rules/engine.py` | SENSITIVE_CONFIGURATION / `SENSITIVE_CONFIG` | Regex catalog | `str` | `DetectorMatch` | Spine; internal-config policy | Same | Ceiling MEDIUM typical | Empty/runtime/template disqualifiers | Rule engine + final regression (`internal-hostname`) | Hostname/IP may FP on public infra names |
| 4 | `developer-artifacts-rule-engine` | `RuleEngineDetector` | `rules/engine.py` | DEVELOPER_ARTIFACTS / `COMMENT` | Regex catalog | `str` | `DetectorMatch` | Spine; developer policy | Same | Ceiling MEDIUM | Minimal disqualifiers | Rule engine | Comment noise volume |
| 5 | `entropy-secret-detector` | `EntropySecretDetector` | `detectors/entropy_secrets.py` | SECRET | Shannon entropy + base64 assignment heuristics | `str` | `DetectorMatch` | Full spine (generic-token policy) | Detector-assigned | Detector-assigned → calibrate | Weak/placeholder negatives; needs REALISTIC | Rule/context/value tests | Entropy ≠ proof; high FN if short secrets |
| 6 | `email-detector` | `EmailDetector` | `detectors/emails.py` | CONTACT / EMAIL | Regex `_scan_patterns` | `str` | `DetectorMatch` | Forced `CANDIDATE_ONLY` | Detector | Informational ceiling | Contact policy | `test_sensitive_intelligence.py`, final reporting | Not auto-confirmed |
| 7 | `phone-detector` | `PhoneDetector` | `detectors/phones.py` | CONTACT / PHONE | Regex | `str` | `DetectorMatch` | Candidate-only | Detector | Informational | Contact policy | Final FP corpus | FP on numeric IDs |
| 8 | `username-detector` | `UsernameDetector` | `detectors/usernames.py` | USERNAME (+ APPLICATION, ENVIRONMENT) | Regex | `str` | `DetectorMatch` | Candidate-only for USERNAME | Detector | Contact/username policies | Contact / field policies | Context + correlation | Overlaps credential username-field rules |
| 9 | `url-detector` | `UrlDetector` | `detectors/urls.py` | URL | Regex | `str` | `DetectorMatch` | Candidate-only | Detector | Informational | Contact | Final FP | Not security confirmation |
| 10 | `domain-detector` | `DomainDetector` | `detectors/domains.py` | DOMAIN / HOSTNAME | Regex | `str` | `DetectorMatch` | Candidate-only | Detector | Informational | Contact | Final FP | Overlaps internal-hostname config rules |
| 11 | `ip-detector` | `IpDetector` | `detectors/ips.py` | IP | Regex | `str` | `DetectorMatch` | Generic IPv4/IPv6 → candidate_only; config rules confirm internal-ip | Detector | Config MEDIUM when via rule | Generic IP gate | Final TP internal-ip | Dual path with `internal-ip` rule |
| 12 | `uuid-detector` | `UuidDetector` | `detectors/uuids.py` | UUID | Regex | `str` | `DetectorMatch` | Candidate-only | Detector | Informational | Contact | Final FP | Not secret |

Shared helper: `BaseSensitiveDetector._scan_patterns` builds evidence snippets (±30 characters) in `detectors/base.py`.

---

## 2. Rule Catalog (53 DetectionRule)

Source: `techspecter/sensitive_intelligence/rules/catalog.py` via `builtin_rules()`.

### 2.1 Secrets (22)

| rule_id | Severity | Confidence | Validator |
|---|---|---|---|
| `aws-access-key` | CRITICAL | 97 | `validate_aws_access_key` |
| `aws-secret-key` | CRITICAL | 96 | — |
| `google-api-key` | HIGH | 96 | — |
| `firebase-api-key` | HIGH | 92 | — |
| `stripe-secret-key` | CRITICAL | 97 | — |
| `github-token` | CRITICAL | 96 | `validate_github_token` |
| `gitlab-token` | CRITICAL | 95 | — |
| `azure-key` | CRITICAL | 92 | — |
| `twilio-key` | HIGH | 93 | — |
| `slack-token` | CRITICAL | 95 | — |
| `discord-token` | CRITICAL | 94 | — |
| `openai-key` | CRITICAL | 96 | — |
| `anthropic-key` | CRITICAL | 96 | — |
| `jwt-token` | HIGH | 94 | `validate_jwt_payload` |
| `bearer-token` | HIGH | 90 | — |
| `basic-auth-token` | HIGH | 92 | — |
| `session-token` | MEDIUM | 85 | — |
| `generic-api-key` | HIGH | 88 | — |
| `private-key` | CRITICAL | 98 | `validate_pem` |
| `certificate` | MEDIUM | 85 | `validate_pem` |
| `ssh-private-key` | CRITICAL | 98 | `validate_pem` |
| `gcp-service-account` | CRITICAL | 88 | — |

### 2.2 Credentials (13)

| rule_id | Severity | Confidence |
|---|---|---|
| `mongodb-uri` | CRITICAL | 95 |
| `postgresql-uri` | CRITICAL | 95 |
| `mysql-uri` | CRITICAL | 95 |
| `redis-uri` | HIGH | 93 |
| `ldap-credentials` | HIGH | 90 |
| `smtp-credentials` | HIGH | 90 |
| `username-field` | MEDIUM | 70 |
| `password-field` | CRITICAL | 92 |
| `client-id-field` | LOW | 72 |
| `client-secret-field` | CRITICAL | 92 |
| `db-user-field` | MEDIUM | 75 |
| `connection-string` | HIGH | 90 |
| `api-credentials` | MEDIUM | 80 |

### 2.3 Sensitive configuration (9)

| rule_id | Severity | Confidence |
|---|---|---|
| `internal-api-endpoint` | HIGH | 82 |
| `debug-endpoint` | HIGH | 84 |
| `staging-endpoint` | MEDIUM | 78 |
| `internal-ip` | MEDIUM | 80 |
| `internal-hostname` | MEDIUM | 76 |
| `db-host-field` | MEDIUM | 78 |
| `feature-flag` | LOW | 72 |
| `environment-config` | MEDIUM | 75 |
| `backup-endpoint` | MEDIUM | 77 |

### 2.4 Developer artifacts (9)

| rule_id | Severity | Confidence |
|---|---|---|
| `todo-comment` | INFORMATIONAL | 70 |
| `fixme-comment` | INFORMATIONAL | 75 |
| `hack-comment` | LOW | 78 |
| `bug-comment` | INFORMATIONAL | 72 |
| `note-comment` | INFORMATIONAL | 65 |
| `xxx-comment` | INFORMATIONAL | 68 |
| `stack-trace` | MEDIUM | 82 |
| `debug-marker` | LOW | 76 |
| `console-debug` | INFORMATIONAL | 68 |

Validators (`rules/validators.py`): `validate_jwt`, `validate_pem`, `validate_aws_access_key`, `validate_github_token`, `validate_jwt_payload`.

---

## Release Candidate note

SI-R1…SI-R8 are integrated on `release/sensitive-intelligence-rc1` (product version `1.0.0-rc1`). Production detectors are rule-engine + specialized detectors only; legacy modules below remain removed.

## 3. Legacy Detectors (Removed in SI-R8)

| detector_id | Class | Former file | Disposition |
|---|---|---|---|
| `secret-detector` | `SecretDetector` | `detectors/secrets.py` | **Removed** — replaced by `secrets-rule-engine` |
| `credential-detector` | `CredentialDetector` | `detectors/credentials.py` | **Removed** — replaced by `credentials-rule-engine` |
| `comment-detector` | `CommentDetector` | `detectors/comments.py` | **Removed** — replaced by `developer-artifacts-rule-engine` |

Tests migrated to rule-engine detectors (`test_sensitive_intelligence.py`). Isolation: `test_sensitive_legacy_cleanup.py`.

---

## 4. Legacy Correlation Helper (Removed in SI-R8)

| Symbol | Former file | Disposition |
|---|---|---|
| `correlate_credential_pairs` | `sensitive_intelligence/correlator.py` | **Removed** (was unused by engine) |
| Production correlator | `candidates/correlation.py` `CandidateCorrelator` | Active production path |

---

## 5. Parallel Artifact Analysis Path (Separate Pipeline)

Not part of `SensitiveIntelligenceEngine`, but can scan JS/text secrets via analysis CLI (`artifacts` / `sensitive`).

| Component | File | Role |
|---|---|---|
| `SensitiveArtifactExtractor` | `analysis/artifact/...` | Regex secret/config/build/debug categories + entropy |
| `SecretPatternAnalyzer` | analysis analyzers | `secret-pattern-analyzer` |
| `ApiKeyAnalyzer` | analysis analyzers | `api-key-analyzer` |
| Plugins | `plugins/builtin/artifact/secret_pattern.py`, `api_key.py` | Plugin wrappers |

**Contract inconsistency (verified):** artifact analyzers produce `Finding` objects for the analysis framework and **do not** pass through `SensitiveCandidateValidator`. Dual reporting paths can disagree.

---

## 6. Correlation Emitter

| Name | Class | Notes |
|---|---|---|
| `candidate-correlator` | Synthetic via `CandidateCorrelator._correlation_to_candidate` | Emits confirmed pair candidates with subtypes `correlated-*` |

Correlation types (only these five): `USERNAME_PASSWORD_PAIR`, `CLIENT_ID_SECRET_PAIR`, `AWS_ACCESS_KEY_SECRET_PAIR`, `TOKEN_AUTHORIZATION_PAIR`, `DATABASE_CREDENTIAL_SET`.

---

## 7. Inventory Counts

| Kind | Count |
|---|---|
| Default-executed detectors | **12** |
| Catalog rules | **53** |
| Legacy detectors present but disabled | **3** |
| Parallel artifact secret analyzers (approx.) | SecretPattern + ApiKey + extractor categories |
| Correlation types | **5** |

---

## 8. Duplicate / Overlap Notes

| Overlap | Detail |
|---|---|
| Entropy vs generic-api-key / high-entropy rules | Both may match high-entropy literals; tracker dedupes by type+subtype+hash |
| `IpDetector` vs `internal-ip` rule | Generic IP candidate_only; rule may confirm |
| `DomainDetector` vs `internal-hostname` | Contact candidate_only vs config confirmation |
| `UsernameDetector` vs `username-field` | Contact vs credential field |
| Legacy SecretDetector vs secrets-rule-engine | Same domain; legacy unused in production |
| Artifact SecretPatternAnalyzer vs SI engine | Independent pipelines |

---

## 9. Bypass and Non-Execution Summary

| Path | Bypasses candidate spine? | Executed in SI engine? |
|---|---|---|
| Default 12 detectors | No | Yes |
| Legacy Secret/Credential/Comment | N/A if unused | No |
| `FindingTracker.add_match` | **Yes** (legacy helper) | Only if called directly (tests) |
| Artifact analyzers/plugins | **Yes** (different framework) | No (analysis pipeline) |
| `correlate_credential_pairs` | Produces raw matches only | No |
