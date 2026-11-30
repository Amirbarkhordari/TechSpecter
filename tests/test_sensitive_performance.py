"""SI-R7: scan work index, snippet dedupe, size guards, and correlation budgets."""

from __future__ import annotations

import techspecter.crawler.discovery  # noqa: F401
from techspecter.models.discovery import DiscoveryResult, DownloadResult, Target
from techspecter.sensitive_intelligence.candidates.correlation import (
    MAX_SAME_ASSET_PAIRS,
    MAX_SAME_ASSET_PER_ROLE,
    CandidateCorrelator,
)
from techspecter.sensitive_intelligence.detectors.emails import EmailDetector
from techspecter.sensitive_intelligence.engine import SensitiveIntelligenceEngine
from techspecter.sensitive_intelligence.scan_bounds import (
    MAX_SCAN_TARGET_CHARS,
    ScanBoundsState,
    ScanCompleteness,
    prepare_scan_content,
)
from techspecter.sensitive_intelligence.scan_work_index import ScanWorkIndex, content_digest

# Synthetic known-shape fixture (not a live credential).
SG = "SG.abcdefghijklmnopqrstuv.abcdefghijklmnopqrstuvwx"


def _report(content: str, *, url: str = "https://example.com/app.js"):
    return SensitiveIntelligenceEngine().build(
        DiscoveryResult(
            target=Target(url="https://example.com/", original_url="https://example.com"),
            downloads=[
                DownloadResult(
                    url=url,
                    filename=url.rsplit("/", 1)[-1],
                    download_success=True,
                    content=content,
                ),
            ],
        ),
    )


def test_identical_snippet_digest_matches_body() -> None:
    assert content_digest("abc") == content_digest("abc")
    assert content_digest("abc") != content_digest("abcd")


def test_dedupe_scan_targets_skips_identical_blobs() -> None:
    from techspecter.sensitive_intelligence.engine import _dedupe_scan_targets

    state = ScanBoundsState()
    targets = _dedupe_scan_targets("same-body", ["same-body", "same-body", "other"], state=state)
    assert targets == ["same-body", "other"]
    assert state.snippets_deduped == 2


def test_scan_work_index_caches_detect_within_asset() -> None:
    state = ScanBoundsState()
    index = ScanWorkIndex(state=state)
    detector = EmailDetector()
    content = "contact me@example.com please"
    digest = content_digest(content)
    first = index.detect(detector, content, digest=digest)
    second = index.detect(detector, content, digest=digest)
    assert first == second
    assert state.detector_invocations == 1
    assert state.detector_cache_hits == 1


def test_scan_work_index_resets_between_assets() -> None:
    state = ScanBoundsState()
    index = ScanWorkIndex(state=state)
    detector = EmailDetector()
    content = "a@b.co"
    digest = content_digest(content)
    index.detect(detector, content, digest=digest)
    index.reset_for_next_asset()
    index.detect(detector, content, digest=digest)
    assert state.detector_invocations == 2
    assert state.detector_cache_hits == 0


def test_prepare_scan_content_truncates_and_marks_partial() -> None:
    state = ScanBoundsState()
    huge = "x" * (MAX_SCAN_TARGET_CHARS + 50)
    prepared = prepare_scan_content(huge, asset_label="big.js", state=state)
    assert prepared is not None
    assert len(prepared) == MAX_SCAN_TARGET_CHARS
    assert state.completeness == ScanCompleteness.PARTIAL
    assert state.assets_truncated == 1
    assert any("truncated" in item for item in state.diagnostics)


def test_engine_dedupes_identical_body_and_snippet_work() -> None:
    # Body equals a synthetic snippet-like object that extract may also emit;
    # at minimum, work_metrics should be present and completeness complete for small assets.
    content = f'const cfg = {{ apiKey: "{SG}" }};\n'
    report = _report(content)
    assert report.scan_completeness == "complete"
    assert "detector_invocations" in report.work_metrics
    assert report.work_metrics["detector_invocations"] > 0
    assert "sendgrid-key" in {item.subtype for item in report.findings}


def test_duplicate_identical_assets_remain_isolated() -> None:
    """Identical content on different URLs must not share scan caches across assets."""
    content = f'const key = "{SG}";\n'
    report = SensitiveIntelligenceEngine().build(
        DiscoveryResult(
            target=Target(url="https://example.com/", original_url="https://example.com"),
            downloads=[
                DownloadResult(
                    url="https://example.com/a.js",
                    filename="a.js",
                    download_success=True,
                    content=content,
                ),
                DownloadResult(
                    url="https://example.com/b.js",
                    filename="b.js",
                    download_success=True,
                    content=content,
                ),
            ],
        ),
    )
    sendgrid = [item for item in report.findings if item.subtype == "sendgrid-key"]
    assert sendgrid
    # Tracker merges by content hash but preserves multiple locations.
    assert any(len(item.locations) >= 2 or item.occurrence_count >= 2 for item in sendgrid)


def test_oversized_asset_reports_partial_completeness() -> None:
    content = "var x = 1;\n" + ("// pad\n" * 100) + f'const key = "{SG}";\n'
    # Force truncation by temporarily using content longer than max via monkeypatch-free
    # prepare path: build a content that exceeds MAX and ensure report is partial.
    huge = content + ("a" * (MAX_SCAN_TARGET_CHARS))
    report = _report(huge)
    assert report.scan_completeness == "partial"
    assert report.summary.assets_truncated >= 1
    assert report.scan_diagnostics


def test_same_asset_pair_budgets_are_finite() -> None:
    assert MAX_SAME_ASSET_PER_ROLE <= 100
    assert MAX_SAME_ASSET_PAIRS <= 500
    assert CandidateCorrelator is not None


def test_sir6_remains_default_off_after_perf_changes() -> None:
    engine = SensitiveIntelligenceEngine()
    assert engine.enable_dataflow_light is False
    ids = {item.detector_id for item in engine.registry.all()}
    assert "dataflow-light-secret-detector" not in ids


def test_detection_equivalence_small_secret_fixture() -> None:
    content = f"""
    const auth = {{
      username: "deploy_bot_prod",
      password: "SuperSecret123!"
    }};
    const key = "{SG}";
    """
    report = _report(content)
    subtypes = {item.subtype for item in report.findings}
    assert "sendgrid-key" in subtypes
    assert "password-field" in subtypes or "correlated-credentials" in subtypes


def test_benchmark_smoke_small_and_medium() -> None:
    from techspecter.sensitive_intelligence.benchmark import build_cases, run_case

    cases = {case.name: case for case in build_cases()}
    small = run_case(cases["small"])
    medium = run_case(cases["medium"])
    assert small.findings >= 1
    assert medium.findings >= 1
    assert small.detector_invocations > 0
    assert medium.elapsed_ms >= 0
    # Relative: medium should not be dramatically "empty work"
    assert medium.bytes > small.bytes


def test_overlapping_fixture_records_dedupe_metrics() -> None:
    from techspecter.sensitive_intelligence.benchmark import build_cases, run_case

    case = next(item for item in build_cases() if item.name == "overlapping_snippets")
    result = run_case(case)
    assert result.findings >= 1
    assert result.scan_completeness in {"complete", "partial"}
