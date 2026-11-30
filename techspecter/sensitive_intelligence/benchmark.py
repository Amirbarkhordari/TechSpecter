"""SI-R7 performance smoke benchmark harness.

Run locally::

    python -m techspecter.sensitive_intelligence.benchmark

Uses deterministic synthetic fixtures (no live credentials). Reports relative
elapsed times, fixture sizes, detector invocation counts, and finding counts.
Does not assert absolute timing thresholds (CI-safe when imported as helpers).
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import techspecter.crawler.discovery  # noqa: F401 — rebuild DiscoveryResult
from techspecter.models.discovery import DiscoveryResult, DownloadResult, Target
from techspecter.sensitive_intelligence.engine import SensitiveIntelligenceEngine

# Synthetic SendGrid-shaped tokens (not live credentials).
_SG_A = "SG.abcdefghijklmnopqrstuv.abcdefghijklmnopqrstuvwx"
_SG_B = "SG.zzzzzzzzzzzzzzzzzz.yyyyyyyyyyyyyyyyyyyy"


@dataclass(frozen=True, slots=True)
class BenchmarkCase:
    name: str
    content: str
    asset_count: int = 1


@dataclass(frozen=True, slots=True)
class BenchmarkResult:
    name: str
    bytes: int
    assets: int
    elapsed_ms: float
    findings: int
    detector_invocations: int
    detector_cache_hits: int
    snippets_deduped: int
    scan_completeness: str


def build_cases() -> list[BenchmarkCase]:
    """Deterministic synthetic fixtures for SI performance smoke."""
    small = f'const key = "{_SG_A}";\n'
    medium = "\n".join(
        [f'const cfg{i} = {{ token: "pad_{i}" }};' for i in range(200)]
        + [f'const key = "{_SG_A}";', 'password: "SuperSecret123!";'],
    )
    # Large minified-like single line (~1.2MB of padding + secret near start).
    large = f'var __cfg={{apiKey:"{_SG_A}",user:"deploy_bot_prod",password:"SuperSecret123!"}};' + (
        "a" * 1_200_000
    )
    overlapping = f'const config = {{ apiKey: "{_SG_A}", nested: {{ apiKey: "{_SG_A}" }} }};\n' * 30
    multi_asset_body = f'const key = "{_SG_B}";\n'
    return [
        BenchmarkCase("small", small),
        BenchmarkCase("medium", medium),
        BenchmarkCase("large_minified", large),
        BenchmarkCase("overlapping_snippets", overlapping),
        BenchmarkCase("multi_asset_template", multi_asset_body, asset_count=8),
    ]


def run_case(case: BenchmarkCase) -> BenchmarkResult:
    downloads = [
        DownloadResult(
            url=f"https://example.com/asset_{index}.js",  # type: ignore[arg-type]
            filename=f"asset_{index}.js",
            download_success=True,
            content=case.content,
        )
        for index in range(case.asset_count)
    ]
    discovery = DiscoveryResult(
        target=Target(
            url="https://example.com/",  # type: ignore[arg-type]
            original_url="https://example.com",
        ),
        downloads=downloads,
    )
    engine = SensitiveIntelligenceEngine()
    started = time.perf_counter()
    report = engine.build(discovery)
    elapsed_ms = (time.perf_counter() - started) * 1000
    metrics = report.work_metrics or {}
    return BenchmarkResult(
        name=case.name,
        bytes=len(case.content.encode("utf-8")) * case.asset_count,
        assets=case.asset_count,
        elapsed_ms=elapsed_ms,
        findings=len(report.findings),
        detector_invocations=int(metrics.get("detector_invocations", 0)),
        detector_cache_hits=int(metrics.get("detector_cache_hits", 0)),
        snippets_deduped=int(metrics.get("snippets_deduped", 0)),
        scan_completeness=report.scan_completeness,
    )


def run_all() -> list[BenchmarkResult]:
    return [run_case(case) for case in build_cases()]


def main() -> None:
    print("SI-R7 performance smoke benchmark")
    print("-" * 72)
    for result in run_all():
        print(
            f"{result.name:22} assets={result.assets:<2} "
            f"bytes={result.bytes:<10} elapsed_ms={result.elapsed_ms:8.1f} "
            f"findings={result.findings:<3} detect={result.detector_invocations:<5} "
            f"cache_hits={result.detector_cache_hits:<4} "
            f"deduped={result.snippets_deduped:<3} "
            f"status={result.scan_completeness}"
        )


if __name__ == "__main__":
    main()
