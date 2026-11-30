"""SI-R8 — production path isolation and legacy cleanup guarantees."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest

import techspecter.crawler.discovery  # noqa: F401
from techspecter.models.discovery import DiscoveryResult, DownloadResult, Target
from techspecter.sensitive_intelligence.candidates.correlation import CandidateCorrelator
from techspecter.sensitive_intelligence.engine import SensitiveIntelligenceEngine
from techspecter.sensitive_intelligence.registry import DetectorRegistry, default_detectors

_SI_ROOT = Path(__file__).resolve().parents[1] / "techspecter" / "sensitive_intelligence"

_REMOVED_MODULES = (
    "techspecter.sensitive_intelligence.detectors.secrets",
    "techspecter.sensitive_intelligence.detectors.credentials",
    "techspecter.sensitive_intelligence.detectors.comments",
    "techspecter.sensitive_intelligence.correlator",
)

_REMOVED_FILES = (
    _SI_ROOT / "detectors" / "secrets.py",
    _SI_ROOT / "detectors" / "credentials.py",
    _SI_ROOT / "detectors" / "comments.py",
    _SI_ROOT / "correlator.py",
)

_LEGACY_DETECTOR_IDS = frozenset(
    {
        "secret-detector",
        "credential-detector",
        "comment-detector",
    }
)

_PRODUCTION_RULE_ENGINE_IDS = frozenset(
    {
        "secrets-rule-engine",
        "credentials-rule-engine",
        "sensitive-config-rule-engine",
        "developer-artifacts-rule-engine",
    }
)


def test_removed_legacy_modules_are_not_importable() -> None:
    """Legacy detector/correlator modules must not exist as import targets."""
    for name in _REMOVED_MODULES:
        sys.modules.pop(name, None)
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module(name)


def test_removed_legacy_source_files_absent() -> None:
    """Legacy source files must be deleted from the package tree."""
    for path in _REMOVED_FILES:
        assert not path.exists(), f"legacy file still present: {path}"


def test_default_registry_uses_rule_engine_not_legacy_ids() -> None:
    """Default detector registration is rule-engine based."""
    ids = {detector.detector_id for detector in default_detectors()}
    assert _PRODUCTION_RULE_ENGINE_IDS.issubset(ids)
    assert ids.isdisjoint(_LEGACY_DETECTOR_IDS)


def test_engine_registry_excludes_legacy_detector_ids() -> None:
    """SensitiveIntelligenceEngine default path never registers legacy detectors."""
    engine = SensitiveIntelligenceEngine()
    ids = {detector.detector_id for detector in engine.registry.all()}
    assert ids.isdisjoint(_LEGACY_DETECTOR_IDS)
    assert _PRODUCTION_RULE_ENGINE_IDS.issubset(ids)
    assert "dataflow-light-secret-detector" not in ids


def test_engine_uses_candidate_correlator_not_legacy_module() -> None:
    """Production correlator is CandidateCorrelator from candidates.correlation."""
    engine = SensitiveIntelligenceEngine()
    assert isinstance(engine.correlator, CandidateCorrelator)
    assert engine.correlator.__class__.__module__ == (
        "techspecter.sensitive_intelligence.candidates.correlation"
    )


def test_production_scan_does_not_load_removed_legacy_modules() -> None:
    """Running the engine must not import deleted legacy modules."""
    for name in _REMOVED_MODULES:
        sys.modules.pop(name, None)

    discovery = DiscoveryResult(
        target=Target(
            url="https://example.com/",  # type: ignore[arg-type]
            original_url="https://example.com",
        ),
        downloads=[
            DownloadResult(
                url="https://example.com/app.js",  # type: ignore[arg-type]
                filename="app.js",
                download_success=True,
                content=(
                    'const uri = "mongodb://user:pass@localhost:27017/app";\n' "// TODO: rotate\n"
                ),
            ),
        ],
    )
    report = SensitiveIntelligenceEngine().build(discovery)
    assert report.summary.assets_analyzed >= 1
    for name in _REMOVED_MODULES:
        assert name not in sys.modules


def test_registry_factory_matches_detector_registry_default() -> None:
    """DetectorRegistry default factory matches default_detectors() contract."""
    registry = DetectorRegistry()
    assert {d.detector_id for d in registry.all()} == {d.detector_id for d in default_detectors()}
