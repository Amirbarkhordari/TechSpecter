"""Structural coverage tests for built-in version extractors."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from techspecter.versioning.extractors.base import PatternVersionExtractor
from techspecter.versioning.registry import VersionExtractorRegistry

FINGERPRINT_DIR = Path(__file__).resolve().parent.parent / "techspecter" / "fingerprints"


def _fingerprint_ids() -> set[str]:
    return {
        path.stem
        for path in FINGERPRINT_DIR.glob("*.json")
        if path.stem != "schema"
    }


def test_every_extractor_matches_a_fingerprint() -> None:
    """Each registered extractor's technology_id must have a fingerprint JSON."""
    registry = VersionExtractorRegistry()
    fingerprints = _fingerprint_ids()
    missing = sorted(registry.supported_technology_ids - fingerprints)
    assert not missing, f"extractors without fingerprint JSON: {missing}"


def test_pattern_extractors_are_well_formed() -> None:
    """Every pattern extractor must compile and capture exactly one group."""
    registry = VersionExtractorRegistry()
    seen: set[str] = set()
    for technology_id in sorted(registry.supported_technology_ids):
        extractor = registry.get(technology_id)
        assert extractor is not None
        if technology_id in seen:
            continue
        seen.add(technology_id)
        if not isinstance(extractor, PatternVersionExtractor):
            continue
        assert extractor.content_markers, f"{technology_id}: empty content_markers"
        for label, pattern_set in (
            ("patterns", extractor.patterns),
            ("filename_patterns", extractor.filename_patterns),
        ):
            for item in pattern_set:
                compiled = item.pattern
                assert compiled.groups == 1, (
                    f"{technology_id} {label} {item.pattern.pattern}: "
                    f"expected exactly 1 capture group, got {compiled.groups}"
                )


@pytest.mark.parametrize(
    "technology_id",
    sorted(_fingerprint_ids()),
)
def test_fingerprint_technologies_with_runtime_constants_resolve(technology_id: str) -> None:
    """Spot-check representative extractors resolve a known version end-to-end."""
    known_cases: dict[str, tuple[str, str]] = {
        "alpine": ('Alpine.version="3.14.1"', "3.14.1"),
        "angularjs": ("angular.version={full:\"1.8.3\"}", "1.8.3"),
        "axios": ('axios.VERSION="1.6.8"', "1.6.8"),
        "backbone": ('Backbone.VERSION="1.6.2"', "1.6.2"),
        "bulma": ("bulma@1.0.2", "1.0.2"),
        "chartjs": ('Chart.version="4.4.3"', "4.4.3"),
        "ckeditor": ('CKEDITOR.version="4.24.0"', "4.24.0"),
        "codemirror": ('CodeMirror.version="5.65.16"', "5.65.16"),
        "corejs": ("core-js@3.36.1", "3.36.1"),
        "d3": ('d3.version="7.9.0"', "7.9.0"),
        "dayjs": ('dayjs.VERSION="1.11.11"', "1.11.11"),
        "echarts": ('echarts.version="5.5.0"', "5.5.0"),
        "ember": ('Ember.VERSION="5.8.0"', "5.8.0"),
        "esbuild": ("esbuild@0.20.2", "0.20.2"),
        "foundation": ('Foundation.version="6.7.5"', "6.7.5"),
        "highcharts": ('Highcharts.version="11.3.0"', "11.3.0"),
        "highlightjs": ("highlight.js/11.9.0", "11.9.0"),
        "inferno": ('Inferno.version="9.0.0"', "9.0.0"),
        "lodash": ('LODASH_VERSION="4.17.21"', "4.17.21"),
        "moment": ('moment.version="2.30.1"', "2.30.1"),
        "pixijs": ('PIXI.VERSION="8.1.0"', "8.1.0"),
        "preact": ("preact@10.20.1", "10.20.1"),
        "quill": ('Quill.VERSION="2.0.2"', "2.0.2"),
        "reactdom": ('ReactDOM.version="18.2.0"', "18.2.0"),
        "solidjs": ("solid-js@1.8.17", "1.8.17"),
        "svelte": ("svelte@4.2.12", "4.2.12"),
        "threejs": ("three@0.163.0", "0.163.0"),
        "tinymce": ('tinymce.majorVersion="7.0"', "7.0"),
        "uikit": ('UIkit.version="3.21.6"', "3.21.6"),
        "underscore": ('_.VERSION="1.13.6"', "1.13.6"),
    }
    case = known_cases.get(technology_id)
    if case is None:
        pytest.skip(f"no structural spot-check defined for {technology_id}")

    from techspecter.versioning.engine import (
        JavaScriptResourceContent,
        VersionDetectionEngine,
    )

    content, expected = case
    engine = VersionDetectionEngine()
    resources = [
        JavaScriptResourceContent(
            url=f"https://example.com/{technology_id}.js",
            filename=f"{technology_id}.js",
            content=content,
        ),
    ]
    detected = engine.detect_for_technology(technology_id, resources)
    assert detected is not None, f"{technology_id}: no version detected"
    assert detected.version == expected
