"""JavaScript configuration object extraction for sensitive intelligence.

SI-R3 replaces fragile non-greedy ``.*?`` object captures with bounded balanced
brace extraction and nested property walking. This is intentionally not a full
JavaScript AST / runtime.
"""

from __future__ import annotations

import re

from techspecter.sensitive_intelligence.structural import (
    MAX_SNIPPETS,
    extract_next_data_script_json,
    find_assignment_objects,
    find_destructure_bindings,
    structural_snippets_from_object,
    walk_json_sensitive_values,
)

_PROCESS_ENV = re.compile(r"process\.env\.([A-Z0-9_]+)")


def extract_javascript_config_snippets(content: str) -> list[str]:
    """Extract serialized JavaScript/JSON configuration objects for analysis."""
    snippets: list[str] = []
    seen: set[str] = set()

    def _add(items: list[str]) -> None:
        for item in items:
            text = item.strip()
            if not text or text in seen:
                continue
            seen.add(text)
            snippets.append(text)
            if len(snippets) >= MAX_SNIPPETS:
                return

    # HTML-embedded Next.js JSON payload.
    for payload in extract_next_data_script_json(content):
        _add([payload, *walk_json_sensitive_values(payload)])
        if len(snippets) >= MAX_SNIPPETS:
            return snippets

    # Balanced object literals from known LHS markers (incl. nested/minified).
    for obj in find_assignment_objects(content):
        _add(structural_snippets_from_object(obj))
        if len(snippets) >= MAX_SNIPPETS:
            return snippets

    # Destructuring: expose binding names as weak context markers only
    # (never invent unresolved secret values).
    for binding in find_destructure_bindings(content):
        marker = f"destructure{{{','.join(binding.names)}}}={binding.source_name}"
        _add([marker])
        if len(snippets) >= MAX_SNIPPETS:
            return snippets

    _add(_scan_process_env_assignments(content))
    return snippets


def _scan_process_env_assignments(content: str) -> list[str]:
    """Collect process.env references (names only — not literal secrets)."""
    results: list[str] = []
    for match in _PROCESS_ENV.finditer(content):
        results.append(match.group(0))
        if len(results) >= MAX_SNIPPETS:
            break
    return results
