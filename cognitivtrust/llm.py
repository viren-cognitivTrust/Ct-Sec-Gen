"""Backward-compatible wrapper for the legacy llm module API.

All new code should use cognitivtrust.llm.client, cognitivtrust.llm.analyzer,
and cognitivtrust.llm.refiner directly.
"""

from __future__ import annotations

import json
import os
from typing import Any

from cognitivtrust.llm.client import LLMClient
from cognitivtrust.llm.analyzer import SecurityAnalyzer
from cognitivtrust.llm.refiner import RuleRefiner

_client = LLMClient()
_analyzer = SecurityAnalyzer(_client)
_refiner = RuleRefiner(_client)


def analyze_description(description: str) -> dict[str, Any] | None:
    """Use the LLM to extract structured security requirements from a
    user's natural-language application description.

    Returns parsed JSON dict on success, None if LLM is unavailable or fails.
    """
    return _analyzer.analyze(description)


def refine_rules(raw_rules: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Use the LLM to normalize a list of raw/freeform rules into
    structured policy rules.

    Returns parsed JSON dict on success, None if LLM is unavailable or fails.
    """
    return _refiner.refine(raw_rules)


def is_llm_available() -> bool:
    """Check whether the LLM client can be created (API key is set)."""
    return _client.is_available
