"""LLM-powered rule normalization and refinement.

Uses the RefinePromptBuilder to construct professional prompts
and the LLMClient to execute them.
"""

from __future__ import annotations

import json
from typing import Any

from cognitivtrust.llm.client import LLMClient
from cognitivtrust.prompts.refine import RefinePromptBuilder


class RuleRefiner:
    """Normalizes raw security rules into structured, complete policy rules
    using LLM refinement."""

    def __init__(self, client: LLMClient | None = None):
        self._client = client or LLMClient()
        self._refine_prompt = RefinePromptBuilder()

    def refine(self, raw_rules: list[dict[str, Any]]) -> dict[str, Any] | None:
        """Normalize a list of raw/freeform rules into structured policy rules.

        Returns parsed JSON dict with a "rules" key on success,
        None if LLM is unavailable or fails.
        """
        system_prompt = self._refine_prompt.build()
        user_content = json.dumps({"rules": raw_rules}, indent=2)
        return self._client.call(system_prompt, user_content)
