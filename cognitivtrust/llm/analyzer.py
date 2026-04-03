"""LLM-powered security analysis of application descriptions.

Uses the AnalyzePromptBuilder to construct professional prompts
and the LLMClient to execute them.
"""

from __future__ import annotations

import json
from typing import Any

from cognitivtrust.llm.client import LLMClient
from cognitivtrust.prompts.analyze import AnalyzePromptBuilder
from cognitivtrust.prompts.business_rules import BusinessRulePromptBuilder


class SecurityAnalyzer:
    """Analyzes application descriptions to extract structured security rules.

    Combines two LLM passes:
    1. Primary analysis: Extract rules from the application description
    2. Business-rule augmentation: Generate domain-specific rules based on
       the identified application type
    """

    def __init__(self, client: LLMClient | None = None):
        self._client = client or LLMClient()
        self._analyze_prompt = AnalyzePromptBuilder()
        self._business_prompt = BusinessRulePromptBuilder()

    def analyze(self, description: str) -> dict[str, Any] | None:
        """Analyze an application description and return structured rules.

        Returns a dict with keys: application_type, project_description,
        threat_landscape, rules. Returns None if LLM is unavailable.
        """
        system_prompt = self._analyze_prompt.build()
        result = self._client.call(system_prompt, description)
        if result is None or "rules" not in result:
            return None

        app_type = result.get("application_type", "general")
        existing_titles = [r.get("title", "") for r in result.get("rules", [])]
        business_rules = self._generate_business_rules(
            app_type, description, existing_titles
        )
        if business_rules:
            result["rules"].extend(business_rules)

        return result

    def _generate_business_rules(
        self,
        app_type: str,
        description: str,
        existing_titles: list[str],
    ) -> list[dict[str, Any]]:
        """Generate business-domain-specific rules to complement the primary analysis."""
        system_prompt = self._business_prompt.build(app_type, existing_titles)
        user_content = json.dumps({
            "application_type": app_type,
            "description": description,
            "existing_rule_count": len(existing_titles),
        })

        result = self._client.call(system_prompt, user_content, temperature=0.3)
        if result and "business_rules" in result:
            return result["business_rules"]
        return []
