"""Policy generator: creates NormalizedPolicy from user descriptions.

Orchestrates the full pipeline:
1. LLM analysis (with business-rule augmentation) when available
2. Deterministic keyword extraction as fallback
3. Template rule loading (including frontend rules)
4. Rule merging and deduplication
"""

from __future__ import annotations

from typing import Any

from cognitivtrust.llm.analyzer import SecurityAnalyzer
from cognitivtrust.llm.client import LLMClient
from cognitivtrust.models import (
    NormalizedPolicy,
    PolicyMetadata,
    ProjectInfo,
    SourceMode,
)
from cognitivtrust.rules.engine import RuleEngine
from cognitivtrust.rules.merger import RuleMerger


class PolicyGenerator:
    """Generates a NormalizedPolicy from a natural-language application description.

    Combines LLM-powered analysis with template rules and deterministic
    extraction to produce a comprehensive security policy.
    """

    def __init__(
        self,
        client: LLMClient | None = None,
        rule_engine: RuleEngine | None = None,
        merger: RuleMerger | None = None,
        analyzer: SecurityAnalyzer | None = None,
    ):
        self._client = client or LLMClient()
        self._engine = rule_engine or RuleEngine()
        self._merger = merger or RuleMerger()
        self._analyzer = analyzer or SecurityAnalyzer(self._client)

    def generate(
        self,
        description: str,
        project_name: str = "untitled",
    ) -> tuple[NormalizedPolicy, bool]:
        """Generate a policy from a natural-language description.

        Returns (NormalizedPolicy, llm_used).
        """
        llm_used = False
        llm_rules: list[dict[str, Any]] = []
        app_type = "general"
        project_desc = description

        llm_result = self._analyzer.analyze(description)
        if llm_result and "rules" in llm_result:
            llm_used = True
            app_type = llm_result.get("application_type", "general")
            project_desc = llm_result.get("project_description", description)
            llm_rules = llm_result.get("rules", [])
        else:
            app_type = self._engine.detect_app_type(description)

        template_rules = self._engine.load_template_rules(app_type)
        user_rules = self._engine.extract_user_rules(description) if not llm_used else []

        merged = self._merger.merge(template_rules, llm_rules, user_rules, llm_used)

        policy = NormalizedPolicy(
            project=ProjectInfo(name=project_name, description=project_desc),
            application_type=app_type,
            rules=merged,
            metadata=PolicyMetadata(source_mode=SourceMode.DESCRIPTION),
        )
        return policy, llm_used
