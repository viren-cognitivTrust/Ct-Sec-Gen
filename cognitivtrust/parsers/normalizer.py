"""Normalize parsed rules into a structured NormalizedPolicy.

Works with both LLM refinement (when available) and deterministic
heuristic assignment as fallback.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from cognitivtrust.llm.client import LLMClient
from cognitivtrust.llm.refiner import RuleRefiner
from cognitivtrust.models import (
    NormalizedPolicy,
    PolicyMetadata,
    ProjectInfo,
    SourceMode,
)
from cognitivtrust.parsers.parser import PolicyParser
from cognitivtrust.rules.engine import RuleEngine
from cognitivtrust.rules.merger import RuleMerger
from cognitivtrust.utils import detect_app_type


class PolicyNormalizer:
    """Normalizes raw parsed rules into a structured NormalizedPolicy.

    Coordinates between the parser, LLM refiner, rule engine, and merger
    to produce a complete policy from a rule file.
    """

    def __init__(
        self,
        client: LLMClient | None = None,
        parser: PolicyParser | None = None,
        engine: RuleEngine | None = None,
        merger: RuleMerger | None = None,
        refiner: RuleRefiner | None = None,
    ):
        self._client = client or LLMClient()
        self._parser = parser or PolicyParser()
        self._engine = engine or RuleEngine()
        self._merger = merger or RuleMerger()
        self._refiner = refiner or RuleRefiner(self._client)

    def normalize(
        self,
        rule_file: Path,
        project_name: str = "untitled",
    ) -> tuple[NormalizedPolicy, bool]:
        """Parse a rule file and normalize into a NormalizedPolicy.

        Returns (NormalizedPolicy, llm_used).
        """
        raw_rules = self._parser.parse(rule_file)
        if not raw_rules:
            raise ValueError(f"No rules found in {rule_file}")

        llm_used = False
        normalized_rules: list[dict[str, Any]]

        llm_result = self._refiner.refine(raw_rules)
        if llm_result and "rules" in llm_result:
            llm_used = True
            normalized_rules = llm_result["rules"]
        else:
            normalized_rules = [
                self._engine.heuristic_normalize(r) for r in raw_rules
            ]

        all_text = " ".join(
            r.get("description", "") + " " + r.get("title", "")
            for r in raw_rules
        )
        app_type = detect_app_type(all_text)

        rules = self._merger.merge_normalized(normalized_rules, llm_used)

        policy = NormalizedPolicy(
            project=ProjectInfo(
                name=project_name,
                description=f"Policy from {rule_file.name}",
            ),
            application_type=app_type,
            rules=rules,
            metadata=PolicyMetadata(source_mode=SourceMode.RULE_FILE),
        )
        return policy, llm_used
