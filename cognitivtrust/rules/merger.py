"""Rule merger: deduplicates and merges rules from multiple sources.

Handles merging of template rules, LLM-generated rules, and user-extracted
rules into a single deduplicated list of PolicyRule objects.
"""

from __future__ import annotations

from typing import Any

from cognitivtrust.models import (
    Enforcement,
    PolicyRule,
    RuleCategory,
    RuleSource,
    Severity,
    make_rule_id,
)


class RuleMerger:
    """Merges rules from multiple sources, deduplicating by title similarity,
    and assigns proper CognitivTrust IDs."""

    def merge(
        self,
        template_rules: list[dict[str, Any]],
        llm_rules: list[dict[str, Any]],
        user_rules: list[dict[str, Any]],
        llm_used: bool,
    ) -> list[PolicyRule]:
        """Merge rules from all sources with deduplication.

        Priority order: template rules first, then LLM/user rules.
        Deduplication is by normalized title.
        """
        self._seen_titles: set[str] = set()
        self._merged: list[PolicyRule] = []
        self._category_counters: dict[str, int] = {}

        for r in template_rules:
            self._add_rule(r, RuleSource.TEMPLATE)

        source = RuleSource.LLM if llm_used else RuleSource.USER
        for r in llm_rules:
            self._add_rule(r, source)

        for r in user_rules:
            self._add_rule(r, RuleSource.USER)

        return self._merged

    def merge_normalized(
        self,
        normalized: list[dict[str, Any]],
        llm_used: bool,
    ) -> list[PolicyRule]:
        """Convert a list of normalized rule dicts into PolicyRule objects.

        Used by the normalizer path (rule-file input).
        """
        rules: list[PolicyRule] = []
        category_counters: dict[str, int] = {}
        source = RuleSource.LLM if llm_used else RuleSource.FILE

        for raw in normalized:
            category = self._parse_category(raw.get("category", "input_validation"))
            count = category_counters.get(category.value, 0) + 1
            category_counters[category.value] = count

            rule = PolicyRule(
                id=make_rule_id(category, count),
                title=raw.get("title", "Untitled rule"),
                description=raw.get("description", ""),
                category=category,
                severity=self._parse_severity(raw.get("severity", "medium")),
                enforcement=self._parse_enforcement(raw.get("enforcement", "required")),
                source=source,
                guidance=raw.get(
                    "guidance",
                    raw.get("llm_guidance", raw.get("description", "")),
                ),
            )
            rules.append(rule)

        return rules

    def _add_rule(self, raw: dict[str, Any], source: RuleSource) -> None:
        title_key = raw.get("title", "").lower().strip()
        if title_key in self._seen_titles:
            return
        self._seen_titles.add(title_key)

        category = self._parse_category(raw.get("category", "input_validation"))
        count = self._category_counters.get(category.value, 0) + 1
        self._category_counters[category.value] = count

        rule = PolicyRule(
            id=make_rule_id(category, count),
            title=raw.get("title", "Untitled rule"),
            description=raw.get("description", ""),
            category=category,
            severity=self._parse_severity(raw.get("severity", "medium")),
            enforcement=self._parse_enforcement(raw.get("enforcement", "required")),
            source=source,
            guidance=raw.get(
                "guidance",
                raw.get("llm_guidance", raw.get("description", "")),
            ),
        )
        self._merged.append(rule)

    @staticmethod
    def _parse_category(value: str) -> RuleCategory:
        try:
            return RuleCategory(value)
        except ValueError:
            return RuleCategory.INPUT_VALIDATION

    @staticmethod
    def _parse_severity(value: str) -> Severity:
        try:
            return Severity(value)
        except ValueError:
            return Severity.MEDIUM

    @staticmethod
    def _parse_enforcement(value: str) -> Enforcement:
        try:
            return Enforcement(value)
        except ValueError:
            return Enforcement.REQUIRED
