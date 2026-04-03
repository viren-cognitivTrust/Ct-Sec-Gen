"""Rule engine: loads templates, extracts user rules, and coordinates generation.

Handles the deterministic (non-LLM) path for rule extraction, including
template loading, keyword-based rule extraction, and category inference.
"""

from __future__ import annotations

from typing import Any

from cognitivtrust.models import RuleCategory
from cognitivtrust.utils import (
    _RULE_CATEGORY_KEYWORDS,
    detect_app_type,
    detect_categories,
    extract_explicit_requirements,
    load_yaml,
    templates_dir,
)


class RuleEngine:
    """Loads template rules and extracts rules from user descriptions
    using deterministic heuristics."""

    def load_template_rules(self, app_type: str) -> list[dict[str, Any]]:
        """Load rules from base template + app-type-specific template."""
        tdir = templates_dir()
        rules: list[dict[str, Any]] = []

        base_path = tdir / "base.yml"
        if base_path.exists():
            data = load_yaml(base_path)
            rules.extend(data.get("rules", []))

        if app_type != "general":
            type_path = tdir / f"{app_type}.yml"
            if type_path.exists():
                data = load_yaml(type_path)
                rules.extend(data.get("rules", []))

        frontend_path = tdir / "frontend.yml"
        if frontend_path.exists():
            data = load_yaml(frontend_path)
            rules.extend(data.get("rules", []))

        return rules

    def extract_user_rules(self, description: str) -> list[dict[str, Any]]:
        """Deterministic extraction of rules from a user description."""
        requirements = extract_explicit_requirements(description)
        categories = detect_categories(description)

        rules: list[dict[str, Any]] = []
        for req in requirements:
            cat = self._guess_category_for_text(req["description"], categories)
            rules.append({
                "title": req["title"],
                "description": req["description"],
                "category": cat,
                "severity": "high",
                "enforcement": "required",
                "guidance": req["description"],
            })
        return rules

    def detect_app_type(self, text: str) -> str:
        """Detect application type from text using keyword matching."""
        return detect_app_type(text)

    def guess_severity(self, rule: dict[str, Any]) -> str:
        """Guess severity from rule text content."""
        text = f"{rule.get('title', '')} {rule.get('description', '')}".lower()

        critical_signals = [
            "authentication", "encrypt", "injection", "pii", "phi", "secret",
            "password", "credential", "payment", "privilege escalation",
            "dom xss", "cross-site scripting", "dangerouslysetinnerhtml",
        ]
        high_signals = [
            "authorization", "rbac", "session", "audit", "rate limit",
            "sensitive", "access control", "xss", "innerhtml", "csp",
            "prototype pollution", "open redirect", "clickjacking",
        ]

        if any(s in text for s in critical_signals):
            return "critical"
        if any(s in text for s in high_signals):
            return "high"
        return "medium"

    def heuristic_normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Deterministic normalization: assign missing fields using keywords."""
        result = dict(raw)

        if not result.get("category"):
            text = f"{result.get('title', '')} {result.get('description', '')}"
            cats = detect_categories(text)
            result["category"] = cats[0] if cats else "input_validation"

        if not result.get("severity"):
            result["severity"] = self.guess_severity(result)

        if not result.get("enforcement"):
            result["enforcement"] = "required"

        if not result.get("guidance"):
            result["guidance"] = result.get("description", result.get("title", ""))

        return result

    @staticmethod
    def _guess_category_for_text(text: str, available: list[str]) -> str:
        """Pick the most likely category for a piece of text."""
        lower = text.lower()
        for cat in available:
            keywords = _RULE_CATEGORY_KEYWORDS.get(cat, [])
            if any(kw in lower for kw in keywords):
                return cat
        return "input_validation"
