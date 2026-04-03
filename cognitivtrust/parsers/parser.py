"""Parse user-provided rule/policy files into raw rule dicts.

Supports multiple input formats:
- Flat list of rules under a "rules" key
- Rules nested by category
- Simple key-value pairs treated as rule descriptions
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cognitivtrust.utils import load_yaml


class PolicyParser:
    """Parses rule/policy files (YAML or JSON) into a list of raw rule dicts.

    Handles multiple schema shapes including flat lists, nested categories,
    and simple key-value pairs.
    """

    def parse(self, path: Path) -> list[dict[str, Any]]:
        """Parse a rule file into a list of raw rule dicts.

        Args:
            path: Path to a YAML or JSON rule file.

        Returns:
            List of raw rule dictionaries.

        Raises:
            FileNotFoundError: If the file does not exist.
            ValueError: If the file format is unsupported or content is invalid.
        """
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Rule file not found: {path}")

        suffix = path.suffix.lower()
        if suffix in (".yml", ".yaml"):
            data = load_yaml(path)
        elif suffix == ".json":
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError(f"Expected a JSON object in {path}")
        else:
            raise ValueError(
                f"Unsupported file format: {suffix} (use .yml, .yaml, or .json)"
            )

        return self._extract_rules(data)

    def _extract_rules(self, data: dict[str, Any]) -> list[dict[str, Any]]:
        """Extract rules from various schema shapes."""
        if "rules" in data and isinstance(data["rules"], list):
            return self._normalize_list(data["rules"])

        flat_rules: list[dict[str, Any]] = []
        skip_keys = {
            "version", "metadata", "project", "application_type",
            "generated_at", "source_mode", "generator_version",
        }

        for key, value in data.items():
            if key in skip_keys:
                continue

            if isinstance(value, list):
                for item in value:
                    rule = self._coerce_to_rule(item, category_hint=key)
                    if rule:
                        flat_rules.append(rule)
            elif isinstance(value, dict):
                if self._looks_like_rule(value):
                    rule = dict(value)
                    rule.setdefault("category", key)
                    flat_rules.append(rule)
                else:
                    for sub_key, sub_value in value.items():
                        rule = self._coerce_to_rule(sub_value, category_hint=key)
                        if rule:
                            if not rule.get("title"):
                                rule["title"] = sub_key
                            flat_rules.append(rule)
            elif isinstance(value, str):
                flat_rules.append({"title": key, "description": value})

        return flat_rules

    @staticmethod
    def _normalize_list(items: list[Any]) -> list[dict[str, Any]]:
        rules: list[dict[str, Any]] = []
        for item in items:
            if isinstance(item, dict):
                rules.append(item)
            elif isinstance(item, str):
                rules.append({"title": item, "description": item})
        return rules

    @staticmethod
    def _coerce_to_rule(value: Any, category_hint: str = "") -> dict[str, Any] | None:
        if isinstance(value, dict):
            rule = dict(value)
            if category_hint:
                rule.setdefault("category", category_hint)
            return rule
        if isinstance(value, str):
            return {
                "title": value,
                "description": value,
                "category": category_hint,
            }
        return None

    @staticmethod
    def _looks_like_rule(d: dict[str, Any]) -> bool:
        rule_keys = {"title", "description", "severity", "enforcement", "guidance"}
        return bool(rule_keys & d.keys())
