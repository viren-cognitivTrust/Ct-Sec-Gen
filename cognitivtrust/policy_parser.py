"""Backward-compatible wrapper for the legacy policy_parser module API.

All new code should use cognitivtrust.parsers.parser.PolicyParser directly.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from cognitivtrust.parsers.parser import PolicyParser

_parser = PolicyParser()


def parse_rule_file(path: Path) -> list[dict[str, Any]]:
    """Parse a rule file (YAML or JSON) into a list of raw rule dicts."""
    return _parser.parse(path)
