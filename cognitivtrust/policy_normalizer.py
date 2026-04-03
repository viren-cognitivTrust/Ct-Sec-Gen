"""Backward-compatible wrapper for the legacy policy_normalizer module API.

All new code should use cognitivtrust.parsers.normalizer.PolicyNormalizer directly.
"""

from __future__ import annotations

from pathlib import Path

from cognitivtrust.models import NormalizedPolicy
from cognitivtrust.parsers.normalizer import PolicyNormalizer

_normalizer = PolicyNormalizer()


def normalize_from_file(
    rule_file: Path,
    project_name: str = "untitled",
) -> tuple[NormalizedPolicy, bool]:
    """Parse a rule file and normalize into a NormalizedPolicy.

    Returns (NormalizedPolicy, llm_used).
    """
    return _normalizer.normalize(rule_file, project_name)
