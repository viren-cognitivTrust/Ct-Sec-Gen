"""Backward-compatible wrapper for the legacy policy_generator module API.

All new code should use cognitivtrust.generators.policy.PolicyGenerator directly.
"""

from __future__ import annotations

from cognitivtrust.generators.policy import PolicyGenerator
from cognitivtrust.models import NormalizedPolicy

_generator = PolicyGenerator()


def generate_from_description(
    description: str,
    project_name: str = "untitled",
) -> tuple[NormalizedPolicy, bool]:
    """Generate a policy from a natural-language description.

    Returns (NormalizedPolicy, llm_used).
    """
    return _generator.generate(description, project_name)
