"""Backward-compatible wrapper for the legacy instruction_generator module API.

All new code should use cognitivtrust.generators.instructions.InstructionGenerator directly.
"""

from __future__ import annotations

from cognitivtrust.generators.instructions import InstructionGenerator
from cognitivtrust.models import NormalizedPolicy

_generator = InstructionGenerator()


def generate_agents_md(policy: NormalizedPolicy) -> str:
    """Convert a NormalizedPolicy into AGENTS.md content."""
    return _generator.generate(policy)
