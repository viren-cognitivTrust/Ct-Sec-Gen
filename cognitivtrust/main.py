"""Orchestrator: wires input modes through the class-based pipeline to dual output.

This is the core entry point that the CLI calls. It coordinates:
- PolicyGenerator (description → NormalizedPolicy)
- PolicyNormalizer (rule file → NormalizedPolicy)
- InstructionGenerator (NormalizedPolicy → AGENTS.md)
"""

from __future__ import annotations

from pathlib import Path

from cognitivtrust.generators.instructions import InstructionGenerator
from cognitivtrust.generators.policy import PolicyGenerator
from cognitivtrust.models import GenerationResult, NormalizedPolicy, SourceMode
from cognitivtrust.parsers.normalizer import PolicyNormalizer
from cognitivtrust.utils import write_text, write_yaml


_DEFAULT_POLICY_FILE = ".ct-policy.yml"
_DEFAULT_INSTRUCTIONS_FILE = "AGENTS.md"

_policy_generator = PolicyGenerator()
_normalizer = PolicyNormalizer()
_instruction_generator = InstructionGenerator()


def run_generate(
    *,
    description: str | None = None,
    rule_file: str | None = None,
    output_dir: str = ".",
    project_name: str = "untitled",
) -> GenerationResult:
    """Main entry point for policy generation.

    Exactly one of description or rule_file must be provided.
    """
    if description and rule_file:
        raise ValueError("Provide either --description or --rule-file, not both")
    if not description and not rule_file:
        raise ValueError("Provide either --description or --rule-file")

    if description:
        policy, llm_used = _policy_generator.generate(description, project_name)
    else:
        policy, llm_used = _normalizer.normalize(
            Path(rule_file), project_name  # type: ignore[arg-type]
        )

    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    policy_path = out / _DEFAULT_POLICY_FILE
    instructions_path = out / _DEFAULT_INSTRUCTIONS_FILE

    _write_policy_yaml(policy, policy_path)
    _write_agents_md(policy, instructions_path)

    warnings: list[str] = []
    if not llm_used:
        warnings.append(
            "LLM was not used (GROQ_API_KEY not set or API call failed). "
            "Output is based on templates and heuristics only."
        )

    return GenerationResult(
        policy_path=str(policy_path),
        instructions_path=str(instructions_path),
        rules_count=len(policy.rules),
        application_type=policy.application_type,
        source_mode=policy.metadata.source_mode,
        llm_used=llm_used,
        warnings=warnings,
    )


def _write_policy_yaml(policy: NormalizedPolicy, path: Path) -> None:
    """Serialize NormalizedPolicy to .ct-policy.yml."""
    data = {
        "version": policy.version,
        "project": {
            "name": policy.project.name,
            "description": policy.project.description,
        },
        "application_type": policy.application_type,
        "generated_at": policy.metadata.generated_at,
        "source_mode": policy.metadata.source_mode.value,
        "generator_version": policy.metadata.generator_version,
        "rules": [
            {
                "id": rule.id,
                "title": rule.title,
                "description": rule.description,
                "category": rule.category.value,
                "severity": rule.severity.value,
                "enforcement": rule.enforcement.value,
                "guidance": rule.guidance,
            }
            for rule in policy.rules
        ],
    }
    write_yaml(path, data)


def _write_agents_md(policy: NormalizedPolicy, path: Path) -> None:
    """Generate and write AGENTS.md."""
    content = _instruction_generator.generate(policy)
    write_text(path, content)
