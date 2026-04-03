from cognitivtrust.generators.instructions import InstructionGenerator
from cognitivtrust.models import (
    Enforcement,
    NormalizedPolicy,
    PolicyRule,
    ProjectInfo,
    RuleCategory,
    Severity,
)

_gen = InstructionGenerator()


def _make_policy() -> NormalizedPolicy:
    rules = [
        PolicyRule(
            id="CT-AUTH-001",
            title="Require authentication",
            description="All endpoints must require auth",
            category=RuleCategory.AUTHENTICATION,
            severity=Severity.CRITICAL,
            enforcement=Enforcement.REQUIRED,
            guidance="Always add authentication middleware to route handlers.",
        ),
        PolicyRule(
            id="CT-DATA-001",
            title="Never log PII",
            description="PII must not appear in logs",
            category=RuleCategory.DATA_PROTECTION,
            severity=Severity.CRITICAL,
            enforcement=Enforcement.REQUIRED,
            guidance="Never log personal data, tokens, or secrets.",
        ),
        PolicyRule(
            id="CT-CFG-001",
            title="Use maintained libraries",
            description="Prefer well-maintained packages",
            category=RuleCategory.CONFIGURATION,
            severity=Severity.LOW,
            enforcement=Enforcement.RECOMMENDED,
            guidance="Choose actively maintained libraries with no known CVEs.",
        ),
        PolicyRule(
            id="CT-FE-001",
            title="Prevent DOM XSS",
            description="Never use innerHTML with user data",
            category=RuleCategory.FRONTEND_SECURITY,
            severity=Severity.CRITICAL,
            enforcement=Enforcement.REQUIRED,
            guidance="NEVER use innerHTML with user-controlled data. Use textContent instead.",
        ),
    ]
    return NormalizedPolicy(
        project=ProjectInfo(name="test-project", description="A test project"),
        application_type="fintech",
        rules=rules,
    )


def test_agents_md_has_header():
    md = _gen.generate(_make_policy())
    assert "# Security Policy" in md
    assert "fintech" in md


def test_agents_md_has_required_controls():
    md = _gen.generate(_make_policy())
    assert "## Required Controls" in md
    assert "Authentication" in md
    assert "Require authentication" in md


def test_agents_md_has_frontend_section():
    md = _gen.generate(_make_policy())
    assert "Frontend Security" in md
    assert "DOM XSS" in md
    assert "Prevent DOM XSS" in md


def test_agents_md_has_dangerous_api_table():
    md = _gen.generate(_make_policy())
    assert "innerHTML" in md
    assert "textContent" in md
    assert "dangerouslySetInnerHTML" in md


def test_agents_md_has_forbidden():
    md = _gen.generate(_make_policy())
    assert "Forbidden" in md or "never" in md.lower()


def test_agents_md_has_safe_coding():
    md = _gen.generate(_make_policy())
    assert "Safe Coding" in md


def test_agents_md_has_conflict_resolution():
    md = _gen.generate(_make_policy())
    assert "Conflict" in md
    assert "secure alternative" in md


def test_agents_md_has_footer():
    md = _gen.generate(_make_policy())
    assert "4 rules" in md
    assert "frontend security" in md


def test_legacy_import_compatibility():
    """Verify the old import path still works."""
    from cognitivtrust.instruction_generator import generate_agents_md
    assert callable(generate_agents_md)
