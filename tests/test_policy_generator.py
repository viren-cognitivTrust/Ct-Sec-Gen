from unittest.mock import patch, MagicMock

from cognitivtrust.generators.policy import PolicyGenerator


def test_generate_from_description_no_llm(sample_description: str):
    gen = PolicyGenerator()
    with patch.object(gen, "_analyzer") as mock_analyzer:
        mock_analyzer.analyze.return_value = None
        policy, llm_used = gen.generate(sample_description)

    assert not llm_used
    assert policy.application_type == "fintech"
    assert len(policy.rules) > 0
    assert policy.metadata.source_mode.value == "description"

    categories = {r.category.value for r in policy.rules}
    assert "authentication" in categories


def test_generate_from_description_with_llm(sample_description: str):
    fake_llm_response = {
        "application_type": "fintech",
        "project_description": "Fintech payment API",
        "rules": [
            {
                "title": "Require admin authentication",
                "description": "Admin routes must require auth",
                "category": "authentication",
                "severity": "critical",
                "enforcement": "required",
                "guidance": "Add auth middleware to admin routes",
            },
        ],
    }

    gen = PolicyGenerator()
    with patch.object(gen, "_analyzer") as mock_analyzer:
        mock_analyzer.analyze.return_value = fake_llm_response
        policy, llm_used = gen.generate(sample_description)

    assert llm_used
    assert policy.application_type == "fintech"
    assert len(policy.rules) > 0

    llm_rule_titles = {r.title for r in policy.rules if r.source.value == "llm"}
    assert "Require admin authentication" in llm_rule_titles


def test_generate_general_app():
    desc = "A simple web app with user accounts"
    gen = PolicyGenerator()
    with patch.object(gen, "_analyzer") as mock_analyzer:
        mock_analyzer.analyze.return_value = None
        policy, _ = gen.generate(desc)

    assert policy.application_type == "general"
    assert len(policy.rules) > 0


def test_generate_includes_frontend_rules():
    """Verify frontend security rules are included in generated policies."""
    desc = "A fintech payment dashboard with React frontend"
    gen = PolicyGenerator()
    with patch.object(gen, "_analyzer") as mock_analyzer:
        mock_analyzer.analyze.return_value = None
        policy, _ = gen.generate(desc)

    fe_rules = [r for r in policy.rules if r.category.value == "frontend_security"]
    assert len(fe_rules) > 0, "Frontend security rules must be included"


def test_legacy_import_compatibility():
    """Verify the old import path still works."""
    from cognitivtrust.policy_generator import generate_from_description
    assert callable(generate_from_description)
