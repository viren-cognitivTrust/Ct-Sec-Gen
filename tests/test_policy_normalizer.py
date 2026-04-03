from pathlib import Path
from unittest.mock import patch

from cognitivtrust.parsers.normalizer import PolicyNormalizer


def test_normalize_from_file_no_llm(sample_rule_file: Path):
    normalizer = PolicyNormalizer()
    with patch.object(normalizer, "_refiner") as mock_refiner:
        mock_refiner.refine.return_value = None
        policy, llm_used = normalizer.normalize(sample_rule_file)

    assert not llm_used
    assert len(policy.rules) == 3
    assert policy.metadata.source_mode.value == "rule_file"

    for rule in policy.rules:
        assert rule.id.startswith("CT-")
        assert rule.category is not None
        assert rule.severity is not None


def test_normalize_from_file_with_llm(sample_rule_file: Path):
    fake_response = {
        "rules": [
            {
                "title": "Auth on endpoints",
                "description": "Require auth",
                "category": "authentication",
                "severity": "critical",
                "enforcement": "required",
                "guidance": "Add auth middleware",
            },
            {
                "title": "Parameterized SQL",
                "description": "Use params",
                "category": "input_validation",
                "severity": "critical",
                "enforcement": "required",
                "guidance": "Use parameterized queries",
            },
            {
                "title": "No PII in logs",
                "description": "Redact PII",
                "category": "logging",
                "severity": "high",
                "enforcement": "required",
                "guidance": "Never log personal data",
            },
        ]
    }

    normalizer = PolicyNormalizer()
    with patch.object(normalizer, "_refiner") as mock_refiner:
        mock_refiner.refine.return_value = fake_response
        policy, llm_used = normalizer.normalize(sample_rule_file)

    assert llm_used
    assert len(policy.rules) == 3
    assert all(r.source.value == "llm" for r in policy.rules)


def test_legacy_import_compatibility():
    """Verify the old import path still works."""
    from cognitivtrust.policy_normalizer import normalize_from_file
    assert callable(normalize_from_file)
