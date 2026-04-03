import pytest
from pathlib import Path

from cognitivtrust.parsers.parser import PolicyParser


parser = PolicyParser()


def test_parse_structured_rules(sample_rule_file: Path):
    rules = parser.parse(sample_rule_file)
    assert len(rules) == 3
    assert rules[0]["title"] == "Require authentication on all endpoints"
    assert rules[1]["severity"] == "critical"


def test_parse_freeform_rules(sample_freeform_rule_file: Path):
    rules = parser.parse(sample_freeform_rule_file)
    assert len(rules) == 4
    categories = {r.get("category", "") for r in rules}
    assert "authentication" in categories
    assert "data_protection" in categories


def test_parse_nonexistent_file():
    with pytest.raises(FileNotFoundError):
        parser.parse(Path("/does/not/exist.yml"))


def test_parse_unsupported_format(tmp_path: Path):
    f = tmp_path / "bad.txt"
    f.write_text("hello")
    with pytest.raises(ValueError, match="Unsupported file format"):
        parser.parse(f)


def test_parse_json_file(tmp_path: Path):
    import json
    data = {
        "rules": [
            {"title": "Use HTTPS", "description": "All comms must use TLS"},
        ]
    }
    f = tmp_path / "policy.json"
    f.write_text(json.dumps(data))
    rules = parser.parse(f)
    assert len(rules) == 1
    assert rules[0]["title"] == "Use HTTPS"


def test_legacy_import_compatibility():
    """Verify the old import path still works."""
    from cognitivtrust.policy_parser import parse_rule_file
    assert callable(parse_rule_file)
