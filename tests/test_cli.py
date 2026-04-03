from unittest.mock import patch

from typer.testing import CliRunner

from cognitivtrust.cli import app

runner = CliRunner()


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "cognitivtrust" in result.output
    assert "0.1.0" in result.output


def test_generate_policy_no_args():
    result = runner.invoke(app, ["generate-policy"])
    assert result.exit_code == 1
    assert "Error" in result.output


def test_generate_policy_both_args():
    result = runner.invoke(app, [
        "generate-policy",
        "--description", "test",
        "--rule-file", "test.yml",
    ])
    assert result.exit_code == 1
    assert "Error" in result.output


def test_generate_policy_description_mode(tmp_path):
    with patch("cognitivtrust.main._policy_generator") as mock_gen:
        from cognitivtrust.models import (
            NormalizedPolicy,
            PolicyMetadata,
            PolicyRule,
            ProjectInfo,
            RuleCategory,
            Severity,
            SourceMode,
        )

        policy = NormalizedPolicy(
            project=ProjectInfo(name="test", description="test app"),
            application_type="fintech",
            rules=[
                PolicyRule(
                    id="CT-AUTH-001",
                    title="Require auth",
                    description="Auth required",
                    category=RuleCategory.AUTHENTICATION,
                    severity=Severity.CRITICAL,
                    guidance="Add auth middleware",
                )
            ],
            metadata=PolicyMetadata(source_mode=SourceMode.DESCRIPTION),
        )
        mock_gen.generate.return_value = (policy, False)

        out_dir = str(tmp_path)
        result = runner.invoke(app, [
            "generate-policy",
            "--description", "Fintech payment API",
            "--output-dir", out_dir,
        ])

    assert result.exit_code == 0
    assert "Done" in result.output
    assert (tmp_path / ".ct-policy.yml").exists()
    assert (tmp_path / "AGENTS.md").exists()


def test_generate_policy_rule_file_not_found():
    result = runner.invoke(app, [
        "generate-policy",
        "--rule-file", "/nonexistent/policy.yml",
    ])
    assert result.exit_code == 1
    assert "not found" in result.output
