from cognitivtrust.models import (
    Enforcement,
    NormalizedPolicy,
    PolicyRule,
    RuleCategory,
    Severity,
    make_rule_id,
)


def test_make_rule_id():
    assert make_rule_id(RuleCategory.AUTHENTICATION, 1) == "CT-AUTH-001"
    assert make_rule_id(RuleCategory.DATA_PROTECTION, 12) == "CT-DATA-012"
    assert make_rule_id(RuleCategory.API_SECURITY, 3) == "CT-API-003"


def test_make_rule_id_frontend():
    assert make_rule_id(RuleCategory.FRONTEND_SECURITY, 1) == "CT-FE-001"
    assert make_rule_id(RuleCategory.FRONTEND_SECURITY, 5) == "CT-FE-005"


def test_policy_rule_defaults():
    rule = PolicyRule(
        id="CT-TEST-001",
        title="Test rule",
        description="A test rule",
        category=RuleCategory.AUTHENTICATION,
    )
    assert rule.severity == Severity.MEDIUM
    assert rule.enforcement == Enforcement.REQUIRED
    assert rule.guidance == ""


def test_frontend_security_category():
    rule = PolicyRule(
        id="CT-FE-001",
        title="Prevent DOM XSS",
        description="Never use innerHTML with user data",
        category=RuleCategory.FRONTEND_SECURITY,
        severity=Severity.CRITICAL,
    )
    assert rule.category == RuleCategory.FRONTEND_SECURITY
    assert rule.category.value == "frontend_security"


def test_normalized_policy_defaults():
    policy = NormalizedPolicy()
    assert policy.version == "1.0"
    assert policy.application_type == "general"
    assert policy.rules == []
    assert policy.project.name == "untitled"


def test_normalized_policy_with_rules():
    rule = PolicyRule(
        id="CT-AUTH-001",
        title="Require auth",
        description="Auth required",
        category=RuleCategory.AUTHENTICATION,
        severity=Severity.CRITICAL,
    )
    policy = NormalizedPolicy(rules=[rule])
    assert len(policy.rules) == 1
    assert policy.rules[0].id == "CT-AUTH-001"
