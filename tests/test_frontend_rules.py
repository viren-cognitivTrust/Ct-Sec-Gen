"""Tests for the FrontendSecurityRules class and frontend rule coverage."""

from cognitivtrust.rules.frontend import FrontendSecurityRules


def test_core_rules_not_empty():
    rules = FrontendSecurityRules.get_core_rules()
    assert len(rules) >= 5


def test_core_rules_all_frontend_category():
    rules = FrontendSecurityRules.get_core_rules()
    for rule in rules:
        assert rule["category"] == "frontend_security"


def test_core_rules_have_dom_xss():
    rules = FrontendSecurityRules.get_core_rules()
    titles = [r["title"].lower() for r in rules]
    assert any("dom xss" in t for t in titles)


def test_core_rules_have_csp():
    rules = FrontendSecurityRules.get_core_rules()
    titles = [r["title"].lower() for r in rules]
    assert any("content security policy" in t or "csp" in t for t in titles)


def test_core_rules_have_guidance():
    rules = FrontendSecurityRules.get_core_rules()
    for rule in rules:
        assert rule.get("guidance"), f"Rule '{rule['title']}' missing guidance"
        assert len(rule["guidance"]) > 50


def test_core_rules_have_vulnerability_class():
    rules = FrontendSecurityRules.get_core_rules()
    for rule in rules:
        assert rule.get("vulnerability_class"), (
            f"Rule '{rule['title']}' missing vulnerability_class"
        )


def test_react_framework_rules():
    rules = FrontendSecurityRules.get_framework_rules("react")
    assert len(rules) >= 1
    titles = " ".join(r["title"].lower() for r in rules)
    assert "dangerouslysetinnerhtml" in titles or "react" in titles


def test_angular_framework_rules():
    rules = FrontendSecurityRules.get_framework_rules("angular")
    assert len(rules) >= 1
    titles = " ".join(r["title"].lower() for r in rules)
    assert "angular" in titles or "domsanitizer" in titles.replace(" ", "")


def test_vue_framework_rules():
    rules = FrontendSecurityRules.get_framework_rules("vue")
    assert len(rules) >= 1
    titles = " ".join(r["title"].lower() for r in rules)
    assert "v-html" in titles or "vue" in titles


def test_unknown_framework_returns_empty():
    rules = FrontendSecurityRules.get_framework_rules("svelte")
    assert rules == []
