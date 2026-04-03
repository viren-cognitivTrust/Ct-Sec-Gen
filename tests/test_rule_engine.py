"""Tests for the RuleEngine and RuleMerger classes."""

from cognitivtrust.rules.engine import RuleEngine
from cognitivtrust.rules.merger import RuleMerger
from cognitivtrust.models import RuleCategory, RuleSource


engine = RuleEngine()
merger = RuleMerger()


def test_load_template_rules_general():
    rules = engine.load_template_rules("general")
    assert len(rules) > 0
    titles = [r["title"].lower() for r in rules]
    assert any("secret" in t or "hardcoded" in t for t in titles)


def test_load_template_rules_fintech():
    rules = engine.load_template_rules("fintech")
    assert len(rules) > 7
    categories = {r.get("category", "") for r in rules}
    assert "authentication" in categories


def test_load_template_rules_includes_frontend():
    rules = engine.load_template_rules("general")
    fe_rules = [r for r in rules if r.get("category") == "frontend_security"]
    assert len(fe_rules) > 0


def test_detect_app_type():
    assert engine.detect_app_type("fintech payment API") == "fintech"
    assert engine.detect_app_type("healthcare patient portal") == "healthcare"
    assert engine.detect_app_type("online shopping cart") == "ecommerce"
    assert engine.detect_app_type("admin dashboard") == "internal_admin"
    assert engine.detect_app_type("simple hello world app") == "general"


def test_guess_severity_critical():
    assert engine.guess_severity({"title": "SQL injection prevention"}) == "critical"
    assert engine.guess_severity({"title": "DOM XSS prevention"}) == "critical"


def test_guess_severity_high():
    assert engine.guess_severity({"title": "XSS sanitization"}) == "high"
    assert engine.guess_severity({"title": "CSP headers"}) == "high"


def test_heuristic_normalize_fills_missing_fields():
    raw = {"title": "Require authentication", "description": "All routes need auth"}
    result = engine.heuristic_normalize(raw)
    assert result.get("category")
    assert result.get("severity")
    assert result.get("enforcement")
    assert result.get("guidance")


def test_merger_deduplicates():
    rules = [
        {"title": "Rule A", "description": "Desc A", "category": "authentication"},
        {"title": "Rule B", "description": "Desc B", "category": "authorization"},
    ]
    duplicate = [
        {"title": "Rule A", "description": "Duplicate", "category": "authentication"},
    ]
    merged = merger.merge(rules, duplicate, [], False)
    assert len(merged) == 2
    titles = {r.title for r in merged}
    assert "Rule A" in titles
    assert "Rule B" in titles


def test_merger_assigns_ids():
    rules = [
        {"title": "Auth rule", "category": "authentication"},
        {"title": "Another auth", "category": "authentication"},
    ]
    merged = merger.merge(rules, [], [], False)
    assert merged[0].id == "CT-AUTH-001"
    assert merged[1].id == "CT-AUTH-002"


def test_merger_frontend_rules():
    rules = [
        {"title": "DOM XSS", "category": "frontend_security", "severity": "critical"},
    ]
    merged = merger.merge(rules, [], [], False)
    assert merged[0].category == RuleCategory.FRONTEND_SECURITY
    assert merged[0].id.startswith("CT-FE-")
