"""Tests for prompt builder classes."""

from cognitivtrust.prompts.analyze import AnalyzePromptBuilder
from cognitivtrust.prompts.refine import RefinePromptBuilder
from cognitivtrust.prompts.business_rules import BusinessRulePromptBuilder


def test_analyze_prompt_contains_frontend_instructions():
    prompt = AnalyzePromptBuilder().build()
    assert "DOM XSS" in prompt
    assert "innerHTML" in prompt
    assert "dangerouslySetInnerHTML" in prompt
    assert "Content Security Policy" in prompt
    assert "frontend_security" in prompt
    assert "postMessage" in prompt or "PostMessage" in prompt


def test_analyze_prompt_contains_vulnerability_class():
    prompt = AnalyzePromptBuilder().build()
    assert "vulnerability_class" in prompt
    assert "CWE" in prompt or "OWASP" in prompt


def test_analyze_prompt_contains_business_logic():
    prompt = AnalyzePromptBuilder().build()
    assert "Business Logic" in prompt


def test_analyze_prompt_is_json_instructed():
    prompt = AnalyzePromptBuilder().build()
    assert "JSON" in prompt
    assert "application_type" in prompt
    assert "rules" in prompt


def test_refine_prompt_contains_frontend_awareness():
    prompt = RefinePromptBuilder().build()
    assert "frontend_security" in prompt
    assert "DOM XSS" in prompt or "XSS" in prompt


def test_refine_prompt_is_json_instructed():
    prompt = RefinePromptBuilder().build()
    assert "JSON" in prompt
    assert "rules" in prompt


def test_business_rule_prompt_fintech():
    prompt = BusinessRulePromptBuilder().build("fintech")
    assert "Financial" in prompt or "fintech" in prompt.lower()
    assert "transaction" in prompt.lower() or "payment" in prompt.lower()
    assert "DOM XSS" in prompt or "Frontend" in prompt


def test_business_rule_prompt_healthcare():
    prompt = BusinessRulePromptBuilder().build("healthcare")
    assert "Healthcare" in prompt or "Clinical" in prompt
    assert "PHI" in prompt


def test_business_rule_prompt_ecommerce():
    prompt = BusinessRulePromptBuilder().build("ecommerce")
    assert "Commerce" in prompt or "Retail" in prompt
    assert "cart" in prompt.lower() or "product" in prompt.lower()


def test_business_rule_prompt_with_existing_rules():
    prompt = BusinessRulePromptBuilder().build(
        "fintech",
        existing_rules=["Require auth", "Encrypt data"],
    )
    assert "Require auth" in prompt
    assert "Encrypt data" in prompt
    assert "DO NOT duplicate" in prompt


def test_business_rule_prompt_general_fallback():
    prompt = BusinessRulePromptBuilder().build("unknown_type")
    assert "General Web Application" in prompt
