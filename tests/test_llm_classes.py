"""Tests for LLM client and analyzer classes."""

from unittest.mock import patch, MagicMock

from cognitivtrust.llm.client import LLMClient
from cognitivtrust.llm.analyzer import SecurityAnalyzer
from cognitivtrust.llm.refiner import RuleRefiner


def test_client_unavailable_without_key():
    client = LLMClient(api_key=None)
    with patch.dict("os.environ", {}, clear=True):
        c = LLMClient()
    assert not c.is_available


def test_client_available_with_key():
    client = LLMClient(api_key="test-key")
    assert client.is_available


def test_client_call_returns_none_when_unavailable():
    client = LLMClient(api_key=None)
    result = client.call("system", "user")
    assert result is None


def test_analyzer_returns_none_when_llm_unavailable():
    client = MagicMock(spec=LLMClient)
    client.is_available = False
    client.call.return_value = None
    analyzer = SecurityAnalyzer(client)
    result = analyzer.analyze("a fintech app")
    assert result is None


def test_refiner_returns_none_when_llm_unavailable():
    client = MagicMock(spec=LLMClient)
    client.call.return_value = None
    refiner = RuleRefiner(client)
    result = refiner.refine([{"title": "test", "description": "test"}])
    assert result is None


def test_analyzer_with_mock_llm():
    client = MagicMock(spec=LLMClient)
    client.is_available = True
    client.call.side_effect = [
        {
            "application_type": "fintech",
            "project_description": "Payment API",
            "rules": [
                {
                    "title": "Auth required",
                    "description": "All endpoints need auth",
                    "category": "authentication",
                    "severity": "critical",
                    "enforcement": "required",
                    "guidance": "Add auth middleware",
                }
            ],
        },
        {
            "business_rules": [
                {
                    "title": "Transaction integrity",
                    "description": "Validate amounts server-side",
                    "category": "input_validation",
                    "severity": "critical",
                    "enforcement": "required",
                    "guidance": "Calculate totals server-side",
                }
            ],
        },
    ]

    analyzer = SecurityAnalyzer(client)
    result = analyzer.analyze("Fintech payment API")

    assert result is not None
    assert result["application_type"] == "fintech"
    assert len(result["rules"]) == 2
    assert client.call.call_count == 2


def test_refiner_with_mock_llm():
    client = MagicMock(spec=LLMClient)
    client.call.return_value = {
        "rules": [
            {
                "title": "Normalized rule",
                "description": "A refined rule",
                "category": "authentication",
                "severity": "critical",
                "enforcement": "required",
                "guidance": "Detailed guidance",
            }
        ]
    }

    refiner = RuleRefiner(client)
    result = refiner.refine([{"title": "raw rule"}])

    assert result is not None
    assert len(result["rules"]) == 1
    assert result["rules"][0]["title"] == "Normalized rule"
