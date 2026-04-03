"""LLM integration for security policy generation.

This package provides:
- LLMClient: Low-level client for Groq/OpenAI-compatible APIs
- SecurityAnalyzer: Analyzes application descriptions using LLM
- RuleRefiner: Normalizes and refines raw rules using LLM
"""

from cognitivtrust.llm.client import LLMClient
from cognitivtrust.llm.analyzer import SecurityAnalyzer
from cognitivtrust.llm.refiner import RuleRefiner

__all__ = ["LLMClient", "SecurityAnalyzer", "RuleRefiner"]
