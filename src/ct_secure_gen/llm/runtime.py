from __future__ import annotations

from typing import Any

from ct_secure_gen.llm.chat_types import LLMChatResult
from ct_secure_gen.llm.profiles import LLMProfile, ProviderName
from ct_secure_gen.llm.providers.huggingface import hf_chat_completion
from ct_secure_gen.llm.providers.openai_compatible import openai_compatible_chat


def _openai_base_url(profile: LLMProfile) -> str | None:
    if profile.base_url:
        return profile.base_url
    if profile.provider == "groq":
        return "https://api.groq.com/openai/v1"
    return None


def chat_completion(
    profile: LLMProfile,
    messages: list[dict[str, Any]],
    *,
    timeout: float,
) -> LLMChatResult:
    if profile.provider == "huggingface":
        return hf_chat_completion(
            api_key=profile.api_key,
            model=profile.model,
            messages=messages,
            base_url=profile.base_url,
            timeout=timeout,
        )

    # openai + groq: OpenAI-compatible HTTP API
    return openai_compatible_chat(
        api_key=profile.api_key,
        model=profile.model,
        messages=messages,
        base_url=_openai_base_url(profile),
        timeout=timeout,
    )


def provider_label(p: ProviderName) -> str:
    return {"openai": "openai", "groq": "groq", "huggingface": "huggingface"}[p]
