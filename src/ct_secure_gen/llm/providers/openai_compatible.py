from __future__ import annotations

from typing import Any

from ct_secure_gen.llm.chat_types import LLMChatResult
from ct_secure_gen.llm.usage_extract import usage_triple_from_response


def openai_compatible_chat(
    *,
    api_key: str,
    model: str,
    messages: list[dict[str, Any]],
    base_url: str | None,
    timeout: float,
) -> LLMChatResult:
    from openai import OpenAI

    kwargs: dict[str, Any] = {"api_key": api_key, "timeout": timeout}
    if base_url:
        kwargs["base_url"] = base_url
    client = OpenAI(**kwargs)
    resp = client.chat.completions.create(
        model=model,
        messages=messages,
        temperature=0.2,
    )
    choice = resp.choices[0].message
    text = (choice.content or "").strip()
    pt, ct, tt = usage_triple_from_response(resp)
    return LLMChatResult(text=text, prompt_tokens=pt, completion_tokens=ct, total_tokens=tt)
