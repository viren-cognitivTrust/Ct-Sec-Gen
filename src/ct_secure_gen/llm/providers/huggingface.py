from __future__ import annotations

from typing import Any

from ct_secure_gen.llm.chat_types import LLMChatResult
from ct_secure_gen.llm.usage_extract import usage_triple_from_response


def hf_chat_completion(
    *,
    api_key: str,
    model: str,
    messages: list[dict[str, Any]],
    base_url: str | None,
    timeout: float,
) -> LLMChatResult:
    from huggingface_hub import InferenceClient

    kwargs: dict[str, Any] = {"model": model, "token": api_key, "timeout": timeout}
    if base_url:
        kwargs["base_url"] = base_url
    client = InferenceClient(**kwargs)
    out = client.chat_completion(messages=messages, max_tokens=4096)
    if out is None:
        return LLMChatResult(text="")
    choices = getattr(out, "choices", None) or []
    if not choices:
        pt, ct, tt = usage_triple_from_response(out)
        return LLMChatResult(text="", prompt_tokens=pt, completion_tokens=ct, total_tokens=tt)
    msg = getattr(choices[0], "message", None)
    if msg is None:
        pt, ct, tt = usage_triple_from_response(out)
        return LLMChatResult(text="", prompt_tokens=pt, completion_tokens=ct, total_tokens=tt)
    content = getattr(msg, "content", None)
    if isinstance(content, str):
        text = content.strip()
    elif isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                parts.append(str(block.get("text", "")))
        text = "".join(parts).strip()
    else:
        text = str(content or "").strip()
    pt, ct, tt = usage_triple_from_response(out)
    return LLMChatResult(text=text, prompt_tokens=pt, completion_tokens=ct, total_tokens=tt)
