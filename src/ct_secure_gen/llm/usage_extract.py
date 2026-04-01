from __future__ import annotations

from typing import Any


def usage_triple_from_response(obj: Any) -> tuple[int | None, int | None, int | None]:
    """Read prompt_tokens, completion_tokens, total_tokens from OpenAI-style or HF-style responses."""
    usage = getattr(obj, "usage", None)
    if usage is None:
        return None, None, None
    return (
        _int_or_none(getattr(usage, "prompt_tokens", None)),
        _int_or_none(getattr(usage, "completion_tokens", None)),
        _int_or_none(getattr(usage, "total_tokens", None)),
    )


def _int_or_none(v: Any) -> int | None:
    if v is None:
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None
