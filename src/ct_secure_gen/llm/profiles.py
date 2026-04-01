from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Literal

ProviderName = Literal["openai", "groq", "huggingface"]


@dataclass(frozen=True)
class LLMProfile:
    index: int
    provider: ProviderName
    api_key: str
    model: str
    base_url: str | None


def _normalize_provider(raw: str) -> ProviderName | None:
    v = raw.strip().lower()
    if v in ("openai", "oai"):
        return "openai"
    if v == "groq":
        return "groq"
    if v in ("huggingface", "hf", "hugging_face"):
        return "huggingface"
    return None


def active_profile_index() -> int:
    return int(os.environ.get("CTSG_LLM_ACTIVE", "1").strip() or "1")


def load_active_profile() -> LLMProfile | None:
    """Return the active profile if API key and model are set; else None."""
    n = active_profile_index()
    prefix = f"CTSG_LLM_{n}_"
    prov_raw = os.environ.get(f"{prefix}PROVIDER", "openai").strip()
    provider = _normalize_provider(prov_raw)
    if provider is None:
        return None

    api_key = (os.environ.get(f"{prefix}API_KEY") or "").strip()
    model = (os.environ.get(f"{prefix}MODEL") or "").strip()
    if not api_key or not model:
        return None

    base = (os.environ.get(f"{prefix}BASE_URL") or "").strip() or None
    return LLMProfile(index=n, provider=provider, api_key=api_key, model=model, base_url=base)
