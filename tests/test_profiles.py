from ct_secure_gen.llm.profiles import load_active_profile


def test_load_active_profile_missing_returns_none(monkeypatch) -> None:
    monkeypatch.setenv("CTSG_LLM_ACTIVE", "1")
    monkeypatch.setenv("CTSG_LLM_1_PROVIDER", "openai")
    monkeypatch.setenv("CTSG_LLM_1_API_KEY", "")
    monkeypatch.setenv("CTSG_LLM_1_MODEL", "")
    assert load_active_profile() is None


def test_load_active_profile_openai(monkeypatch) -> None:
    monkeypatch.setenv("CTSG_LLM_ACTIVE", "1")
    monkeypatch.setenv("CTSG_LLM_1_PROVIDER", "openai")
    monkeypatch.setenv("CTSG_LLM_1_API_KEY", "sk-test")
    monkeypatch.setenv("CTSG_LLM_1_MODEL", "gpt-4.1-mini")
    p = load_active_profile()
    assert p is not None
    assert p.provider == "openai"
    assert p.model == "gpt-4.1-mini"
    assert p.base_url is None


def test_load_active_profile_groq(monkeypatch) -> None:
    monkeypatch.setenv("CTSG_LLM_ACTIVE", "2")
    monkeypatch.setenv("CTSG_LLM_2_PROVIDER", "groq")
    monkeypatch.setenv("CTSG_LLM_2_API_KEY", "gsk-test")
    monkeypatch.setenv("CTSG_LLM_2_MODEL", "llama-3.3-70b-versatile")
    p = load_active_profile()
    assert p is not None
    assert p.provider == "groq"


def test_load_active_profile_hf(monkeypatch) -> None:
    monkeypatch.setenv("CTSG_LLM_ACTIVE", "3")
    monkeypatch.setenv("CTSG_LLM_3_PROVIDER", "huggingface")
    monkeypatch.setenv("CTSG_LLM_3_API_KEY", "hf_test")
    monkeypatch.setenv("CTSG_LLM_3_MODEL", "meta-llama/Llama-3.1-8B-Instruct")
    p = load_active_profile()
    assert p is not None
    assert p.provider == "huggingface"
