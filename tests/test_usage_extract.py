from types import SimpleNamespace

from ct_secure_gen.llm.usage_extract import usage_triple_from_response


def test_usage_triple_from_openai_style() -> None:
    resp = SimpleNamespace(
        usage=SimpleNamespace(prompt_tokens=100, completion_tokens=20, total_tokens=120)
    )
    assert usage_triple_from_response(resp) == (100, 20, 120)


def test_usage_triple_missing() -> None:
    assert usage_triple_from_response(SimpleNamespace()) == (None, None, None)
