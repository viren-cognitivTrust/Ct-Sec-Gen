from pathlib import Path

from ct_secure_gen.llm import analyze as analyze_mod
from ct_secure_gen.llm.chat_types import LLMChatResult
from ct_secure_gen.scan_run import run_scan


def test_run_scan_populates_findings_with_mock_llm(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("CTSG_LLM_ACTIVE", "1")
    monkeypatch.setenv("CTSG_LLM_1_PROVIDER", "openai")
    monkeypatch.setenv("CTSG_LLM_1_API_KEY", "sk-test")
    monkeypatch.setenv("CTSG_LLM_1_MODEL", "dummy")
    monkeypatch.setenv("CTSG_LLM_MAX_FILES", "50")
    monkeypatch.setenv("CTSG_RULES_ENABLED", "0")
    monkeypatch.setenv("CTSG_AGENT_MODE", "0")

    (tmp_path / "x.py").write_text("def foo():\n    return 1\n", encoding="utf-8")

    def fake_chat(profile, messages, timeout):  # noqa: ANN001
        return LLMChatResult(
            text='{"findings": [{"title": "Test issue", "severity": "low", "attack_path": []}]}',
            prompt_tokens=42,
            completion_tokens=7,
            total_tokens=49,
        )

    monkeypatch.setattr(analyze_mod, "chat_completion", fake_chat)

    r = run_scan(tmp_path)
    assert len(r.findings) == 1
    assert r.findings[0]["title"] == "Test issue"
    assert r.findings[0]["source_file"] == "x.py"
    assert r.findings[0]["llm_provider"] == "openai"
    assert r.findings[0]["prompt_version"] == 8
