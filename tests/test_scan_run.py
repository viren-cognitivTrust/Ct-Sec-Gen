from pathlib import Path

from ct_secure_gen.scan_run import run_scan


def test_run_scan_empty_project(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("CTSG_LLM_ACTIVE", "1")
    monkeypatch.setenv("CTSG_LLM_1_PROVIDER", "openai")
    monkeypatch.setenv("CTSG_LLM_1_API_KEY", "")
    monkeypatch.setenv("CTSG_LLM_1_MODEL", "")
    r = run_scan(tmp_path)
    assert r.findings == []
    assert r.files_discovered == []
    assert str(tmp_path.resolve()) == r.root
    assert r.warnings
    assert any("LLM" in w for w in r.warnings)
