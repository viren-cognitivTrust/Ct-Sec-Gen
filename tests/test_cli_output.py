import json
from argparse import Namespace
from pathlib import Path

import pytest

from ct_secure_gen.cli import _cmd_scan


@pytest.fixture(autouse=True)
def _no_llm_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CTSG_LLM_ACTIVE", "1")
    monkeypatch.setenv("CTSG_LLM_1_PROVIDER", "openai")
    monkeypatch.setenv("CTSG_LLM_1_API_KEY", "")
    monkeypatch.setenv("CTSG_LLM_1_MODEL", "")


def test_scan_writes_json_to_output_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    out = tmp_path / "reports" / "scan.json"
    args = Namespace(path=str(proj), json=False, output=str(out))
    assert _cmd_scan(args) == 0
    assert out.is_file()
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["tool"] == "ct-secure-gen"
    assert "findings" in data
    captured = capsys.readouterr()
    assert "ct-secure-gen" in captured.out
    assert captured.out.strip().startswith("ct-secure-gen")


def test_scan_json_and_output_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    proj = tmp_path / "p"
    proj.mkdir()
    out = tmp_path / "out.json"
    args = Namespace(path=str(proj), json=True, output=str(out))
    assert _cmd_scan(args) == 0
    file_data = json.loads(out.read_text(encoding="utf-8"))
    stdout_data = json.loads(capsys.readouterr().out)
    assert file_data == stdout_data
