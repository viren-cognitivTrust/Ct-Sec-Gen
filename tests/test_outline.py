from pathlib import Path

from ct_secure_gen.parse.outline import build_outline, language_label


def test_language_label(tmp_path: Path) -> None:
    assert language_label(Path("a.py")) == "python"
    assert language_label(Path("x.tsx")) == "tsx"


def test_build_outline_python() -> None:
    src = "def foo():\n    return 1\n"
    outline = build_outline(src, Path("m.py"))
    assert "module @1" in outline or "function_definition @" in outline
