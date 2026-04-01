from pathlib import Path

from ct_secure_gen.discovery import discover_source_files


def test_discover_skips_node_modules_and_git(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "bad.js").write_text("eval('1')\n", encoding="utf-8")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("[core]\n", encoding="utf-8")

    found = discover_source_files(tmp_path)
    assert [p.name for p in found] == ["a.py"]


def test_discover_typescript_and_js(tmp_path: Path) -> None:
    (tmp_path / "app.ts").write_text("export {}\n", encoding="utf-8")
    (tmp_path / "b.jsx").write_text("export default null\n", encoding="utf-8")

    found = discover_source_files(tmp_path)
    names = sorted(p.name for p in found)
    assert names == ["app.ts", "b.jsx"]
