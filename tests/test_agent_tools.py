from __future__ import annotations

import json
from pathlib import Path

from ct_secure_gen.llm.agent_tools import ToolContext, execute_security_tool, resolve_path_under_root


def test_resolve_path_rejects_parent_traversal(tmp_path: Path) -> None:
    root = tmp_path.resolve()
    (root / "safe.txt").write_text("ok", encoding="utf-8")
    assert resolve_path_under_root(root, "../outside") is None
    assert resolve_path_under_root(root, "safe/../outside") is None


def test_read_file_snippet_respects_scan_root(tmp_path: Path) -> None:
    root = tmp_path.resolve()
    f = root / "a.py"
    f.write_text("line1\nline2\nline3\n", encoding="utf-8")
    ctx = ToolContext(
        scan_root=root,
        repo_index=None,
        max_snippet_lines=50,
        max_tool_response_chars=10_000,
    )
    out = execute_security_tool(
        "read_file_snippet",
        {"relative_path": "a.py", "start_line": 2, "end_line": 3},
        ctx,
    )
    data = json.loads(out)
    assert "2|line2" in data["snippet"]
    assert "3|line3" in data["snippet"]


def test_read_file_snippet_unknown_tool_returns_error() -> None:
    ctx = ToolContext(
        scan_root=Path(".").resolve(),
        repo_index=None,
        max_snippet_lines=10,
        max_tool_response_chars=1000,
    )
    out = execute_security_tool("not_a_real_tool", {}, ctx)
    assert "unknown_tool" in out
