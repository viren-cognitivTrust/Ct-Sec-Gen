from __future__ import annotations

from pathlib import Path

import pytest

from ct_secure_gen.remote_scan import clone_git_repository, is_probably_remote_url


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://github.com/org/repo", True),
        ("http://example.com/r.git", True),
        ("git@github.com:org/repo.git", True),
        ("ssh://git@github.com/org/repo.git", True),
        (".", False),
        ("..", False),
        (r"C:\foo\bar", False),
        ("./src", False),
        ("relative/path", False),
    ],
)
def test_is_probably_remote_url(value: str, expected: bool) -> None:
    assert is_probably_remote_url(value) is expected


def test_clone_git_repository_requires_empty_target(tmp_path: Path) -> None:
    dirty = tmp_path / "dirty"
    dirty.mkdir()
    (dirty / "x.txt").write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="empty"):
        clone_git_repository("https://example.com/nope.git", dirty)
