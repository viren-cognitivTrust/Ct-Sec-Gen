from __future__ import annotations

from pathlib import Path

# Directories we never descend into (VCS, deps, build, env).
_SKIP_DIR_NAMES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "ENV",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".eggs",
    }
)

# Phase 1: Python + JavaScript/TypeScript sources.
_SOURCE_SUFFIXES = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
    }
)


def _should_skip_dir(name: str) -> bool:
    if name in _SKIP_DIR_NAMES:
        return True
    if name.endswith(".egg-info"):
        return True
    return False


def discover_source_files(root: Path) -> list[Path]:
    """Return sorted source files under root, skipping common non-source trees."""
    root = root.resolve()
    if not root.is_dir():
        return []
    return sorted(_walk_sources(root))


def _walk_sources(root: Path) -> list[Path]:
    out: list[Path] = []
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            for child in sorted(current.iterdir(), key=lambda p: p.name.lower()):
                if child.is_dir():
                    if _should_skip_dir(child.name):
                        continue
                    stack.append(child)
                elif child.is_file() and child.suffix.lower() in _SOURCE_SUFFIXES:
                    out.append(child)
        except OSError:
            continue
    return out
