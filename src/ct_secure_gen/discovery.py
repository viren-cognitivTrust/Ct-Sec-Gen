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


def _is_devops_or_ci_file(path: Path, root: Path) -> bool:
    """Docker, Compose, and common CI workflow paths (for LLM + rule scans)."""
    try:
        rel_parts = [p.lower() for p in path.relative_to(root).parts]
    except ValueError:
        return False
    name = path.name
    nl = name.lower()
    if nl == "dockerfile" or nl.startswith("dockerfile.") or nl == "containerfile":
        return True
    if nl.startswith("docker-compose") and nl.endswith((".yml", ".yaml")):
        return True
    if nl in (
        "azure-pipelines.yml",
        "azure-pipelines.yaml",
        ".gitlab-ci.yml",
        ".gitlab-ci.yaml",
        "jenkinsfile",
        "jenkinsfile.jenkins",
    ):
        return True
    if len(rel_parts) >= 3 and rel_parts[-3] == ".github" and rel_parts[-2] == "workflows":
        return path.suffix.lower() in (".yml", ".yaml")
    return False


_K8S_MANIFEST_DIR_PARTS = frozenset(
    {
        "deploy",
        "deployment",
        "k8s",
        "kubernetes",
        "manifests",
        "helm",
        "charts",
        "kube",
        "infra",
        "infrastructure",
    }
)


def _is_k8s_or_nginx_config_path(path: Path, root: Path) -> bool:
    """YAML under common K8s/Helm paths; nginx.conf and conf.d / sites-* .conf."""
    try:
        rel_parts = [p.lower() for p in path.relative_to(root).parts]
    except ValueError:
        return False
    parent = path.parent.name.lower()
    name = path.name.lower()
    suf = path.suffix.lower()

    if name == "nginx.conf":
        return True
    if parent == "conf.d" and suf == ".conf":
        return True
    if parent in ("sites-enabled", "sites-available") and suf == ".conf":
        return True

    if suf in (".yml", ".yaml"):
        if any(p in _K8S_MANIFEST_DIR_PARTS for p in rel_parts):
            return True
    return False


def _walk_devops_ci(root: Path) -> list[Path]:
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
                elif child.is_file() and (
                    _is_devops_or_ci_file(child, root) or _is_k8s_or_nginx_config_path(child, root)
                ):
                    out.append(child)
        except OSError:
            continue
    return out


def discover_all_scan_files(root: Path) -> list[Path]:
    """
    Code sources (Python / JS/TS) plus Docker, CI, K8s/Helm YAML, and nginx configs.
    Used for graph index scope, LLM per-file scan, rule-based detection, and config graph.
    """
    root = root.resolve()
    if not root.is_dir():
        return []
    code = _walk_sources(root)
    extra = _walk_devops_ci(root)
    merged = sorted(set(code) | set(extra), key=lambda p: str(p.resolve()).lower())
    return merged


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
