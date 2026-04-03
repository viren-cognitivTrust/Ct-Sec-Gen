from __future__ import annotations

import logging
import os
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlparse

_log = logging.getLogger("ct_secure_gen.remote")


def is_probably_remote_url(value: str) -> bool:
    """
    True if *value* looks like a git remote (HTTPS/HTTP or scp-style git@host:path).
    Local paths like ``.`` or ``C:\\foo`` are False.
    """
    s = value.strip()
    if not s:
        return False
    low = s.lower()
    if low.startswith(("https://", "http://", "git://", "ssh://")):
        return True
    # git@github.com:org/repo.git
    if s.startswith("git@") and ":" in s:
        return True
    return False


def _authenticated_url_if_github(https_url: str) -> str:
    """
    If URL is github.com HTTPS without credentials, prepend token from env when set.
    Uses GITHUB_TOKEN or CTSG_GITHUB_TOKEN (same value; first wins).
    """
    token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("CTSG_GITHUB_TOKEN") or "").strip()
    if not token:
        return https_url
    try:
        p = urlparse(https_url)
    except Exception:
        return https_url
    if p.scheme not in ("http", "https"):
        return https_url
    host = (p.hostname or "").lower()
    if "github.com" not in host:
        return https_url
    if p.username:
        return https_url
    # https://github.com/org/repo -> https://TOKEN@github.com/org/repo
    netloc = f"{token}@{p.netloc}"
    return p._replace(netloc=netloc).geturl()


def clone_git_repository(
    url: str,
    target_dir: Path,
    *,
    branch: str | None = None,
    depth: int = 1,
) -> None:
    """
    Shallow clone *url* into *target_dir* (directory must not exist or be empty).
    Requires ``git`` on PATH. Raises subprocess.CalledProcessError on failure.
    """
    target_dir = target_dir.resolve()
    if target_dir.exists() and any(target_dir.iterdir()):
        raise ValueError(f"clone target must be empty: {target_dir}")

    target_dir.parent.mkdir(parents=True, exist_ok=True)
    clone_url = url.strip()
    if clone_url.lower().startswith("https://"):
        clone_url = _authenticated_url_if_github(clone_url)

    cmd: list[str] = ["git", "clone", "--depth", str(depth)]
    if branch:
        cmd.extend(["--branch", branch])
    cmd.extend([clone_url, str(target_dir)])

    _log.info("git clone (depth=%s) into %s", depth, target_dir)
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        _log.error("git clone failed: %s", err[:2000])
        raise subprocess.CalledProcessError(proc.returncode, cmd, proc.stdout, proc.stderr)


def git_available() -> bool:
    return shutil.which("git") is not None
