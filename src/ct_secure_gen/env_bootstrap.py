from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv


def load_env_files(scan_root: Path | None = None) -> None:
    """Load `.env` from cwd, then optional `<scan_root>/.env` (does not override existing vars)."""
    load_dotenv()
    if scan_root is not None:
        local = (scan_root.resolve() / ".env").resolve()
        if local.is_file():
            load_dotenv(local, override=False)


def env_str(name: str, default: str) -> str:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip()


def env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default
