from __future__ import annotations

import logging
import os
import sys

_LOG_NAME = "ct_secure_gen"


def setup_logging() -> None:
    """
    Configure the ct_secure_gen logger (stderr). Safe to call multiple times.
    Level from env CTSG_LOG_LEVEL (default INFO): DEBUG, INFO, WARNING, ERROR, CRITICAL.
    """
    raw = (os.environ.get("CTSG_LOG_LEVEL") or "INFO").strip().upper()
    level = getattr(logging, raw, None)
    if not isinstance(level, int):
        level = logging.INFO

    log = logging.getLogger(_LOG_NAME)
    log.setLevel(level)

    if not log.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setLevel(logging.DEBUG)
        handler.setFormatter(
            logging.Formatter(
                fmt="%(asctime)s %(levelname)s [%(name)s] %(message)s",
                datefmt="%H:%M:%S",
            )
        )
        log.addHandler(handler)
        log.propagate = False
    else:
        for h in log.handlers:
            h.setLevel(logging.DEBUG)
        log.setLevel(level)


def get_logger(name: str | None = None) -> logging.Logger:
    """Child logger under ct_secure_gen (e.g. scan, llm)."""
    suffix = name.strip(".") if name else ""
    return logging.getLogger(f"{_LOG_NAME}.{suffix}" if suffix else _LOG_NAME)
