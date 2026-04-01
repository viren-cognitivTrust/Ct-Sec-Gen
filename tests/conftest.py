import pytest


@pytest.fixture(autouse=True)
def _quiet_logging_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep test output clean unless a test needs logs."""
    monkeypatch.setenv("CTSG_LOG_LEVEL", "ERROR")
