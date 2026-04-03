from __future__ import annotations

import pytest
from pathlib import Path


@pytest.fixture
def sample_description() -> str:
    return (
        "Fintech payment API where admin routes must require authentication, "
        "SQL must be parameterized, sensitive data must not be logged, "
        "and role-based access control is required"
    )


@pytest.fixture
def sample_rule_file(tmp_path: Path) -> Path:
    content = """\
rules:
  - title: Require authentication on all endpoints
    description: Every API endpoint must validate user identity before processing
    category: authentication
    severity: critical

  - title: Use parameterized queries
    description: All SQL must use parameterized statements
    severity: critical

  - title: Never log PII
    description: Personal data must not appear in application logs
    category: logging
"""
    p = tmp_path / "input-policy.yml"
    p.write_text(content, encoding="utf-8")
    return p


@pytest.fixture
def sample_freeform_rule_file(tmp_path: Path) -> Path:
    content = """\
authentication:
  - All routes require login
  - MFA for admin users

data_protection:
  - Encrypt data at rest
  - Never store plaintext passwords
"""
    p = tmp_path / "freeform-policy.yml"
    p.write_text(content, encoding="utf-8")
    return p
