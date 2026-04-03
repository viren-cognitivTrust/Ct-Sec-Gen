from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class RuleCategory(str, Enum):
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    DATA_PROTECTION = "data_protection"
    INPUT_VALIDATION = "input_validation"
    LOGGING = "logging"
    ENCRYPTION = "encryption"
    API_SECURITY = "api_security"
    ERROR_HANDLING = "error_handling"
    SESSION_MANAGEMENT = "session_management"
    CONFIGURATION = "configuration"
    FRONTEND_SECURITY = "frontend_security"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Enforcement(str, Enum):
    REQUIRED = "required"
    RECOMMENDED = "recommended"
    OPTIONAL = "optional"


class RuleSource(str, Enum):
    TEMPLATE = "template"
    USER = "user"
    FILE = "file"
    LLM = "llm"


class SourceMode(str, Enum):
    DESCRIPTION = "description"
    RULE_FILE = "rule_file"


class PolicyRule(BaseModel):
    """A single security policy rule."""

    id: str = Field(description="Unique rule identifier, e.g. CT-AUTH-001")
    title: str
    description: str
    category: RuleCategory
    severity: Severity = Severity.MEDIUM
    enforcement: Enforcement = Enforcement.REQUIRED
    source: RuleSource = RuleSource.TEMPLATE
    guidance: str = Field(
        default="",
        description="Plain-English instruction for AI IDEs and coding agents",
    )


class ProjectInfo(BaseModel):
    name: str = "untitled"
    description: str = ""


class PolicyMetadata(BaseModel):
    generated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    generator_version: str = "0.1.0"
    source_mode: SourceMode = SourceMode.DESCRIPTION


class NormalizedPolicy(BaseModel):
    """The single internal model that both input modes produce."""

    version: str = "1.0"
    project: ProjectInfo = Field(default_factory=ProjectInfo)
    application_type: str = "general"
    rules: list[PolicyRule] = Field(default_factory=list)
    metadata: PolicyMetadata = Field(default_factory=PolicyMetadata)


class GenerationResult(BaseModel):
    """Result of a policy generation run."""

    policy_path: str
    instructions_path: str
    rules_count: int
    application_type: str
    source_mode: SourceMode
    llm_used: bool = False
    warnings: list[str] = Field(default_factory=list)


# --- Helper for building rule IDs ---

_CATEGORY_PREFIX = {
    RuleCategory.AUTHENTICATION: "AUTH",
    RuleCategory.AUTHORIZATION: "AUTHZ",
    RuleCategory.DATA_PROTECTION: "DATA",
    RuleCategory.INPUT_VALIDATION: "INPUT",
    RuleCategory.LOGGING: "LOG",
    RuleCategory.ENCRYPTION: "ENC",
    RuleCategory.API_SECURITY: "API",
    RuleCategory.ERROR_HANDLING: "ERR",
    RuleCategory.SESSION_MANAGEMENT: "SESS",
    RuleCategory.CONFIGURATION: "CFG",
    RuleCategory.FRONTEND_SECURITY: "FE",
}


def make_rule_id(category: RuleCategory, index: int) -> str:
    prefix = _CATEGORY_PREFIX.get(category, "GEN")
    return f"CT-{prefix}-{index:03d}"
