"""Rule management: engine, merging, and frontend security rules.

This package provides:
- RuleEngine: Orchestrates template loading and rule generation
- RuleMerger: Deduplicates and merges rules from multiple sources
- FrontendSecurityRules: Generates frontend-specific security rules
"""

from cognitivtrust.rules.engine import RuleEngine
from cognitivtrust.rules.merger import RuleMerger
from cognitivtrust.rules.frontend import FrontendSecurityRules

__all__ = ["RuleEngine", "RuleMerger", "FrontendSecurityRules"]
