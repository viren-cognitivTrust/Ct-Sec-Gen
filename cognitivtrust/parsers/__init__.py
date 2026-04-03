"""Input parsing and normalization for rule/policy files.

This package provides:
- PolicyParser: Parses YAML/JSON rule files into raw rule dicts
- PolicyNormalizer: Normalizes raw rules into structured NormalizedPolicy
"""

from cognitivtrust.parsers.parser import PolicyParser
from cognitivtrust.parsers.normalizer import PolicyNormalizer

__all__ = ["PolicyParser", "PolicyNormalizer"]
