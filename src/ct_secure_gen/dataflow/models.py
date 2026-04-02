from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class SinkHit:
    line: int
    sink_kind: str
    detail: str
    taint_labels: frozenset[str] = field(default_factory=frozenset)


@dataclass
class FunctionFlowSummary:
    name: str
    lineno: int
    params: list[str]
    sink_hits: list[SinkHit] = field(default_factory=list)
