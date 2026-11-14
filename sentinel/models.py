"""Dependency-free contracts shared by all adapters."""
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class Observation:
    kind: str
    subject: str
    data: dict[str, Any]
    timestamp: str = field(default_factory=utc_now)


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    title: str
    explanation: str
    recommendation: str
    observation: Observation
    count: int = 1
    first_seen: str = field(default_factory=utc_now)
    last_seen: str = field(default_factory=utc_now)

    @property
    def key(self) -> tuple[str, str, str]:
        return self.rule_id, self.observation.kind, self.observation.subject

    def to_dict(self) -> dict:
        return asdict(self)


class AIReviewer(Protocol):
    def review(self, finding: Finding) -> dict: ...
