"""Dependency-free contracts shared by all adapters."""
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import math
from typing import Any, Protocol


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    created_at: float

    def __post_init__(self):
        if isinstance(self.pid, bool) or not isinstance(self.pid, int) or self.pid < 0:
            raise ValueError("Process ID must be a nonnegative integer")
        if (isinstance(self.created_at, bool) or not isinstance(self.created_at, (int, float))
                or not math.isfinite(self.created_at) or self.created_at < 0):
            raise ValueError("Process creation time must be a nonnegative finite number")

    @property
    def key(self) -> str:
        created_microseconds = int(round(self.created_at * 1_000_000))
        return f"pid:{self.pid}:created_us:{created_microseconds}"


@dataclass(frozen=True)
class Observation:
    kind: str
    subject: str
    data: dict[str, Any]
    timestamp: str = field(default_factory=utc_now)
    source: str = "unspecified"

    @property
    def observation_id(self) -> str:
        payload = json.dumps(
            {"kind": self.kind, "subject": self.subject, "data": self.data,
             "timestamp": self.timestamp, "source": self.source},
            sort_keys=True, separators=(",", ":"), default=str,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class EvidenceReference:
    observation_id: str
    kind: str
    subject: str
    timestamp: str
    source: str
    relationship: str = "related"
    summary: dict[str, Any] = field(default_factory=dict)


@dataclass
class InvestigationContext:
    context_id: str
    tenant_id: str | None
    process_identity: str | None
    ancestry: list[str]
    evidence: list[EvidenceReference]
    window_seconds: int
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)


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
    investigation: InvestigationContext | None = None

    @property
    def key(self) -> tuple[str, str, str]:
        return self.rule_id, self.observation.kind, self.observation.subject

    def to_dict(self) -> dict:
        return asdict(self)


class AIReviewer(Protocol):
    def review(self, finding: Finding) -> dict: ...
