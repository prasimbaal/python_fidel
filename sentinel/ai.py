"""Reserved offline/online AI extension point; inference and network calls are deferred."""
from dataclasses import dataclass
from typing import Literal
from .models import Finding


@dataclass(frozen=True)
class AIConfiguration:
    mode: Literal["offline", "online"] = "offline"
    enabled: bool = False


class DeferredAIReviewer:
    def __init__(self, configuration: AIConfiguration | None = None):
        self.configuration = configuration or AIConfiguration()

    def review(self, finding: Finding) -> dict:
        raise NotImplementedError("AI review is deferred. Offline and online adapters are reserved for a future release.")
