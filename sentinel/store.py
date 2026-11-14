"""Bounded in-memory finding repository with repeat aggregation and atomic export."""
from collections import OrderedDict, deque
import json
from pathlib import Path
from .models import Finding, Observation, utc_now


class FindingStore:
    def __init__(self, limit=2000, observation_limit=2000):
        self.limit = limit
        self.findings = OrderedDict()
        self.observations = deque(maxlen=observation_limit)
        self.total_observations = 0
        self.tenant = None

    def record(self, observation: Observation, findings: list[Finding]):
        self.total_observations += 1
        self.observations.append(observation)
        for finding in findings:
            previous = self.findings.pop(finding.key, None)
            if previous:
                finding.count = previous.count + 1
                finding.first_seen = previous.first_seen
            finding.last_seen = observation.timestamp
            self.findings[finding.key] = finding
            while len(self.findings) > self.limit:
                self.findings.popitem(last=False)

    def export(self, filename: str):
        target = Path(filename)
        temporary = target.with_suffix(target.suffix + ".tmp")
        report = {"application": "Sentinel Desk", "version": 1, "exported_at": utc_now(),
                  "total_observations": self.total_observations,
                  "findings": [f.to_dict() for f in self.findings.values()]}
        if self.tenant:
            report["tenant"] = self.tenant
        temporary.write_text(json.dumps(report, indent=2), encoding="utf-8")
        temporary.replace(target)
