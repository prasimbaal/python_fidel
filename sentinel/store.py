"""Bounded in-memory finding repository with repeat aggregation and atomic export."""
from collections import OrderedDict, deque
import json
from pathlib import Path
from .models import Finding, InvestigationContext, Observation, utc_now


class FindingStore:
    def __init__(self, limit=2000, observation_limit=2000):
        self.limit = limit
        self.findings = OrderedDict()
        self.observations = deque(maxlen=observation_limit)
        self.total_observations = 0
        self.tenant: dict[str, str] | None = None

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

    def attach_investigation(
        self, process_identity: str | None, context: InvestigationContext
    ):
        if not process_identity or context.process_identity != process_identity:
            return []
        self._validate_context_tenant(context)
        updated = []
        evidence_ids = {reference.observation_id for reference in context.evidence}
        for finding in self.findings.values():
            if (finding.observation.data.get("process_identity") == process_identity
                    and finding.observation.observation_id in evidence_ids):
                finding.investigation = context
                updated.append(finding)
        return updated

    def apply_correlation_update(
        self, original_observation_id: str, observation: Observation,
        context: InvestigationContext,
    ):
        self._validate_context_tenant(context)
        self.observations = deque(
            (observation if item.observation_id == original_observation_id else item
             for item in self.observations),
            maxlen=self.observations.maxlen,
        )
        updated = []
        evidence_ids = {reference.observation_id for reference in context.evidence}
        for finding in self.findings.values():
            if finding.observation.observation_id == original_observation_id:
                finding.observation = observation
                finding.investigation = context
                updated.append(finding)
            elif (finding.observation.data.get("process_identity") == context.process_identity
                  and finding.observation.observation_id in evidence_ids):
                finding.investigation = context
                updated.append(finding)
        return updated

    def _validate_context_tenant(self, context):
        tenant_id = self.tenant["id"] if self.tenant else None
        if context.tenant_id != tenant_id:
            raise ValueError("Investigation context belongs to a different tenant")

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
