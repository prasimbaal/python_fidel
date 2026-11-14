"""Application orchestration independent of Qt; UI is only an adapter."""
import ntpath
from .config import Settings
from .models import Observation
from .rules import RuleEngine
from .store import FindingStore
from .domains import domain_matches


class InspectionService:
    def __init__(self, settings: Settings, repository=None, tenant_id=None):
        self.settings = settings
        self.engine = RuleEngine.load(settings.rules_path, settings.disabled_rules)
        self.store = FindingStore()
        self.exclusions = {ntpath.normcase(ntpath.normpath(p)) for p in settings.excluded_paths}
        self.repository, self.tenant_id = repository, tenant_id
        if repository is not None:
            if not tenant_id:
                raise ValueError("Persistent inspection requires an explicit tenant ID")
            profile = repository.profile(tenant_id)
            self.store.tenant = {"id": tenant_id, "name": profile["name"]}
            for finding in repository.load_findings(tenant_id):
                self.store.findings[finding.key] = finding

    def ingest_many(self, observations):
        if self.repository:
            with self.repository.transaction():
                for observation in observations:
                    self.ingest(observation)
        else:
            for observation in observations:
                self.ingest(observation)

    def ingest(self, observation: Observation):
        if self.is_excluded(observation):
            return
        trusted = (self.settings.domain_exception_mode == "suppress" and observation.kind in {"packet", "proxy"}
                   and any(domain_matches(observation.data.get(key, ""), self.settings.trusted_domains) for key in ("http_host", "dns_query")))
        findings = [] if trusted else self.engine.evaluate(observation)
        self.store.record(observation, findings)
        if self.repository:
            for finding in findings:
                self.repository.save_finding(self.tenant_id, finding)

    def is_excluded(self, observation: Observation) -> bool:
        path = observation.data.get("path")
        return bool(path and ntpath.normcase(ntpath.normpath(path)) in self.exclusions)
