"""Settings have no import-time file or network side effects."""
from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path


def data_directory() -> Path:
    return Path(os.environ.get("SENTINEL_DATA_DIR", Path(os.environ.get("LOCALAPPDATA", Path.home())) / "SentinelDesk"))


def settings_path() -> Path:
    return data_directory() / "settings.json"


@dataclass
class Settings:
    interval_seconds: float = 3.0
    rules_path: str = ""
    capture_interface: str = ""
    capture_filter: str = "ip or ip6"
    ai_url: str = "http://127.0.0.1:11434"
    ai_model: str = ""
    excluded_paths: list[str] = field(default_factory=list)
    disabled_rules: list[str] = field(default_factory=list)
    trusted_domains: list[str] = field(default_factory=list)
    domain_exception_mode: str = "bypass"

    def validate(self):
        from .domains import normalize_domain
        if self.domain_exception_mode not in {"bypass", "suppress"}:
            raise ValueError("Domain exception mode must be bypass or suppress")
        if not isinstance(self.trusted_domains, list) or not all(isinstance(p, str) for p in self.trusted_domains):
            raise ValueError("trusted_domains must be a list of domain names")
        self.trusted_domains = list(dict.fromkeys(normalize_domain(p) for p in self.trusted_domains))
        if not 1 <= self.interval_seconds <= 3600:
            raise ValueError("Sampling interval must be between 1 and 3600 seconds")
        if not isinstance(self.excluded_paths, list) or not all(isinstance(p, str) for p in self.excluded_paths):
            raise ValueError("excluded_paths must be a list of exact executable paths")
        if not isinstance(self.disabled_rules, list) or not all(isinstance(p, str) for p in self.disabled_rules):
            raise ValueError("disabled_rules must be a list of rule IDs")
        for name in ("rules_path", "capture_interface", "capture_filter", "ai_url", "ai_model"):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"{name} must be a string")
        return self

    @classmethod
    def load(cls, path: Path | None = None):
        path = path or settings_path()
        if not path.exists():
            return cls()
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Settings must be a JSON object")
        return cls(**raw).validate()

    def save(self, path: Path | None = None):
        self.validate()
        path = path or settings_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(asdict(self), indent=2), encoding="utf-8")
        temporary.replace(path)
