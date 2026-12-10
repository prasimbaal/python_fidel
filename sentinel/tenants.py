"""Local organization profiles and tenant-scoped history; no authentication server."""
from contextlib import contextmanager
from dataclasses import asdict
import json
from pathlib import Path
import sqlite3
import uuid
from .config import Settings, data_directory
from .models import (
    EvidenceReference, Finding, InvestigationContext, Observation, utc_now,
)


class TenantRepository:
    def __init__(self, filename: Path | None = None):
        self.filename = filename if filename is not None else data_directory() / "tenants.sqlite3"
        self.filename.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.filename)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS tenants (
                id TEXT PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE UNIQUE,
                contact TEXT NOT NULL, notes TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL, settings TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS findings (
                tenant_id TEXT NOT NULL REFERENCES tenants(id), rule_id TEXT NOT NULL,
                kind TEXT NOT NULL, subject TEXT NOT NULL, payload TEXT NOT NULL,
                last_seen TEXT NOT NULL, PRIMARY KEY (tenant_id,rule_id,kind,subject)
            );
            CREATE INDEX IF NOT EXISTS findings_tenant_time ON findings(tenant_id,last_seen);
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id),
                device_id TEXT NOT NULL, device_name TEXT NOT NULL, started_at TEXT NOT NULL,
                ended_at TEXT, outcome TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)
        if not self.db.execute("SELECT 1 FROM metadata WHERE key='device_id'").fetchone():
            self.db.execute("INSERT INTO metadata VALUES ('device_id',?)", (str(uuid.uuid4()),))
        self.db.commit()
        self.depth = 0

    def close(self):
        self.db.close()

    @contextmanager
    def transaction(self):
        self.depth += 1
        try:
            with self.db:
                yield
        finally:
            self.depth -= 1

    def _commit(self):
        if not self.depth:
            self.db.commit()

    def _require(self, tenant_id, active=False):
        row = self.db.execute("SELECT * FROM tenants WHERE id=?", (tenant_id,)).fetchone()
        if row is None or (active and row["status"] != "active"):
            raise ValueError("Unknown or archived tenant")
        return dict(row)

    def create(self, name, contact="", notes="", settings=None):
        name = name.strip()
        if not name or len(name) > 120:
            raise ValueError("Tenant name must have 1–120 characters")
        if len(contact) > 500 or len(notes) > 4000:
            raise ValueError("Contact or notes are too long")
        tenant_id = str(uuid.uuid4())
        settings = (settings or Settings()).validate()
        try:
            self.db.execute("INSERT INTO tenants VALUES (?,?,?,?,?,?,?)", (tenant_id, name, contact.strip(), notes.strip(), "active", utc_now(), json.dumps(asdict(settings))))
            self._commit()
        except sqlite3.IntegrityError as error:
            raise ValueError("A tenant with that name already exists") from error
        return tenant_id

    def default_tenant(self, settings=None):
        row = self.db.execute("SELECT id FROM tenants WHERE status='active' ORDER BY created_at LIMIT 1").fetchone()
        return row["id"] if row else self.create("Default organization", settings=settings)

    def list(self):
        return [dict(row) for row in self.db.execute("""
            SELECT t.id,t.name,t.contact,t.notes,t.status,t.created_at,
                   (SELECT count(*) FROM findings f WHERE f.tenant_id=t.id) AS findings,
                   (SELECT count(*) FROM sessions s WHERE s.tenant_id=t.id) AS sessions,
                   (SELECT max(started_at) FROM sessions s WHERE s.tenant_id=t.id) AS last_seen
            FROM tenants t ORDER BY t.name COLLATE NOCASE
        """)]

    def profile(self, tenant_id):
        return self._require(tenant_id)

    def settings(self, tenant_id):
        return Settings(**json.loads(self._require(tenant_id)["settings"])).validate()

    def save_settings(self, tenant_id, settings):
        self._require(tenant_id, active=True)
        self.db.execute("UPDATE tenants SET settings=? WHERE id=?", (json.dumps(asdict(settings.validate())), tenant_id))
        self._commit()

    def update(self, tenant_id, contact, notes, status):
        self._require(tenant_id)
        if status not in {"active", "archived"} or len(contact) > 500 or len(notes) > 4000:
            raise ValueError("Invalid tenant details")
        self.db.execute("UPDATE tenants SET contact=?,notes=?,status=? WHERE id=?", (contact.strip(), notes.strip(), status, tenant_id))
        self._commit()

    def save_finding(self, tenant_id, finding):
        self._require(tenant_id, active=True)
        self.db.execute("INSERT INTO findings VALUES (?,?,?,?,?,?) ON CONFLICT(tenant_id,rule_id,kind,subject) DO UPDATE SET payload=excluded.payload,last_seen=excluded.last_seen",
                        (tenant_id, *finding.key, json.dumps(finding.to_dict()), finding.last_seen))
        self._commit()

    def load_findings(self, tenant_id, limit=2000):
        self._require(tenant_id)
        rows = self.db.execute("SELECT payload FROM findings WHERE tenant_id=? ORDER BY last_seen DESC LIMIT ?", (tenant_id, limit)).fetchall()
        result = []
        for row in reversed(rows):
            payload = json.loads(row["payload"])
            payload["observation"] = Observation(**payload["observation"])
            investigation = payload.get("investigation")
            if investigation is not None:
                investigation = dict(investigation)
                investigation["evidence"] = [
                    EvidenceReference(**reference)
                    for reference in investigation.get("evidence", [])
                ]
                payload["investigation"] = InvestigationContext(**investigation)
            result.append(Finding(**payload))
        return result

    def start_session(self, tenant_id, device_name):
        self._require(tenant_id, active=True)
        session_id = str(uuid.uuid4())
        device_id = self.db.execute("SELECT value FROM metadata WHERE key='device_id'").fetchone()[0]
        self.db.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?,?)", (session_id, tenant_id, device_id, device_name, utc_now(), None, "running"))
        self._commit()
        return session_id

    def end_session(self, tenant_id, session_id, outcome="stopped"):
        self._require(tenant_id)
        self.db.execute("UPDATE sessions SET ended_at=?,outcome=? WHERE id=? AND tenant_id=? AND outcome='running'", (utc_now(), outcome, session_id, tenant_id))
        self._commit()

    def interrupt_sessions(self):
        self.db.execute("UPDATE sessions SET ended_at=?,outcome='interrupted' WHERE outcome='running'", (utc_now(),))
        self._commit()

    def session_history(self, tenant_id, limit=500):
        self._require(tenant_id)
        return [dict(row) for row in self.db.execute("SELECT * FROM sessions WHERE tenant_id=? ORDER BY started_at DESC LIMIT ?", (tenant_id, limit))]
