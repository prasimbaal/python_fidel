from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from sentinel.config import Settings
from sentinel.domains import domain_matches, normalize_domain
from sentinel.models import Finding, Observation, ProcessIdentity
from sentinel.service import InspectionService
from sentinel.tenants import TenantRepository
from sentinel.windows_proxy import WindowsProxyManager


class FakeWindows:
    def __init__(self):
        self.state = dict(flags=9, server="old-proxy:3128", bypass="<local>;intranet.test", pac="https://company.test/proxy.pac")
        self.locked = False
        self.fail_write = False

    def acquire(self):
        if self.locked:
            raise OSError("Another process owns the proxy")
        self.locked = True

    def release(self): self.locked = False
    def read(self): return dict(self.state)

    def write(self, state):
        if self.fail_write:
            self.fail_write = False
            raise OSError("Simulated Windows settings failure")
        self.state = dict(state)


class ProxySettingsTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.backend = FakeWindows()
        self.original = dict(self.backend.state)
        self.journal = Path(self.folder.name) / "lease.json"
        self.manager = WindowsProxyManager(self.backend, self.journal)

    def test_start_update_restore_including_pac_and_local_bypass(self):
        self.manager.start(["example.com"])
        self.assertEqual(self.backend.state["flags"], 3)
        self.assertEqual(self.backend.state["pac"], "")
        self.assertIn("https=127.0.0.1:8890", self.backend.state["server"])
        self.manager.update_domains(["*.trusted.test"])
        self.assertIn("intranet.test", self.backend.state["bypass"])
        self.assertIn("*.trusted.test", self.backend.state["bypass"])
        self.assertNotIn("example.com", self.backend.state["bypass"])
        self.manager.stop()
        self.assertEqual(self.backend.state, self.original)
        self.assertFalse(self.journal.exists())
        self.assertFalse(self.backend.locked)

    def test_start_failure_rolls_back_and_releases_ownership(self):
        self.backend.fail_write = True
        with self.assertRaises(OSError): self.manager.start()
        self.assertEqual(self.backend.state, self.original)
        self.assertFalse(self.journal.exists())
        self.assertFalse(self.backend.locked)

    def test_external_changes_are_preserved_on_stop(self):
        self.manager.start()
        self.backend.state["server"] = "external:9999"
        with self.assertRaises(OSError): self.manager.update_domains(["example.com"])
        self.manager.stop()
        self.assertEqual(self.backend.state["server"], "external:9999")
        self.assertFalse(self.journal.exists())

    def test_external_bypass_edit_is_preserved_without_leaving_a_stopped_proxy(self):
        for mode in ("stop", "recover"):
            with self.subTest(mode=mode):
                self.backend.state = dict(self.original)
                manager = WindowsProxyManager(self.backend, self.journal)
                manager.start()
                self.backend.state["bypass"] = "manual.example"
                if mode == "stop":
                    manager.stop()
                else:
                    self.backend.release()
                    WindowsProxyManager(self.backend, self.journal).recover()
                self.assertEqual(self.backend.state["server"], self.original["server"])
                self.assertEqual(self.backend.state["pac"], self.original["pac"])
                self.assertEqual(self.backend.state["flags"], self.original["flags"])
                self.assertEqual(self.backend.state["bypass"], "manual.example")

    def test_crash_recovery_restores_previous_state(self):
        self.manager.start()
        self.backend.release()  # OS releases the mutex when a crashed process exits.
        recovered = WindowsProxyManager(self.backend, self.journal)
        self.assertTrue(recovered.recover())
        self.assertEqual(self.backend.state, self.original)
        self.assertFalse(self.backend.locked)

    def test_invalid_recovery_journal_is_preserved_without_changing_settings(self):
        invalid = {
            "before": dict(flags="3", server="old", bypass="", pac=""),
            "applied": dict(flags=3, server="new", bypass="", pac=""),
        }
        self.journal.write_text(json.dumps(invalid), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Invalid proxy flags"):
            self.manager.recover()
        self.assertEqual(self.backend.state, self.original)
        self.assertTrue(self.journal.exists())
        self.assertFalse(self.backend.locked)

    def test_proxy_start_rejects_invalid_port_before_acquiring_settings(self):
        for port in (0, 65536, True, "8890"):
            with self.subTest(port=port), self.assertRaises(ValueError):
                self.manager.start(port=port)
        self.assertEqual(self.backend.state, self.original)
        self.assertFalse(self.backend.locked)
        self.assertFalse(self.journal.exists())

    def test_restore_failure_preserves_journal_and_can_be_retried(self):
        self.manager.start()
        self.backend.fail_write = True
        with self.assertRaises(OSError): self.manager.stop()
        self.assertTrue(self.journal.exists())
        self.assertTrue(self.backend.locked)
        self.manager.stop()
        self.assertEqual(self.backend.state, self.original)

    def test_concurrent_owner_is_not_overridden(self):
        self.manager.start()
        other = WindowsProxyManager(self.backend, self.journal)
        with self.assertRaises(OSError): other.start()
        self.assertIn("8890", self.backend.state["server"])
        self.manager.stop()

    def test_journal_update_failure_does_not_lose_restore_ownership(self):
        from unittest.mock import patch
        self.manager.start()
        applied = dict(self.backend.state)
        with patch.object(self.manager, "_save", side_effect=OSError("Disk full")):
            with self.assertRaises(OSError): self.manager.update_domains(["example.com"])
        self.assertEqual(self.manager.lease["applied"], applied)
        self.manager.stop()
        self.assertEqual(self.backend.state, self.original)


class TenantTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.filename = Path(self.folder.name) / "tenants.sqlite3"
        self.repository = TenantRepository(self.filename)
        self.addCleanup(lambda: self.repository.close())
        self.first = self.repository.create("Organization A", "a@example.test")
        self.second = self.repository.create("Organization B")

    def test_findings_settings_and_exports_are_scoped(self):
        settings = Settings(trusted_domains=["example.com"])
        self.repository.save_settings(self.first, settings)
        first = InspectionService(settings, self.repository, self.first)
        second = InspectionService(Settings(), self.repository, self.second)
        observation = Observation("process", "42:1", dict(high_cpu_samples=3))
        first.ingest_many([observation, observation])
        second.ingest(observation)
        self.assertEqual(self.repository.load_findings(self.first)[0].count, 2)
        self.assertEqual(self.repository.load_findings(self.second)[0].count, 1)
        self.assertEqual(self.repository.settings(self.second).trusted_domains, [])
        reloaded = InspectionService(settings, self.repository, self.first)
        self.assertEqual(next(iter(reloaded.store.findings.values())).count, 2)
        output = Path(self.folder.name) / "report.json"
        reloaded.store.export(output)
        self.assertEqual(json.loads(output.read_text())["tenant"]["id"], self.first)

    def test_duplicate_names_and_unknown_tenants_are_rejected(self):
        with self.assertRaises(ValueError): self.repository.create("ORGANIZATION A")
        with self.assertRaises(ValueError): self.repository.load_findings("not-a-tenant")
        with self.assertRaises(ValueError): InspectionService(Settings(), self.repository)

    def test_sessions_are_scoped_and_interrupted_sessions_are_closed(self):
        session = self.repository.start_session(self.first, "This PC")
        self.repository.end_session(self.second, session)
        self.assertEqual(self.repository.session_history(self.first)[0]["outcome"], "running")
        self.repository.interrupt_sessions()
        self.assertEqual(self.repository.session_history(self.first)[0]["outcome"], "interrupted")
        self.assertEqual(self.repository.session_history(self.second), [])

    def test_archived_profile_remains_readable_and_cannot_collect(self):
        self.repository.update(self.first, "contact", "notes", "archived")
        self.assertEqual(self.repository.profile(self.first)["notes"], "notes")
        with self.assertRaises(ValueError): self.repository.start_session(self.first, "PC")
        with self.assertRaises(ValueError): self.repository.save_settings(self.first, Settings())

    def test_investigation_context_persists_without_cross_tenant_leakage(self):
        identity = ProcessIdentity(42, 1000).key
        process_observation = Observation(
            "process", identity,
            {"pid": 42, "created": 1000, "process_identity": identity,
             "parent_process_identity": None, "office_child_shell": True},
            source="tenant-a-process",
        )
        connection = Observation(
            "connection", "UDP socket A",
            {"protocol": "UDP", "local_ip": "192.0.2.10", "local_port": 53000,
             "remote_ip": "192.0.2.53", "remote_port": 53,
             "process_identity": identity},
            source="tenant-a-socket",
        )
        packet = Observation(
            "packet", "DNS A",
            {"protocol": "UDP", "src_ip": "192.0.2.10", "src_port": 53000,
             "dst_ip": "192.0.2.53", "dst_port": 53,
             "dns_query": "a.example", "cleartext_auth": True},
            source="tenant-a-packet",
        )
        first = InspectionService(Settings(), self.repository, self.first)
        first.ingest_many([process_observation, connection, packet])
        first_context = next(f for f in first.store.findings.values()
                             if f.rule_id == "NET-002").investigation
        self.assertEqual(first_context.tenant_id, self.first)
        self.assertIn("tenant-a-socket",
                      {item.source for item in first_context.evidence})

        other_process = Observation(
            "process", identity,
            {"pid": 42, "created": 1000, "process_identity": identity,
             "parent_process_identity": None, "office_child_shell": True},
            source="tenant-b-process",
        )
        other_connection = Observation(
            "connection", "UDP socket B",
            dict(connection.data, local_port=54000),
            source="tenant-b-socket",
        )
        other_packet = Observation(
            "packet", "DNS B",
            dict(packet.data, src_port=54000),
            source="tenant-b-packet",
        )
        second = InspectionService(Settings(), self.repository, self.second)
        second.ingest_many([other_process, other_connection, other_packet])
        second_context = next(f for f in second.store.findings.values()
                              if f.rule_id == "NET-002").investigation
        self.assertEqual(second_context.tenant_id, self.second)
        self.assertNotEqual(first_context.context_id, second_context.context_id)
        self.assertNotIn("tenant-b-socket",
                         {item.source for item in first_context.evidence})
        self.assertNotIn("tenant-a-socket",
                         {item.source for item in second_context.evidence})
        with self.assertRaisesRegex(ValueError, "different tenant"):
            second.store.attach_investigation(identity, first_context)

        loaded = self.repository.load_findings(self.first)
        loaded_packet = next(f for f in loaded if f.rule_id == "NET-002")
        self.assertEqual(loaded_packet.investigation.tenant_id, self.first)
        self.assertEqual(
            {item.source for item in loaded_packet.investigation.evidence},
            {item.source for item in first_context.evidence},
        )

    def test_pre_phase3_finding_payload_loads_without_investigation(self):
        observation = Observation("process", "legacy", {"high_cpu_samples": 3})
        finding = Finding("PERF-001", "medium", "performance", "Legacy", "", "",
                          observation)
        payload = finding.to_dict()
        payload.pop("investigation")
        self.repository.db.execute(
            "INSERT INTO findings VALUES (?,?,?,?,?,?)",
            (self.first, *finding.key, json.dumps(payload), finding.last_seen),
        )
        self.repository.db.commit()
        loaded = self.repository.load_findings(self.first)
        self.assertIsNone(loaded[0].investigation)


class DomainTests(unittest.TestCase):
    def test_normalization_and_pattern_boundaries(self):
        self.assertEqual(normalize_domain(" *.EXAMPLE.com. "), "*.example.com")
        for value in ("http://example.com", "example.com;*", "<local>", "127.0.0.1", "a..com", "bad*.com", "example.com:443"):
            with self.assertRaises(ValueError): normalize_domain(value)
        self.assertTrue(domain_matches("sub.example.com", ["*.example.com"]))
        self.assertFalse(domain_matches("example.com", ["*.example.com"]))
        self.assertFalse(domain_matches("evilexample.com", ["*.example.com"]))
        self.assertFalse(domain_matches("sub.example.com", ["example.com"]))
        self.assertFalse(domain_matches("[malformed:host", ["example.com"]))

    def test_suppression_keeps_observations_but_bypass_keeps_rules(self):
        observation = Observation("proxy", "example.com", dict(http_host="example.com:80", cleartext_auth=True))
        settings = Settings(trusted_domains=["example.com"], domain_exception_mode="suppress")
        service = InspectionService(settings)
        service.ingest(observation)
        self.assertFalse(service.store.findings)
        self.assertEqual(service.store.total_observations, 1)
        service = InspectionService(replace(settings, domain_exception_mode="bypass"))
        service.ingest(observation)
        self.assertEqual(len(service.store.findings), 1)
