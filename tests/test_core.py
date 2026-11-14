import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
from sentinel.ai import AIConfiguration, DeferredAIReviewer
from sentinel.collectors.binaries import BinaryInspector
from sentinel.collectors.packets import http_metadata
from sentinel.collectors.processes import path_flags
from sentinel.config import Settings
from sentinel.models import Finding, Observation
from sentinel.rules import RuleEngine
from sentinel.service import InspectionService
from sentinel.store import FindingStore


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.engine = RuleEngine.load()

    def test_performance_requires_sustained_cpu(self):
        for streak, expected in [(0, []), (2, []), (3, ["PERF-001"])]:
            actual = self.engine.evaluate(Observation("process", "1:1", {"high_cpu_samples": streak}))
            self.assertEqual([f.rule_id for f in actual], expected)
            if actual:
                self.assertEqual(actual[0].category, "performance")

    def test_unsigned_alone_is_not_a_verdict(self):
        self.assertEqual(self.engine.evaluate(Observation("binary", "x", {"signature": "NotSigned"})), [])
        result = self.engine.evaluate(Observation("binary", "x", {"signature": "NotSigned", "user_writable_location": True}))
        self.assertEqual(result[0].rule_id, "BIN-002")

    def test_paths_do_not_trust_system32_prefix(self):
        self.assertFalse(path_flags("svchost.exe", r"C:\Windows\System32\svchost.exe")["system_name_wrong_path"])
        self.assertTrue(path_flags("svchost.exe", r"C:\Windows\System32_fake\svchost.exe")["system_name_wrong_path"])
        self.assertFalse(path_flags("lsass.exe", "")["system_name_wrong_path"])

    def test_invalid_rules_fail_early(self):
        rule = dict(self.engine.rules[0])
        for condition in [{"field": "x", "op": "exec", "value": "x"}, {"field": "x", "op": "gte", "value": "many"}, {"field": "x", "op": [], "value": "x"}]:
            with self.assertRaises(ValueError):
                RuleEngine([dict(rule, all=[condition])])
        with self.assertRaises(ValueError):
            RuleEngine([rule, rule])

    def test_custom_network_indicator_and_disabled_rule(self):
        rule = dict(self.engine.rules[0], id="LOCAL-001", kind="packet", all=[{"field": "dst_ip", "op": "cidr", "value": "203.0.113.0/24"}])
        observation = Observation("packet", "test", {"dst_ip": "203.0.113.7"})
        self.assertEqual(len(RuleEngine([rule]).evaluate(observation)), 1)
        self.assertFalse(RuleEngine([rule], disabled=["LOCAL-001"]).evaluate(observation))

    def test_exclusions_and_repeat_aggregation(self):
        service = InspectionService(Settings(excluded_paths=[r"C:\safe.exe"]))
        excluded = Observation("process", "1:1", dict(path=r"c:\SAFE.exe", high_cpu_samples=4))
        service.ingest(excluded)
        self.assertEqual(service.store.total_observations, 0)
        included = Observation("process", "2:1", dict(high_cpu_samples=4))
        service.ingest(included)
        service.ingest(included)
        self.assertEqual(next(iter(service.store.findings.values())).count, 2)

    def test_store_bounded_and_exported(self):
        store = FindingStore(limit=2, observation_limit=2)
        for i in range(5):
            observation = Observation("process", str(i), {"high_cpu_samples": 4})
            store.record(observation, self.engine.evaluate(observation))
        self.assertEqual(len(store.findings), 2)
        self.assertEqual(len(store.observations), 2)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            store.export(str(path))
            self.assertEqual(json.loads(path.read_text())["total_observations"], 5)

    def test_settings_round_trip_and_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            Settings(ai_model="test", interval_seconds=5).save(path)
            self.assertEqual(Settings.load(path).ai_model, "test")
        with self.assertRaises(ValueError):
            Settings(interval_seconds=0).validate()


class BinaryTests(unittest.TestCase):
    def test_hash_pe_signature_and_cache(self):
        calls = []
        inspector = BinaryInspector(lambda p: calls.append(p) or {"signature": "NotSigned", "signer": ""})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.exe"
            raw = bytearray(132)
            raw[:2] = b"MZ"
            struct.pack_into("<I", raw, 60, 128)
            raw[128:132] = b"PE\x00\x00"
            path.write_bytes(raw)
            result = inspector.inspect(str(path))
            self.assertTrue(result.data["is_pe"])
            self.assertEqual(result.data["sha256"], hashlib.sha256(raw).hexdigest())
            inspector.inspect(str(path))
            self.assertEqual(len(calls), 1)
            path.write_bytes(b"not an executable")
            self.assertFalse(inspector.inspect(str(path)).data["is_pe"])
            self.assertEqual(len(calls), 2)

    def test_changed_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.exe"
            path.write_bytes(b"before")
            def change(p):
                p.write_bytes(b"after changed")
                return {"signature": "Valid"}
            with self.assertRaises(ValueError):
                BinaryInspector(change).inspect(str(path))


class AITests(unittest.TestCase):
    def test_http_decoder_discards_credentials(self):
        result = http_metadata(b"GET /secret?token=123 HTTP/1.1\r\nHost: example.test\r\nAuthorization: Bearer secret-value\r\nCookie: private\r\n\r\n")
        self.assertTrue(result["cleartext_auth"])
        self.assertNotIn("secret", json.dumps(result))
        self.assertFalse(http_metadata(b"random Authorization: Basic abc")["cleartext_auth"])

    def test_ai_is_deferred_in_both_modes(self):
        from unittest.mock import patch
        finding = Finding("PERF-001", "medium", "performance", "CPU", "", "", Observation("process", "1", {}))
        with patch("socket.socket") as socket_mock:
            for mode in ("offline", "online"):
                reviewer = DeferredAIReviewer(AIConfiguration(mode=mode))
                self.assertFalse(reviewer.configuration.enabled)
                with self.assertRaises(NotImplementedError):
                    reviewer.review(finding)
            socket_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
