from datetime import datetime, timedelta, timezone
import json
import unittest

from sentinel.correlation import CorrelationService
from sentinel.config import Settings
from sentinel.models import Observation, ProcessIdentity
from sentinel.service import InspectionService


def timestamp(offset=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=offset)).isoformat()


def process(pid, created, parent=None, offset=0):
    identity = ProcessIdentity(pid, created).key
    data = {"pid": pid, "created": created, "process_identity": identity,
            "parent_process_identity": parent, "name": f"process-{pid}.exe"}
    return Observation("process", identity, data, timestamp(offset), "psutil.process_iter")


def connection(identity, local_port=53000, remote_ip="192.0.2.53", remote_port=53, offset=0):
    return Observation(
        "connection", f"UDP 192.0.2.10:{local_port} -> {remote_ip}:{remote_port}",
        {"protocol": "UDP", "local_ip": "192.0.2.10", "local_port": local_port,
         "remote_ip": remote_ip, "remote_port": remote_port,
         "process_identity": identity},
        timestamp(offset), "psutil.net_connections",
    )


def dns_packet(local_port=53000, remote_ip="192.0.2.53", offset=0):
    return Observation(
        "packet", "DNS query example.test",
        {"protocol": "UDP", "src_ip": "192.0.2.10", "src_port": local_port,
         "dst_ip": remote_ip, "dst_port": 53, "dns_query": "example.test"},
        timestamp(offset), "scapy.live_capture",
    )


class ProcessIdentityTests(unittest.TestCase):
    def test_creation_time_is_part_of_stable_identity(self):
        first = ProcessIdentity(42, 1000.25)
        same_process = ProcessIdentity(42, 1000.25)
        reused_pid = ProcessIdentity(42, 1001.25)
        self.assertEqual(first.key, same_process.key)
        self.assertNotEqual(first.key, reused_pid.key)

    def test_invalid_identity_is_rejected(self):
        for pid, created in ((-1, 1), (True, 1), (2, float("nan")), (2, -1)):
            with self.subTest(pid=pid, created=created), self.assertRaises(ValueError):
                ProcessIdentity(pid, created)


class CorrelationTests(unittest.TestCase):
    def test_dns_process_attribution_requires_exact_socket_tuple(self):
        identity = ProcessIdentity(100, 1000).key
        correlation = CorrelationService(tenant_id="tenant-a")
        correlation.correlate(process(100, 1000))
        correlation.correlate(connection(identity))
        enriched, context, _ = correlation.correlate(dns_packet())
        self.assertEqual(enriched.data["process_identity"], identity)
        self.assertEqual(enriched.data["attribution_method"], "exact_socket_tuple")
        self.assertEqual(enriched.data["attribution_source"], "psutil.net_connections")
        self.assertEqual(context.tenant_id, "tenant-a")
        self.assertEqual(context.process_identity, identity)
        self.assertEqual({e.source for e in context.evidence},
                         {"psutil.process_iter", "psutil.net_connections", "scapy.live_capture"})

    def test_matching_hostname_or_remote_ip_without_tuple_does_not_attribute(self):
        identity = ProcessIdentity(100, 1000).key
        correlation = CorrelationService()
        correlation.correlate(connection(identity, local_port=53001))
        packet = dns_packet(local_port=53002)
        packet = Observation("packet", packet.subject,
                             dict(packet.data, dns_query="example.test"),
                             packet.timestamp, packet.source)
        enriched, context, _ = correlation.correlate(packet)
        self.assertNotIn("process_identity", enriched.data)
        self.assertIsNone(context.process_identity)

    def test_pid_reuse_and_ambiguous_socket_owners_are_not_joined(self):
        old_identity = ProcessIdentity(100, 1000).key
        new_identity = ProcessIdentity(100, 2000).key
        correlation = CorrelationService()
        correlation.correlate(connection(old_identity))
        correlation.correlate(connection(new_identity))
        enriched, context, _ = correlation.correlate(dns_packet())
        self.assertNotIn("process_identity", enriched.data)
        self.assertIsNone(context.process_identity)
        self.assertNotEqual(old_identity, new_identity)

    def test_unknown_matching_socket_owner_prevents_false_attribution(self):
        identity = ProcessIdentity(100, 1000).key
        correlation = CorrelationService()
        correlation.correlate(connection(identity))
        unknown = connection(None)
        correlation.correlate(unknown)
        enriched, context, _ = correlation.correlate(dns_packet())
        self.assertNotIn("process_identity", enriched.data)
        self.assertIsNone(context.process_identity)

    def test_process_ancestry_is_stable_and_cycle_safe(self):
        root = ProcessIdentity(1, 10).key
        parent = ProcessIdentity(2, 20).key
        child = ProcessIdentity(3, 30).key
        correlation = CorrelationService()
        correlation.correlate(process(1, 10, parent=child))
        correlation.correlate(process(2, 20, parent=root))
        _, context, _ = correlation.correlate(process(3, 30, parent=parent))
        self.assertEqual(context.ancestry, [parent, root])
        self.assertEqual({item.relationship for item in context.evidence},
                         {"primary", "process_ancestor"})

    def test_parent_pid_reuse_does_not_change_the_captured_parent_identity(self):
        original_parent = ProcessIdentity(10, 1000).key
        reused_parent = ProcessIdentity(10, 2000).key
        child = ProcessIdentity(11, 3000).key
        correlation = CorrelationService()
        correlation.correlate(process(10, 2000))
        _, context, _ = correlation.correlate(process(11, 3000, parent=original_parent))
        self.assertEqual(context.ancestry, [original_parent])
        self.assertNotEqual(context.ancestry[0], reused_parent)
        self.assertNotIn(reused_parent, context.ancestry)

    def test_unavailable_network_telemetry_keeps_process_evidence(self):
        identity = ProcessIdentity(100, 1000).key
        correlation = CorrelationService()
        observed_process, context, _ = correlation.correlate(process(100, 1000))
        self.assertEqual(observed_process.data["process_identity"], identity)
        self.assertEqual(context.process_identity, identity)
        self.assertEqual(len(context.evidence), 1)
        packet, packet_context, _ = correlation.correlate(dns_packet(local_port=53099))
        self.assertNotIn("process_identity", packet.data)
        self.assertIsNone(packet_context.process_identity)
        self.assertEqual(len(packet_context.evidence), 1)

    def test_correlation_window_excludes_stale_socket_owners(self):
        identity = ProcessIdentity(100, 1000).key
        correlation = CorrelationService(window_seconds=5)
        correlation.correlate(connection(identity, offset=-10))
        enriched, context, _ = correlation.correlate(dns_packet())
        self.assertNotIn("process_identity", enriched.data)
        self.assertIsNone(context.process_identity)

    def test_findings_receive_related_evidence_and_provenance(self):
        identity = ProcessIdentity(100, 1000).key
        service = InspectionService(Settings())
        process_observation = process(100, 1000)
        process_observation = Observation(
            process_observation.kind, process_observation.subject,
            dict(process_observation.data, office_child_shell=True),
            process_observation.timestamp, process_observation.source,
        )
        service.ingest(process_observation)
        service.ingest(connection(identity, offset=0.1))
        packet = dns_packet(offset=0.2)
        service.ingest(Observation(
            packet.kind, packet.subject,
            dict(packet.data, cleartext_auth=True),
            packet.timestamp, packet.source,
        ))

        process_finding = next(f for f in service.store.findings.values()
                               if f.rule_id == "PROC-003")
        packet_finding = next(f for f in service.store.findings.values()
                              if f.rule_id == "NET-002")
        self.assertEqual(process_finding.investigation.process_identity, identity)
        self.assertEqual(packet_finding.investigation.process_identity, identity)
        self.assertEqual(
            {item.source for item in packet_finding.investigation.evidence},
            {"psutil.process_iter", "psutil.net_connections", "scapy.live_capture"},
        )
        self.assertTrue(all(item.observation_id for item in packet_finding.investigation.evidence))
        dns_evidence = next(item for item in packet_finding.investigation.evidence
                            if item.kind == "packet")
        self.assertEqual(dns_evidence.summary["dns_query"], "example.test")
        self.assertNotIn("cmdline", json.dumps(dns_evidence.summary))

    def test_findings_keep_primary_evidence_when_process_telemetry_is_missing(self):
        service = InspectionService(Settings())
        packet = dns_packet()
        service.ingest(Observation(
            packet.kind, packet.subject,
            dict(packet.data, cleartext_auth=True),
            packet.timestamp, packet.source,
        ))
        finding = next(f for f in service.store.findings.values() if f.rule_id == "NET-002")
        self.assertIsNone(finding.investigation.process_identity)
        self.assertEqual(len(finding.investigation.evidence), 1)
        self.assertEqual(finding.investigation.evidence[0].source, "scapy.live_capture")

    def test_existing_finding_is_enriched_when_socket_ownership_arrives_later(self):
        identity = ProcessIdentity(100, 1000).key
        service = InspectionService(Settings())
        process_observation = process(100, 1000)
        service.ingest(process_observation)
        packet = dns_packet(offset=0.1)
        service.ingest(Observation(
            packet.kind, packet.subject,
            dict(packet.data, cleartext_auth=True),
            packet.timestamp, packet.source,
        ))
        packet_finding = next(f for f in service.store.findings.values()
                              if f.rule_id == "NET-002")
        self.assertIsNone(packet_finding.investigation.process_identity)

        service.ingest(connection(identity, offset=0.2))
        packet_finding = next(f for f in service.store.findings.values()
                              if f.rule_id == "NET-002")
        self.assertEqual(packet_finding.investigation.process_identity, identity)
        self.assertEqual(packet_finding.observation.data["process_identity"], identity)

    def test_packet_is_enriched_when_socket_ownership_arrives_later(self):
        identity = ProcessIdentity(100, 1000).key
        correlation = CorrelationService()
        correlation.correlate(process(100, 1000))
        packet, packet_context, _ = correlation.correlate(dns_packet())
        self.assertNotIn("process_identity", packet.data)
        self.assertIsNone(packet_context.process_identity)
        _, _, updates = correlation.correlate(connection(identity, offset=0.1))
        self.assertEqual(len(updates), 1)
        update = updates[0]
        self.assertEqual(update.observation.data["process_identity"], identity)
        self.assertEqual(update.context.process_identity, identity)
        self.assertIn("scapy.live_capture",
                      {item.source for item in update.context.evidence})


if __name__ == "__main__":
    unittest.main()
