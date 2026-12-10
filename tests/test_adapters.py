import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from sentinel.collectors.packets import PacketDecoder, read_pcap
from sentinel.collectors.processes import ProcessCollector
from sentinel.collectors.proxy import ProxyCollector
from sentinel.rules import RuleEngine

try:
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.dns import DNS, DNSQR
    from scapy.packet import Raw
    from scapy.utils import wrpcap
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False


@unittest.skipUnless(HAS_SCAPY, "Scapy not installed")
class PacketTests(unittest.TestCase):
    def test_port_scan_window_expires_and_is_bounded(self):
        decoder = PacketDecoder()
        engine = RuleEngine.load()
        for index in range(20):
            observation = decoder.decode(IP(src="192.0.2.1", dst="198.51.100.1") / TCP(dport=1000+index, flags="S"), clock=index / 10)
        self.assertIn("NET-001", [f.rule_id for f in engine.evaluate(observation)])
        expired = decoder.decode(IP(src="192.0.2.1", dst="198.51.100.1") / TCP(dport=2000, flags="S"), clock=20)
        self.assertEqual(expired.data["syn_unique_ports"], 1)
        for index in range(2100):
            decoder.decode(IP(src=f"10.0.{index // 256}.{index % 256}") / TCP(flags="S"), clock=21)
        self.assertLessEqual(len(decoder.syns), 2048)

    def test_ipv6_dns_and_payload_privacy(self):
        packet = IPv6(src="2001:db8::1", dst="2001:db8::2") / UDP(dport=53) / DNS(qd=DNSQR(qname="x"*55 + ".example.test"))
        observation = PacketDecoder().decode(packet)
        self.assertTrue(observation.data["dns_long_label"])
        self.assertEqual(observation.data["protocol"], "UDP")
        packet = IP() / TCP(dport=80) / Raw(b"GET /?password=private HTTP/1.1\r\nHost: example.test\r\nAuthorization: Bearer private\r\n\r\n")
        observation = PacketDecoder().decode(packet)
        self.assertTrue(observation.data["cleartext_auth"])
        self.assertNotIn("private", json.dumps(observation.data))

    def test_streaming_pcap_limit_and_cancel(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.pcap"
            wrpcap(str(path), [IP() / TCP(dport=80), IP() / TCP(dport=443)])
            observations = []
            self.assertEqual(read_pcap(path, observations.append, limit=1), 1)
            self.assertEqual(len(observations), 1)
            self.assertEqual(observations[0].source, "scapy.pcap")
            self.assertTrue(observations[0].timestamp)
            self.assertEqual(read_pcap(path, observations.append, cancel=lambda: True), 0)


class ProxyTests(unittest.TestCase):
    def test_proxy_routes_http_and_emits_safe_metadata(self):
        class Origin(BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"local proxy test"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *_): pass
        origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        origin_thread = threading.Thread(target=origin.serve_forever, daemon=True)
        origin_thread.start()
        observations = []
        proxy = ProxyCollector(observations.append)
        proxy.start(port=0)
        connection = http.client.HTTPConnection("127.0.0.1", proxy.server.server_port)
        try:
            connection.request("GET", f"http://127.0.0.1:{origin.server_port}/?secret=private", headers={"Authorization": "Bearer private"})
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read(), b"local proxy test")
            self.assertTrue(observations[0].data["cleartext_auth"])
            self.assertNotIn("private", json.dumps(observations[0].data))
        finally:
            connection.close()
            proxy.stop()
            origin.shutdown()
            origin.server_close()
            origin_thread.join()


class ProcessTests(unittest.TestCase):
    def test_live_sampling_and_no_commands_retained(self):
        try:
            collector = ProcessCollector()
        except ImportError:
            self.skipTest("psutil not installed")
        first = collector.collect()
        time.sleep(0.05)
        second = collector.collect()
        self.assertTrue(first)
        self.assertTrue(any(o.data["cpu_ready"] for o in second))
        self.assertTrue(all("cmdline" not in o.data for o in second))
        self.assertTrue(all(o.data["process_identity"].startswith("pid:") for o in second))
        self.assertTrue(all("parent_process_identity" in o.data for o in second))

    def test_connections_include_stable_process_identity_when_os_reports_owner(self):
        collector = ProcessCollector()
        from sentinel.models import ProcessIdentity
        identity = ProcessIdentity(123, 0.000456).key
        collector.process_ids_by_pid = {123: identity}
        address = lambda ip, port: SimpleNamespace(ip=ip, port=port)
        row = SimpleNamespace(
            pid=123, type=socket.SOCK_DGRAM, status="NONE",
            laddr=address("192.0.2.10", 53000),
            raddr=address("192.0.2.53", 53),
        )
        process = SimpleNamespace(create_time=lambda: 0.000456)
        with patch.object(collector.psutil, "net_connections", return_value=[row]), \
                patch.object(collector.psutil, "Process", return_value=process):
            connections = collector.connections()
        self.assertEqual(len(connections), 1)
        self.assertEqual(connections[0]["process_identity"], identity)
        self.assertEqual(connections[0]["attribution_source"], "psutil.net_connections")

    def test_connections_do_not_attribute_a_pid_reused_after_process_sampling(self):
        collector = ProcessCollector()
        from sentinel.models import ProcessIdentity
        collector.process_ids_by_pid = {123: ProcessIdentity(123, 1.0).key}
        address = lambda ip, port: SimpleNamespace(ip=ip, port=port)
        row = SimpleNamespace(
            pid=123, type=socket.SOCK_STREAM, status="ESTABLISHED",
            laddr=address("192.0.2.10", 53000),
            raddr=address("192.0.2.53", 443),
        )
        current_process = SimpleNamespace(create_time=lambda: 2.0)
        with patch.object(collector.psutil, "net_connections", return_value=[row]), \
                patch.object(collector.psutil, "Process", return_value=current_process):
            connections = collector.connections()
        self.assertIsNone(connections[0]["process_identity"])
        self.assertIsNone(connections[0]["attribution_source"])

    def test_connection_ownership_permission_failure_is_reported_without_attribution(self):
        collector = ProcessCollector()
        with patch.object(collector.psutil, "net_connections",
                          side_effect=collector.psutil.AccessDenied):
            self.assertEqual(collector.connections(), [])
        self.assertIn("Connection ownership unavailable: access denied.", collector.warnings)

    def test_parent_termination_during_snapshot_does_not_drop_child_or_invent_ancestry(self):
        collector = ProcessCollector()
        psutil = collector.psutil

        class TerminatedParent:
            pid = 10

            def create_time(self):
                raise psutil.NoSuchProcess(self.pid)

        class Child:
            pid = 11

            def oneshot(self):
                from contextlib import nullcontext
                return nullcontext()

            def create_time(self): return 100.0
            def cpu_percent(self, _): return 0.0
            def name(self): return "child.exe"
            def exe(self): return r"C:\child.exe"
            def cmdline(self): return ["child.exe", "--password", "do-not-store"]
            def ppid(self): return 10
            def parent(self): return TerminatedParent()
            def memory_info(self): return SimpleNamespace(rss=1024)

        child = Child()
        with patch.object(psutil, "process_iter", return_value=[child]), \
                patch.object(psutil, "cpu_count", return_value=1):
            observations = collector.collect()
        self.assertEqual(len(observations), 1)
        self.assertEqual(observations[0].data["parent_pid"], 10)
        self.assertIsNone(observations[0].data["parent_process_identity"])
        self.assertNotIn("do-not-store", json.dumps(observations[0].data))

    def test_parent_pid_reuse_after_child_creation_does_not_invent_ancestry(self):
        collector = ProcessCollector()
        psutil = collector.psutil

        class ReusedParent:
            pid = 10

            def create_time(self): return 200.0
            def name(self): return "winword.exe"

        class Child:
            pid = 11

            def oneshot(self):
                from contextlib import nullcontext
                return nullcontext()

            def create_time(self): return 100.0
            def cpu_percent(self, _): return 0.0
            def name(self): return "powershell.exe"
            def exe(self): return r"C:\powershell.exe"
            def cmdline(self): return ["powershell.exe"]
            def ppid(self): return 10
            def parent(self): return ReusedParent()
            def memory_info(self): return SimpleNamespace(rss=1024)

        with patch.object(psutil, "process_iter", return_value=[Child()]), \
                patch.object(psutil, "cpu_count", return_value=1):
            observations = collector.collect()
        data = observations[0].data
        self.assertEqual(data["parent_pid"], 10)
        self.assertIsNone(data["parent_created"])
        self.assertIsNone(data["parent_process_identity"])
        self.assertEqual(data["parent_name"], "")
        self.assertFalse(data["office_child_shell"])


if __name__ == "__main__":
    unittest.main()
