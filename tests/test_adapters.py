import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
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


if __name__ == "__main__":
    unittest.main()
