import http.client
import importlib.util
from pathlib import Path
import socket
import tempfile
import threading
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch
import sys

import details_proxy
import proxy_common
import proxy_server
from proxy_logging import safe_url, sanitize_http_headers


class ProxySecurityTests(unittest.TestCase):
    def test_legacy_proxy_entry_points_default_to_loopback(self):
        with patch.object(proxy_server, "serve") as serve:
            proxy_server.start_proxy()
            serve.assert_called_once_with("127.0.0.1", 8888, event_log=proxy_server.log)
        with patch.object(details_proxy, "serve") as serve:
            details_proxy.start_proxy()
            self.assertEqual(serve.call_args.args[:2], ("127.0.0.1", 8888))

    def test_non_loopback_listener_warns_without_binding_during_test(self):
        events = []

        class FakeServer:
            server_port = 8888

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def serve_forever(self):
                raise KeyboardInterrupt

        with patch.object(proxy_common, "create_server", return_value=FakeServer()):
            proxy_common.serve("192.0.2.1", 8888, event_log=events.append)
        self.assertTrue(any("unauthenticated" in event for event in events))

    def test_sensitive_headers_and_body_are_omitted_from_detailed_logs_by_default(self):
        data = (
            b"POST /account?token=url-secret HTTP/1.1\r\n"
            b"Host: example.test\r\n"
            b"Authorization: Bearer header-secret\r\n"
            b"Cookie: session=cookie-secret\r\n"
            b"X-API-Key: api-secret\r\n"
            b"Referer: https://example.test/?token=referer-secret\r\n"
            b"\r\nbody-secret"
        )
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "proxy.log"
            with patch.object(details_proxy, "LOG_FILE", str(target)):
                details_proxy.log_details("REQUEST", data)
            output = target.read_text(encoding="utf-8")
        for secret in ("url-secret", "header-secret", "cookie-secret", "api-secret",
                       "referer-secret", "body-secret"):
            self.assertNotIn(secret, output)
        self.assertIn("[REDACTED]", output)
        self.assertIn("[request target redacted]", output)
        self.assertIn("[Omitted; use --include-body to opt in]", output)

    def test_body_logging_is_explicit_opt_in_and_urls_are_sanitized(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "proxy.log"
            with patch.object(details_proxy, "LOG_FILE", str(target)):
                details_proxy.log_details("REQUEST", b"POST / HTTP/1.1\r\n\r\nbody-preview", include_body=True)
            output = target.read_text(encoding="utf-8")
        self.assertIn("body-preview", output)
        self.assertEqual(safe_url("https://user:pass@example.test/private?token=secret"),
                         "https://example.test/")
        self.assertNotIn("secret", safe_url("https://example.test/private?token=secret"))

    def test_request_summaries_do_not_log_paths_or_query_strings(self):
        events = []
        server = proxy_common.create_server("127.0.0.1", 0, event_log=events.append)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        try:
            connection.request("GET", "http://127.0.0.1:1/private/path?token=request-secret")
            response = connection.getresponse()
            self.assertEqual(response.status, 502)
            response.read()
            combined = "\n".join(events)
            self.assertNotIn("request-secret", combined)
            self.assertNotIn("/private/path", combined)
            self.assertIn("GET request", combined)
        finally:
            connection.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_malformed_request_diagnostics_do_not_log_raw_input(self):
        events = []
        server = proxy_common.create_server("127.0.0.1", 0, event_log=events.append)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        client = socket.create_connection(("127.0.0.1", server.server_port), timeout=3)
        try:
            client.sendall(b"GET /?token=malformed-secret HTTP/1.1 EXTRA\r\n\r\n")
            response = client.recv(1024)
            self.assertIn(b"400", response)
            self.assertNotIn("malformed-secret", "\n".join(events))
        finally:
            client.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_connection_admission_is_bounded_and_rejects_excess_clients(self):
        server = proxy_common.create_server("127.0.0.1", 0, event_log=lambda _: None, max_connections=1)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        first = socket.create_connection(("127.0.0.1", server.server_port), timeout=3)
        second = None
        try:
            second = socket.create_connection(("127.0.0.1", server.server_port), timeout=3)
            reply = second.recv(1024)
            self.assertIn(b"503 Service Unavailable", reply)
            self.assertEqual(server.connection_slots._value, 0)
        finally:
            first.close()
            if second:
                second.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_connection_limit_requires_a_positive_integer(self):
        for limit in (0, -1, True, 1.5, 1025):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                proxy_common.create_server("127.0.0.1", 0, max_connections=limit)

    def test_listener_validates_host_port_and_timeout(self):
        for kwargs in (
            {"host": "", "port": 0},
            {"host": "127.0.0.1", "port": True},
            {"host": "127.0.0.1", "port": 65536},
            {"host": "127.0.0.1", "port": 0, "http_timeout": float("inf")},
            {"host": "127.0.0.1", "port": 0, "http_timeout": 0},
            {"host": "127.0.0.1", "port": 0, "http_timeout": 10 ** 10000},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                proxy_common.create_server(**kwargs)

    def test_mitmproxy_addon_redacts_and_filters_using_hostname(self):
        mitmproxy = ModuleType("mitmproxy")
        http_module = ModuleType("mitmproxy.http")
        http_module.HTTPFlow = type("HTTPFlow", (), {})
        context = ModuleType("mitmproxy.ctx")
        context.options = SimpleNamespace(target_sites="", log_sensitive_content=False)
        mitmproxy.http = http_module
        mitmproxy.ctx = context
        filename = Path(__file__).resolve().parents[1] / "logger_addon.py"
        spec = importlib.util.spec_from_file_location("test_logger_addon", filename)
        addon_module = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"mitmproxy": mitmproxy, "mitmproxy.http": http_module,
                                     "mitmproxy.ctx": context}):
            spec.loader.exec_module(addon_module)
            addon = addon_module.FilteredLogger()
            request = SimpleNamespace(
                pretty_url="https://user:pass@example.com/private?token=url-secret",
                headers={"Authorization": "Bearer header-secret", "Cookie": "cookie-secret",
                         "Accept": "text/plain"},
                content=b"body-secret",
                get_text=lambda strict=False: "body-secret",
            )
            response = SimpleNamespace(status_code=200, content=b"response-secret",
                                       get_text=lambda strict=False: "response-secret")
            flow = SimpleNamespace(request=request, response=response)
            entries = []
            addon.log_entry = entries.append
            addon.request(flow)
            addon.response(flow)
            self.assertNotIn("header-secret", "\n".join(entries))
            self.assertNotIn("cookie-secret", "\n".join(entries))
            self.assertNotIn("url-secret", "\n".join(entries))
            self.assertNotIn("body-secret", "\n".join(entries))
            self.assertNotIn("response-secret", "\n".join(entries))
            self.assertIn("[REDACTED]", entries[0])
            self.assertIn("https://example.com/", entries[0])

            context.options.target_sites = "example.com"
            self.assertTrue(addon.should_log(flow))
            request.pretty_url = "https://notexample.com/"
            self.assertFalse(addon.should_log(flow))
            request.pretty_url = "https://sub.example.com/"
            self.assertTrue(addon.should_log(flow))
            context.options.log_sensitive_content = True
            request.content = b"x" * 65537
            request.get_text = lambda strict=False: "x" * 65537
            addon.request(flow)
            self.assertIn("[Body preview truncated]", entries[-1])
            self.assertIn("x" * 100, entries[-1])
            self.assertNotIn("header-secret", entries[-1])


if __name__ == "__main__":
    unittest.main()
