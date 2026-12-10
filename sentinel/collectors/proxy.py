"""Opt-in loopback proxy adapter reusing the existing streaming proxy."""
import threading
import socket
from urllib.parse import urlsplit
from ..models import Observation
from .packets import http_metadata


class ProxyCollector:
    def __init__(self, on_observation):
        self.on_observation = on_observation
        self.server = None
        self.thread = None
        self.clients = set()
        self.clients_lock = threading.Lock()

    def start(self, port=8890):
        if self.server is not None:
            raise RuntimeError("Proxy is already running")
        from proxy_common import create_server, ProxyHandler
        callback = self.on_observation
        clients, clients_lock = self.clients, self.clients_lock

        class ObservedHandler(ProxyHandler):
            def setup(self):
                super().setup()
                with clients_lock:
                    clients.add(self.connection)

            def finish(self):
                try:
                    super().finish()
                finally:
                    with clients_lock:
                        clients.discard(self.connection)

            def connect_tunnel(self):
                parsed = urlsplit("//" + self.path)
                # The base handler still validates and establishes the tunnel.
                callback(Observation("proxy", parsed.hostname or "unknown", dict(
                    http=False, cleartext_auth=False, http_host=parsed.hostname or "", encrypted=True),
                    source="sentinel.proxy"))
                return super().connect_tunnel()

        def detail(direction, data, truncated):
            if direction.startswith("REQUEST"):
                metadata = http_metadata(data)
                callback(Observation("proxy", metadata.get("http_host") or "HTTP request",
                                     dict(metadata, encrypted=False), source="sentinel.proxy"))
        self.server = create_server("127.0.0.1", port, event_log=lambda _: None, detail_log=detail)
        self.server.RequestHandlerClass = ObservedHandler
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True, name="sentinel-proxy")
        self.thread.start()

    def stop(self):
        if self.server:
            self.server.shutdown()
            with self.clients_lock:
                for client in list(self.clients):
                    try:
                        client.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    client.close()
            self.server.server_close()
            self.thread.join(timeout=3)
            self.server = None
