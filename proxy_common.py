"""Shared streaming HTTP/1.x forward proxy (standard library only)."""

import http.client
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import math
import select
import socket
import threading
from types import SimpleNamespace
from urllib.parse import urlsplit

HTTP_TIMEOUT = 60
MAX_HTTP_TIMEOUT = 3600
MAX_CONNECTIONS = 64
MAX_CONFIGURED_CONNECTIONS = 1024
BUFFER_SIZE = 16384
MAX_LOG_BODY = 65536
MAX_PENDING = 262144
HOP_HEADERS = {
    "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
}


class BadRequest(ValueError):
    pass


def connection_tokens(headers):
    return {token.strip().lower() for value in headers.get_all("Connection", [])
            for token in value.split(",")}


def framing(headers):
    """Reject ambiguous framing before either side receives a message body."""
    lengths = [item.strip() for value in headers.get_all("Content-Length", [])
               for item in value.split(",")]
    encodings = [item.strip().lower() for value in headers.get_all("Transfer-Encoding", [])
                 for item in value.split(",")]
    if lengths and encodings:
        raise BadRequest("Both Content-Length and Transfer-Encoding were supplied")
    if lengths and (any(not item.isascii() or not item.isdecimal() for item in lengths)
                    or len(set(lengths)) != 1):
        raise BadRequest("Invalid or conflicting Content-Length")
    if encodings and encodings != ["chunked"]:
        raise BadRequest("Only chunked Transfer-Encoding is supported")
    if connection_tokens(headers) & {"host", "content-length", "transfer-encoding"}:
        raise BadRequest("Connection header names a routing or framing header")
    return (int(lengths[0]) if lengths else None), bool(encodings)


class BodyPreview:
    def __init__(self):
        self.data = bytearray()
        self.truncated = False

    def add(self, data):
        available = MAX_LOG_BODY - len(self.data)
        self.data.extend(data[:available])
        self.truncated |= len(data) > available


class UpstreamResponse(http.client.HTTPResponse):
    def _read_status(self):
        # HTTPResponse normally skips only 100; 102/103 also precede a final reply.
        while True:
            version, status, reason = super()._read_status()
            if not 100 <= status < 200 or status == 101:
                return version, status, reason
            http.client.parse_headers(self.fp)


def tunnel(client, remote):
    """Relay with bounded buffers, backpressure and TCP half-close propagation.

    No short idle timer: quiet TLS connections remain usable until a peer closes.
    """
    peers = {client: remote, remote: client}
    pending = {client: bytearray(), remote: bytearray()}
    reading = set(peers)
    write_closed = set()
    for sock in peers:
        sock.setblocking(False)
    while reading or any(pending.values()):
        for source, destination in peers.items():
            if source not in reading and not pending[destination] and destination not in write_closed:
                destination.shutdown(socket.SHUT_WR)
                write_closed.add(destination)
        readable = [sock for sock in reading if len(pending[peers[sock]]) < MAX_PENDING]
        writable = [sock for sock in peers if pending[sock]]
        ready_read, ready_write, _ = select.select(readable, writable, [])
        for sock in ready_read:
            try:
                data = sock.recv(BUFFER_SIZE)
            except BlockingIOError:
                continue
            if data:
                pending[peers[sock]].extend(data)
            else:
                reading.remove(sock)
        for sock in ready_write:
            try:
                sent = sock.send(pending[sock])
            except BlockingIOError:
                continue
            if not sent:
                raise ConnectionError("Tunnel peer stopped accepting data")
            del pending[sock][:sent]


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # Do not prefetch TLS bytes while parsing CONNECT headers.
    rbufsize = 0
    timeout = HTTP_TIMEOUT

    def setup(self):
        self.timeout = self.server.http_timeout
        super().setup()

    def log_message(self, format, *args):
        self.server.event_log(f"{self.client_address}: HTTP protocol diagnostic (details redacted)")

    def log_request(self, code="-", size="-"):
        self.server.event_log(f"{self.client_address}: HTTP response {code}")

    def __getattr__(self, name):
        # BaseHTTPRequestHandler dispatches do_METHOD; allow extension methods too.
        if name.startswith("do_"):
            return self.proxy_request
        raise AttributeError(name)

    def destination(self):
        parsed = urlsplit(self.path)
        if parsed.scheme:
            if parsed.scheme.lower() != "http" or not parsed.hostname or parsed.username is not None:
                raise BadRequest("Use CONNECT for HTTPS and an absolute http:// URL for HTTP")
            host, port = parsed.hostname, parsed.port or 80
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
        else:
            hosts = self.headers.get_all("Host", [])
            if len(hosts) != 1 or not hosts[0] or not (self.path.startswith("/") or self.path == "*"):
                raise BadRequest("A relative request requires exactly one Host header")
            parsed = urlsplit("//" + hosts[0])
            if not parsed.hostname or parsed.username is not None or parsed.path or parsed.query or parsed.fragment:
                raise BadRequest("Invalid Host header")
            host, port, path = parsed.hostname, parsed.port or 80, self.path
        authority = f"[{host}]" if ":" in host else host
        if port != 80:
            authority += f":{port}"
        return host, port, path, authority

    def copy_exact(self, count, send, preview):
        while count:
            data = self.rfile.read(min(count, BUFFER_SIZE))
            if not data:
                raise BadRequest("Client closed before its request body was complete")
            send(data)
            preview.add(data)
            count -= len(data)

    def copy_chunks(self, send, preview):
        while True:
            line = self.rfile.readline(8193)
            if len(line) > 8192 or not line.endswith(b"\r\n"):
                raise BadRequest("Invalid chunk-size line")
            size_text = line[:-2].split(b";", 1)[0]
            if not size_text or any(c not in b"0123456789abcdefABCDEF" for c in size_text):
                raise BadRequest("Invalid chunk size")
            size = int(size_text, 16)
            send(line)
            if not size:
                total = 0
                while True:
                    trailer = self.rfile.readline(8193)
                    total += len(trailer)
                    if len(trailer) > 8192 or total > 65536 or not trailer.endswith(b"\r\n"):
                        raise BadRequest("Invalid chunk trailer")
                    if trailer != b"\r\n":
                        name, colon, _ = trailer.partition(b":")
                        if not colon or name.lower() in {b"host", b"content-length", b"transfer-encoding", b"connection"}:
                            raise BadRequest("Invalid chunk trailer field")
                    send(trailer)
                    if trailer == b"\r\n":
                        return
            self.copy_exact(size, send, preview)
            terminator = bytearray()
            while len(terminator) < 2:
                part = self.rfile.read(2 - len(terminator))
                if not part:
                    break
                terminator.extend(part)
            if terminator != b"\r\n":
                raise BadRequest("Missing chunk terminator")
            send(b"\r\n")

    def record(self, direction, headers, preview):
        if self.server.detail_log:
            self.server.detail_log(direction, headers + b"\r\n\r\n" + bytes(preview.data), preview.truncated)

    def proxy_request(self):
        self.response_started = False
        self.server.event_log(f"From {self.client_address}: {self.command} request")
        try:
            if self.command == "CONNECT":
                self.connect_tunnel()
            else:
                self.forward_http()
        except (BadRequest, ValueError) as error:
            self.fail(400, error)
        except (socket.timeout, TimeoutError) as error:
            self.fail(504, error)
        except (OSError, http.client.HTTPException) as error:
            self.fail(502, error)

    def fail(self, status, error):
        self.server.event_log(f"{self.client_address}: {status}: {error}")
        self.close_connection = True
        if not self.response_started:
            try:
                self.send_error(status)
            except OSError:
                pass

    def connect_tunnel(self):
        length, chunked = framing(self.headers)
        if length not in (None, 0) or chunked:
            raise BadRequest("CONNECT cannot carry an HTTP request body")
        parsed = urlsplit("//" + self.path)
        if not parsed.hostname or parsed.username is not None or parsed.path or parsed.query or parsed.fragment:
            raise BadRequest("Invalid CONNECT destination")
        with socket.create_connection((parsed.hostname, parsed.port or 443), self.server.http_timeout) as remote:
            self.send_response_only(200, "Connection Established")
            self.end_headers()
            self.wfile.flush()
            self.response_started = True
            self.close_connection = True
            tunnel(self.connection, remote)

    def forward_http(self):
        length, chunked = framing(self.headers)
        host, port, path, authority = self.destination()
        blocked = HOP_HEADERS | connection_tokens(self.headers) | {"host", "content-length", "expect"}
        preview = BodyPreview()
        with closing(http.client.HTTPConnection(host, port, timeout=self.server.http_timeout)) as upstream:
            upstream.response_class = UpstreamResponse
            upstream.putrequest(self.command, path, skip_host=True, skip_accept_encoding=True)
            upstream.putheader("Host", authority)
            for name, value in self.headers.items():
                if name.lower() not in blocked:
                    upstream.putheader(name, value)
            if chunked:
                upstream.putheader("Transfer-Encoding", "chunked")
            elif length is not None:
                upstream.putheader("Content-Length", str(length))
            upstream.endheaders()
            if chunked:
                self.copy_chunks(upstream.send, preview)
            elif length:
                self.copy_exact(length, upstream.send, preview)
            headers = self.requestline.encode("iso-8859-1") + b"\r\n" + self.headers.as_bytes().replace(b"\n", b"\r\n").rstrip(b"\r\n")
            self.record(f"REQUEST from {self.client_address}", headers, preview)
            with upstream.getresponse() as response:
                self.forward_response(response)

    def forward_response(self, response):
        try:
            length, _ = framing(response.headers)
        except BadRequest as error:
            raise http.client.HTTPException(str(error)) from error
        if response.status == 101:
            raise http.client.HTTPException("HTTP Upgrade is unsupported; use CONNECT for a raw tunnel")
        no_body = self.command == "HEAD" or response.status in (204, 304) or 100 <= response.status < 200
        outgoing_chunked = not no_body and length is None and self.request_version == "HTTP/1.1"
        if not no_body and length is None and not outgoing_chunked:
            self.close_connection = True
        blocked = HOP_HEADERS | connection_tokens(response.headers) | {"content-length"}
        self.send_response_only(response.status, response.reason)
        for name, value in response.getheaders():
            if name.lower() not in blocked:
                self.send_header(name, value)
        if length is not None and response.status != 204 and not 100 <= response.status < 200:
            self.send_header("Content-Length", str(length))
        if outgoing_chunked:
            self.send_header("Transfer-Encoding", "chunked")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.response_started = True
        preview = BodyPreview()
        if not no_body:
            remaining = length
            while remaining is None or remaining:
                data = response.read1(BUFFER_SIZE if remaining is None else min(BUFFER_SIZE, remaining))
                if not data:
                    if remaining:
                        raise http.client.IncompleteRead(b"", remaining)
                    break
                preview.add(data)
                if outgoing_chunked:
                    self.wfile.write(f"{len(data):X}\r\n".encode("ascii") + data + b"\r\n")
                else:
                    self.wfile.write(data)
                if remaining is not None:
                    remaining -= len(data)
            if outgoing_chunked:
                self.wfile.write(b"0\r\n\r\n")
        headers = f"HTTP/1.1 {response.status} {response.reason}\r\n".encode("iso-8859-1") + response.headers.as_bytes().replace(b"\n", b"\r\n").rstrip(b"\r\n")
        self.record("RESPONSE", headers, preview)


def handle_connection(client_sock, client_addr, event_log=print, detail_log=None, http_timeout=HTTP_TIMEOUT):
    config = SimpleNamespace(event_log=event_log, detail_log=detail_log, http_timeout=http_timeout)
    try:
        ProxyHandler(client_sock, client_addr, config)
    finally:
        client_sock.close()


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    def __init__(self, server_address, request_handler, max_connections):
        self.connection_slots = threading.BoundedSemaphore(max_connections)
        super().__init__(server_address, request_handler)

    def process_request(self, request, client_address):
        if not self.connection_slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Connection: close\r\nContent-Length: 0\r\n\r\n"
                )
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.connection_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connection_slots.release()


def create_server(host, port, event_log=print, detail_log=None, http_timeout=HTTP_TIMEOUT,
                  max_connections=MAX_CONNECTIONS):
    if not isinstance(host, str) or not host.strip():
        raise ValueError("Listen host must be a nonempty string")
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError("Port must be between 0 and 65535")
    try:
        timeout_value = float(http_timeout)
    except (TypeError, ValueError, OverflowError):
        raise ValueError(f"HTTP timeout must be between 0 and {MAX_HTTP_TIMEOUT} seconds") from None
    if (isinstance(http_timeout, bool) or not isinstance(http_timeout, (int, float))
            or not math.isfinite(timeout_value) or not 0 < timeout_value <= MAX_HTTP_TIMEOUT):
        raise ValueError(f"HTTP timeout must be between 0 and {MAX_HTTP_TIMEOUT} seconds")
    if (isinstance(max_connections, bool) or not isinstance(max_connections, int)
            or not 1 <= max_connections <= MAX_CONFIGURED_CONNECTIONS):
        raise ValueError(f"Maximum connections must be between 1 and {MAX_CONFIGURED_CONNECTIONS}")
    server = BoundedThreadingHTTPServer((host, port), ProxyHandler, max_connections)
    server.event_log = event_log
    server.detail_log = detail_log
    server.http_timeout = timeout_value
    return server


def serve(host, port, event_log=print, detail_log=None):
    try:
        server = create_server(host, port, event_log, detail_log)
    except OSError as error:
        raise OSError(f"Cannot listen on {host}:{port}: {error}. Choose another port if it is already in use.") from error
    with server:
        event_log(f"Proxy listening on {host}:{server.server_port}")
        try:
            loopback = host.casefold() == "localhost" or ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            event_log("WARNING: This proxy is unauthenticated and reachable on a non-loopback interface.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            event_log("Proxy stopped")
