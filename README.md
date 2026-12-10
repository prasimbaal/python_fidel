# Python HTTP/HTTPS Proxies

## Sentinel Desk companion app

The separate **Sentinel Desk** program adds a modular PyQt6 Windows desktop for process/resource monitoring, suspicious-binary inspection, passive packet inspection, configurable detection rules, automatic Windows proxy configuration, trusted-domain exceptions, and local tenant profiles with persistent history. AI is deferred. See [BUILD_WINDOWS.md](BUILD_WINDOWS.md) for EXE compilation, offline/online operation and tenant use, and [SENTINEL.md](SENTINEL.md) for architecture and rule examples.

Engineering findings and phase-by-phase implementation records are maintained in [Iteration 1: Baseline and repository assessment](docs/iteration-01-baseline.md), [Iteration 2: Security stabilization](docs/iteration-02-security-stabilization.md), and [Iteration 3: Core event architecture](docs/iteration-03-core-event-architecture.md). Each later implementation iteration should document its changes, validation, security/privacy implications, dependency or migration effects, and remaining limitations.

```powershell
python -m venv .venv-sentinel
.\.venv-sentinel\Scripts\python.exe -m pip install -e .
.\.venv-sentinel\Scripts\python.exe -m sentinel
# Synthetic preview without running collectors:
.\.venv-sentinel\Scripts\python.exe -m sentinel --demo
```

The existing proxy programs below continue to work independently with the standard library.

Two command-line programs share the standard-library implementation in `proxy_common.py`:

- `proxy_server.py`: interactive proxy, optional request/error file logging, default address `127.0.0.1:8888`.
- `details_proxy.py`: sanitized HTTP headers and optional body previews, default address `127.0.0.1:8888`.
- `proxy_common.py`: bounded threaded listener, HTTP parsing and streaming, response framing, and bidirectional CONNECT tunnels.
- `logger_addon.py`: separate mitmproxy addon with the same safe-by-default logging policy; neither proxy program uses it.
- `tests/`: unittest suite for Sentinel collectors, rules, profiles, packaging, and UI.

Python 3.7+ is required for the proxy programs. Other repository scripts are independent.

## Run

```powershell
python proxy_server.py
```

Answer the logging and port prompts. Existing `proxy_traffic.log` entries are preserved. Choosing `n` logs only to the console. The proxy binds to loopback by default. To explicitly accept remote clients, pass a non-loopback listen address such as `--host 0.0.0.0`; startup prints a warning because this unauthenticated proxy will be reachable on those interfaces.

```powershell
python details_proxy.py 8889
```

The detailed proxy appends sanitized headers to `detailed_proxy.log`; body previews are omitted by default. Optional flags:

```powershell
python details_proxy.py 8889 --host 0.0.0.0
python details_proxy.py 8889 --clear-log
python details_proxy.py 8889 --include-body
```

`--include-body` explicitly opts in to writing bounded request/response body previews, which may contain credentials or personal data. Sensitive headers are redacted in either mode. Use different ports when running both programs. An unavailable or occupied port produces a startup error. `127.0.0.1` accepts clients on this computer; `0.0.0.0` also accepts LAN clients, subject to the host firewall, and emits an unauthenticated-listener warning.

Configure the client/browser to use an **HTTP proxy** at `127.0.0.1:8888` (or the selected port), for both HTTP and HTTPS destinations. A client on another device must use the proxy computer's LAN IP. These programs are explicit forward proxies, not transparent traffic capture or VPNs.

For a command-line check (while the basic proxy is running):

```powershell
curl.exe --noproxy "" --proxy http://127.0.0.1:8888 http://example.com/
curl.exe --noproxy "" --proxy http://127.0.0.1:8888 https://example.com/
```

## How traffic is handled

Each client gets a handler thread, with at most 64 active connections per listener by default (configurable through `create_server`, up to 1,024). Excess connections receive HTTP 503 and are closed. Complete HTTP headers are parsed before routing. Requests with `Content-Length` or chunked bodies are streamed in bounded chunks, so fragmented packets and large uploads work. Absolute URLs are rewritten to origin paths; origin-form requests use the Host header. Connection-specific headers are removed.

Responses end according to their HTTP framing rather than a two-second pause. Chunked and connection-close responses are streamed with framing suitable for the client. Multiple sequential or pipelined requests can share a client connection; each ordinary HTTP request uses a new upstream connection. HTTP reads and upstream connections have a 60-second inactivity timeout. Failures are logged and return 400, 502 or 504 when response headers have not already been sent; an interrupted response is closed rather than presented as complete.

HTTPS uses CONNECT followed by a raw TCP tunnel. Tunnel forwarding handles backpressure and half-closes, preserves bytes sent immediately after CONNECT headers, and has no short idle timeout. Both sockets are closed when the tunnel finishes or fails. TLS remains end-to-end: neither legacy proxy decrypts HTTPS bodies. Routine proxy logs omit the CONNECT destination; the separate Sentinel Desk companion records only the destination host as observation metadata. VPN use does not change this limitation.

Routine access logs omit request paths and query strings. Detailed logs redact authorization, cookie, token, key, credential, session, referer, and location headers; request targets are redacted, while destination host headers remain visible as traffic metadata. Body logging is disabled by default and requires `--include-body`, retaining at most 64 KiB per preview and marking truncation; forwarded bodies are not truncated. Chunk framing is decoded for previews; compressed and binary bodies are not converted into readable content. The mitmproxy addon also omits body content by default; body previews require `--set log_sensitive_content=true` and are capped at 64 KiB. Existing log files are preserved and are not retroactively sanitized: older entries may contain sensitive data and should be handled accordingly.

## Limits

These are development proxies without authentication or client authorization. Loopback-only binding is the default; explicit LAN binding should be used only on a trusted network with appropriate firewall rules. A per-listener connection cap limits resource use but is not an access-control mechanism. HTTP Upgrade (including plain-HTTP WebSockets) is unsupported; protocols inside CONNECT tunnels remain opaque and are forwarded normally. Only chunked Transfer-Encoding is supported. HTTPS-to-proxy transport and TLS interception are not implemented.

## Test

```powershell
python -B -m unittest discover -s tests -v
```

The tests use local data and servers; they do not visit external websites or change the machine's Windows proxy settings. Packet-capture decoding and packaged-application checks do not require live capture privileges or a built executable. The mitmproxy logger regression test uses a stub API; verify it against the deployed mitmproxy version before relying on the addon in production.
