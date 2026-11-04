# Python HTTP/HTTPS Proxies

Two command-line programs share the standard-library implementation in `proxy_common.py`:

- `proxy_server.py`: interactive proxy, optional request/error file logging, default address `0.0.0.0:8888`.
- `details_proxy.py`: HTTP request/response header and body previews, default address `127.0.0.1:8888`.
- `proxy_common.py`: threaded listener, HTTP parsing and streaming, response framing, and bidirectional CONNECT tunnels.
- `test_proxy.py`: local socket regression tests; no internet or extra packages required.
- `logger_addon.py`: separate mitmproxy addon; neither proxy program uses it.

Python 3.7+ is required for the proxy programs. Other repository scripts are independent.

## Run

```powershell
python proxy_server.py
```

Answer the logging and port prompts. Existing `proxy_traffic.log` entries are preserved. Choosing `n` logs only to the console.

```powershell
python details_proxy.py 8889
```

The detailed proxy appends to `detailed_proxy.log`. Optional flags:

```powershell
python details_proxy.py 8889 --host 0.0.0.0
python details_proxy.py 8889 --clear-log
```

Use different ports when running both programs. An unavailable or occupied port produces a startup error. `127.0.0.1` accepts clients on this computer; `0.0.0.0` also accepts LAN clients, subject to the host firewall.

Configure the client/browser to use an **HTTP proxy** at `127.0.0.1:8888` (or the selected port), for both HTTP and HTTPS destinations. A client on another device must use the proxy computer's LAN IP. These programs are explicit forward proxies, not transparent traffic capture or VPNs.

For a command-line check (while the basic proxy is running):

```powershell
curl.exe --noproxy "" --proxy http://127.0.0.1:8888 http://example.com/
curl.exe --noproxy "" --proxy http://127.0.0.1:8888 https://example.com/
```

## How traffic is handled

Each client gets a handler thread. Complete HTTP headers are parsed before routing. Requests with `Content-Length` or chunked bodies are streamed in bounded chunks, so fragmented packets and large uploads work. Absolute URLs are rewritten to origin paths; origin-form requests use the Host header. Connection-specific headers are removed.

Responses end according to their HTTP framing rather than a two-second pause. Chunked and connection-close responses are streamed with framing suitable for the client. Multiple sequential or pipelined requests can share a client connection; each ordinary HTTP request uses a new upstream connection. HTTP reads and upstream connections have a 60-second inactivity timeout. Failures are logged and return 400, 502 or 504 when response headers have not already been sent; an interrupted response is closed rather than presented as complete.

HTTPS uses CONNECT followed by a raw TCP tunnel. Tunnel forwarding handles backpressure and half-closes, preserves bytes sent immediately after CONNECT headers, and has no short idle timeout. Both sockets are closed when the tunnel finishes or fails. TLS remains end-to-end: neither program decrypts HTTPS bodies, and the detailed program records only the CONNECT destination for HTTPS. VPN use does not change this limitation.

Detailed HTTP logging retains at most 64 KiB of each body and marks truncated previews; forwarded bodies are not truncated. Chunk framing is decoded for previews; compressed and binary bodies are not converted into readable content. Existing logs are preserved unless explicitly cleared.

## Limits

These are development proxies without authentication. LAN listening should be used only on a trusted network. HTTP Upgrade (including plain-HTTP WebSockets) is unsupported; protocols inside CONNECT tunnels remain opaque and are forwarded normally. Only chunked Transfer-Encoding is supported. HTTPS-to-proxy transport and TLS interception are not implemented.

## Test

```powershell
python -B -m unittest test_proxy -v
```

Tests use local sockets and servers, including a tunnel idle test longer than the former ten-second limit. They do not change OS proxy settings or use external websites.
