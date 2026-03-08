## Python HTTP/HTTPS Proxy Server

This repository contains a lightweight, transparent HTTP/HTTPS proxy implemented in pure Python. The proxy is designed for local development, debugging, and simple LAN-wide proxying, with optional request logging to a text file.

The core of the project is a single script, `proxy_server.py`, which accepts HTTP and HTTPS (via `CONNECT` tunneling) connections and forwards traffic to the target servers while optionally recording a structured log of all requests.

---

## Project Structure

This repository currently consists of several **independent** Python scripts. They are not wired together into a single application; each file is meant to be run on its own as a separate tool.

- `proxy_server.py` – Multi-threaded HTTP/HTTPS forward proxy server (documented in detail below).
	- Listens on a configurable TCP port (default: `8888`) on `0.0.0.0` (all interfaces, LAN-accessible).
	- Supports:
		- Plain HTTP requests (e.g. `GET http://example.com/ ...`).
		- HTTPS via `CONNECT` tunneling (no TLS interception; acts as a TCP tunnel).
	- Spawns a dedicated thread per client connection using `threading.Thread`.
	- Logs traffic (timestamps, client address, first request line, and errors) to `proxy_traffic.log` when logging is enabled.
	- Uses `select` for multiplexed I/O on HTTPS tunnels, and simple read/forward loops for HTTP.

- `socket_udp.py` – Minimal raw TCP HTTP request client.
	- Opens a TCP socket to a configurable host/port and manually sends a crafted HTTP `GET` request as raw bytes.
	- Intended as a quick test client for local HTTP servers (e.g. Django, Flask) to observe how they handle a specific request.
	- Receives the full response, prints it, and closes the connection.
	- Note: this is a low-level example and not a general-purpose HTTP client.

- `strip.py` – Image metadata extractor with optional stripping.
	- Uses Pillow (`PIL.Image`) to open a local image and extract basic info plus EXIF tags.
	- Prints extracted metadata as JSON.
	- Optionally writes out a clean image with metadata removed.
	- Intended for quick inspection of image metadata or as a helper in upload workflows.

- `tcp_socket.py` – Simple TCP echo client/server.
	- `server` mode: listens on a host/port and echoes back any bytes it receives.
	- `client` mode: connects to a host/port, sends a message, and prints the echoed response.
	- Useful for testing basic TCP connectivity and socket behavior.

These scripts are **independent**; none of them are required to run or use the others. The rest of this document focuses on `proxy_server.py` and how to use it as an HTTP/HTTPS proxy.

---

## How `proxy_server.py` Works (Technical Overview)

- **Entry point & mode selection**
	- When run directly (`python proxy_server.py`), the script:
		- Asks whether to enable logging (`Do you want logging? (y/n):`).
		- Prompts for a listening port (`Enter proxy port (default 8888):`).
		- Starts either:
			- `start_proxy_w_log(port=...)` – proxy with per-request logging to `proxy_traffic.log`.
			- `start_proxy(port=...)` – proxy without file logging (still logs to stdout).

- **Listening socket**
	- Creates a TCP socket bound to `host='0.0.0.0'` and the configured `port`.
	- Uses `SO_REUSEADDR` to allow fast restarts.
	- Accepts up to 20 pending connections with `listen(20)`.

- **Connection handling**
	- For each accepted client connection, a daemon thread runs `handle_client(client_sock, client_addr)`.
	- The handler reads the first HTTP request from the client and parses the request line:
		- `METHOD URL HTTP/x.y` → extracts `method` and `url`.
	- Logs the first line along with the client IP/port.

- **HTTPS (`CONNECT`) handling**
	- If `method == 'CONNECT'`, the proxy treats `url` as `host:port` and establishes a TCP connection to that upstream server.
	- On success, it sends `HTTP/1.1 200 Connection Established` to the client and then:
		- Spawns two threads with a `forward(src, dst)` function.
		- Uses `select.select` to wait for readable data, reading from one socket and writing to the other.
		- This creates a bidirectional, transparent TCP tunnel (TLS remains end-to-end between client and origin).

- **HTTP handling**
	- For non-`CONNECT` methods (e.g. `GET`, `POST`):
		- Parses the absolute URI to extract `host`, `port` (default 80), and `path`.
		- Establishes a TCP connection to the origin server.
		- Forwards the original client request bytes as-is to the origin.
		- Streams back origin responses in 8192-byte chunks to the client until EOF.

- **Logging**
	- Uses a simple `log(message)` function that:
		- Prefixes each message with a timestamp: `[YYYY-MM-DD HH:MM:SS]`.
		- Prints to stdout.
		- Appends the same line to `proxy_traffic.log` (UTF-8 encoded) when logging mode is selected.

This design keeps the proxy simple and transparent: it does not parse or modify HTTP headers beyond the first request line, does not cache, and does not decrypt HTTPS traffic.

---

## Typical Use Cases

- **HTTP/HTTPS traffic inspection (metadata)**
	- Record which URLs, hosts, and methods your applications are using without decrypting HTTPS content.
	- Useful for debugging connectivity issues, seeing which endpoints are hit, and basic traffic analytics.

- **Local development proxy**
	- Point browsers or CLI tools to this proxy while developing.
	- Observe outbound requests to third-party APIs or services.

- **LAN proxy server**
	- Since the proxy listens on `0.0.0.0`, machines on the same local network can use it by setting the host to your machine's LAN IP.

- **Educational/learning tool**
	- Explore how HTTP and HTTPS tunneling (`CONNECT`) proxies work at the socket level.
	- Modify/extend the code to add features like filtering, authentication, or custom logging.

> ⚠️ Security note: This proxy does **not** implement authentication, TLS interception, or strong hardening. Do **not** expose it directly to untrusted networks or the public internet.

---

## Requirements

- Python 3.7+.
- Standard library only for `proxy_server.py`, `socket_udp.py`, and `tcp_socket.py`.
- Pillow (`PIL`) is required for `strip.py`.

---

## Running the Proxy

From the project folder:

```bash
python proxy_server.py
```

Then follow the interactive prompts:

1. Enable logging?
	 - Type `y` to create/append to `proxy_traffic.log` and log all requests.
	 - Type `n` for no file logging (minimal console output only).
2. Choose the port:
	 - Press Enter to accept the default `8888`.
	 - Or enter any valid TCP port number (e.g. `8080`).

Once running, the proxy will listen on:

- `0.0.0.0:<port>` (all interfaces) – accessible from localhost and other LAN hosts.

You can stop the proxy with `Ctrl+C`.

---

## Configuring Clients to Use the Proxy

To make applications use this proxy, you must configure them (or the operating system) to send HTTP and HTTPS traffic through `http://<proxy_host>:<proxy_port>`.

- `proxy_host` is usually:
	- `127.0.0.1` or `localhost` if the client runs on the same machine as the proxy.
	- Your machine's LAN IP (e.g. `192.168.1.23`) if another device on your network should use it.
- `proxy_port` is the port you chose when starting the proxy (default: `8888`).

### Windows Configuration

#### System-wide proxy (affects most browsers & apps)

1. Start the proxy: `python proxy_server.py` and note the chosen port.
2. Find your IP (for LAN use):
	 - Open PowerShell or Command Prompt and run: `ipconfig`.
	 - Look for `IPv4 Address` under the active adapter (e.g. `192.168.1.23`).
3. Open **Settings → Network & Internet → Proxy**.
4. Under **Manual proxy setup**:
	 - Turn **Use a proxy server** to **On**.
	 - Address: `127.0.0.1` (or your LAN IP if configuring for other devices).
	 - Port: your proxy port (e.g. `8888`).
5. Save/apply the settings.

Most WinHTTP/WININET-based apps (Edge, Chrome, system services) will now send HTTP/HTTPS through the proxy.

#### Browser-specific (Firefox as example)

1. In Firefox, go to **Settings → General → Network Settings → Settings...**.
2. Select **Manual proxy configuration**.
3. Set:
	 - HTTP Proxy: `127.0.0.1`, Port: `8888`.
	 - Check **Use this proxy server for all protocols** (to include HTTPS), or explicitly set SSL/HTTPS proxy.
4. Click **OK**.

### macOS Configuration

#### System-wide (applies to Safari, Chrome, etc.)

1. Start the proxy: `python3 proxy_server.py` and note the port.
2. Find your IP (for LAN use):
	 - Open Terminal and run: `ipconfig getifaddr en0` (or `en1`/`enX` as appropriate), or `ifconfig` and locate the relevant IPv4 address.
3. Open **System Settings → Network**.
4. Select your active network interface (e.g. Wi-Fi or Ethernet) and click **Details** (or **Advanced** in older macOS versions).
5. Go to the **Proxies** tab.
6. Enable:
	 - **Web Proxy (HTTP)** and **Secure Web Proxy (HTTPS)**.
7. For both HTTP and HTTPS:
	 - Proxy server: `127.0.0.1` (or your LAN IP).
	 - Port: your proxy port (e.g. `8888`).
8. Apply the changes.

### Linux Configuration

Linux setups vary by distribution and desktop environment. Below are common approaches.

#### Desktop environment (GNOME/KDE)

1. Start the proxy: `python3 proxy_server.py` and note the port.
2. Find your IP (for LAN use):
	 - Run: `ip addr` or `hostname -I` in a terminal.
3. For GNOME (Ubuntu, Fedora, etc.):
	 - Open **Settings → Network → Network Proxy**.
	 - Choose **Manual**.
	 - Set:
		 - HTTP Proxy: `127.0.0.1` (or LAN IP), Port: `8888`.
		 - HTTPS Proxy: same host and port.
	 - Apply settings.
4. For KDE Plasma:
	 - Open **System Settings → Network → Settings → Proxy**.
	 - Configure manual HTTP and HTTPS proxy similarly.

#### CLI tools (curl, wget, package managers)

Set the standard proxy environment variables in your shell:

```bash
export http_proxy="http://127.0.0.1:8888"
export https_proxy="http://127.0.0.1:8888"

# Some tools also respect the uppercase variants:
export HTTP_PROXY="http://127.0.0.1:8888"
export HTTPS_PROXY="http://127.0.0.1:8888"
```

To make this persistent, add the lines above to your shell profile (e.g. `~/.bashrc`, `~/.zshrc`) and reload the shell.

---

## Verifying the Proxy is Working

1. Start the proxy and enable logging (`y`).
2. Configure your browser or system to use the proxy as described above.
3. Visit a website, e.g. `https://example.com`.
4. Check:
	 - The console output of `proxy_server.py` for log lines showing the request.
	 - The contents of `proxy_traffic.log` for entries like:

		 ```
		 [2026-03-05 12:34:56] From 127.0.0.1:54321 → CONNECT example.com:443 HTTP/1.1
		 ```

If you see entries like this and the website loads, your clients are successfully using the proxy.

---


