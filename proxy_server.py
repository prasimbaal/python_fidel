"""Interactive HTTP/HTTPS forward proxy; protocol handling lives in proxy_common."""

import argparse
import threading
import time

from proxy_common import handle_connection, serve

LOG_FILE = "proxy_traffic.log"
_file_logging = False
_log_lock = threading.Lock()


def log(message):
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {message}"
    with _log_lock:
        print(line)
        if _file_logging:
            with open(LOG_FILE, "a", encoding="utf-8") as output:
                output.write(line + "\n")


def handle_client(client_sock, client_addr):
    handle_connection(client_sock, client_addr, event_log=log)


def start_proxy_w_log(host="127.0.0.1", port=8888, clear=False):
    global _file_logging
    # Log-file state must never control whether the listener is created.
    with open(LOG_FILE, "w" if clear else "a", encoding="utf-8"):
        pass
    _file_logging = True
    serve(host, port, event_log=log)


def start_proxy(host="127.0.0.1", port=8888):
    global _file_logging
    _file_logging = False
    serve(host, port, event_log=log)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1",
                        help="Listen address (use an explicit non-loopback address to accept remote clients)")
    args = parser.parse_args()
    choice = input("Do you want file logging? (y/n): ").strip().lower()
    port_text = input("Enter proxy port (default 8888): ").strip()
    try:
        port = int(port_text) if port_text else 8888
        if not 1 <= port <= 65535:
            raise ValueError("Port must be between 1 and 65535")
        if choice == "y":
            start_proxy_w_log(host=args.host, port=port)
        else:
            start_proxy(host=args.host, port=port)
    except (ValueError, OSError) as error:
        raise SystemExit(f"Cannot start proxy: {error}")
