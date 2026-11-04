"""HTTP body logging and HTTPS tunneling, without TLS interception."""

import argparse
import threading
import time

from proxy_common import handle_connection, serve

LOG_FILE = "detailed_proxy.log"
_log_lock = threading.Lock()


def log(message):
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {message}"
    with _log_lock:
        print(line)
        with open(LOG_FILE, "a", encoding="utf-8") as output:
            output.write(line + "\n")


def log_details(direction, data, truncated=False):
    """Write an HTTP header block and a bounded preview of its decoded body."""
    headers, separator, body = data.partition(b"\r\n\r\n")
    entry = f"\n{'=' * 20} {time.strftime('%Y-%m-%d %H:%M:%S')} | {direction}\n"
    entry += f"HEADERS:\n{headers.decode('utf-8', errors='replace')}\n"
    entry += "BODY:\n" + (body.decode("utf-8", errors="replace") if separator else "[No Body]")
    if truncated:
        entry += "\n[Body preview truncated]"
    with _log_lock:
        with open(LOG_FILE, "a", encoding="utf-8") as output:
            output.write(entry + "\n" + "=" * 60 + "\n")


def handle_client(client_sock, client_addr):
    handle_connection(client_sock, client_addr, event_log=log, detail_log=log_details)


def start_proxy(port=8888, host="127.0.0.1"):
    serve(host, port, event_log=log, detail_log=log_details)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", nargs="?", type=int, default=8888)
    parser.add_argument("--host", default="127.0.0.1", help="Use 0.0.0.0 to accept LAN clients")
    parser.add_argument("--clear-log", action="store_true", help="Clear the log before starting")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    try:
        if args.clear_log:
            with open(LOG_FILE, "w", encoding="utf-8"):
                pass
        start_proxy(args.port, args.host)
    except OSError as error:
        raise SystemExit(f"Cannot start proxy: {error}")
