"""HTTP body logging and HTTPS tunneling, without TLS interception."""

import argparse
import threading
import time

from proxy_common import handle_connection, serve
from proxy_logging import sanitize_http_headers

LOG_FILE = "detailed_proxy.log"
_log_lock = threading.Lock()


def log(message):
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {message}"
    with _log_lock:
        print(line)
        with open(LOG_FILE, "a", encoding="utf-8") as output:
            output.write(line + "\n")


def log_details(direction, data, truncated=False, include_body=False):
    """Write sanitized HTTP headers and, only when requested, a bounded body preview."""
    headers, separator, body = data.partition(b"\r\n\r\n")
    entry = f"\n{'=' * 20} {time.strftime('%Y-%m-%d %H:%M:%S')} | {direction}\n"
    entry += f"HEADERS:\n{sanitize_http_headers(headers)}\n"
    if include_body:
        entry += "BODY:\n" + (body.decode("utf-8", errors="replace") if separator else "[No Body]")
    else:
        entry += "BODY:\n[Omitted; use --include-body to opt in]"
    if truncated:
        entry += "\n[Body preview truncated]"
    with _log_lock:
        with open(LOG_FILE, "a", encoding="utf-8") as output:
            output.write(entry + "\n" + "=" * 60 + "\n")


def handle_client(client_sock, client_addr):
    handle_connection(client_sock, client_addr, event_log=log, detail_log=log_details)


def start_proxy(port=8888, host="127.0.0.1", include_body=False):
    if include_body:
        log("WARNING: HTTP body previews may contain credentials or personal data.")
    detail_log = lambda direction, data, truncated: log_details(
        direction, data, truncated, include_body=include_body)
    serve(host, port, event_log=log, detail_log=detail_log)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", nargs="?", type=int, default=8888)
    parser.add_argument("--host", default="127.0.0.1",
                        help="Listen address (use an explicit non-loopback address to accept remote clients)")
    parser.add_argument("--clear-log", action="store_true", help="Clear the log before starting")
    parser.add_argument("--include-body", action="store_true",
                        help="Opt in to logging bounded HTTP body previews, which may contain sensitive data")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    try:
        if args.clear_log:
            with open(LOG_FILE, "w", encoding="utf-8"):
                pass
        start_proxy(args.port, args.host, args.include_body)
    except OSError as error:
        raise SystemExit(f"Cannot start proxy: {error}")
