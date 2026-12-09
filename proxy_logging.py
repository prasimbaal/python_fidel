"""Privacy helpers for optional HTTP proxy logs."""
import re


SENSITIVE_HEADER_MARKERS = (
    "auth", "cookie", "token", "secret", "password", "credential",
    "key", "signature", "session", "referer", "location",
)


def is_sensitive_header(name):
    if isinstance(name, bytes):
        normalized = name.decode("ascii", errors="replace").strip().lower()
    else:
        normalized = str(name).strip().lower()
    return any(marker in normalized for marker in SENSITIVE_HEADER_MARKERS)


def sanitize_http_headers(headers):
    """Redact secret-bearing headers and request targets while preserving diagnostics."""
    lines = headers.decode("utf-8", errors="replace").split("\r\n")
    safe_lines = []
    redact_continuation = False
    for index, line in enumerate(lines):
        if index == 0:
            match = re.fullmatch(r"(\S+)\s+(\S+)\s+(HTTP/\d\.\d)", line)
            if match and match.group(1).upper() != "CONNECT":
                line = f"{match.group(1)} [request target redacted] {match.group(3)}"
            safe_lines.append(line)
            continue
        if line[:1] in {" ", "\t"} and redact_continuation:
            continue
        name, separator, _ = line.partition(":")
        redact_continuation = bool(separator and is_sensitive_header(name))
        safe_lines.append(f"{name}: [REDACTED]" if redact_continuation else line)
    return "\n".join(safe_lines)


def safe_url(url):
    """Return only the origin of a URL, excluding paths, query strings and credentials."""
    from urllib.parse import urlsplit

    parsed = urlsplit(url)
    if not parsed.scheme or not parsed.hostname:
        return "[URL redacted]"
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        return "[URL redacted]"
    default_port = (parsed.scheme.lower(), port) in {("http", 80), ("https", 443)}
    authority = host if port is None or default_port else f"{host}:{port}"
    return f"{parsed.scheme}://{authority}/"
