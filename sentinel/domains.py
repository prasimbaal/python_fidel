"""Strict domain normalization shared by tenant policy and Windows proxy bypass."""
import ipaddress
import re
from urllib.parse import urlsplit


def normalize_domain(value: str) -> str:
    value = value.strip().lower()
    wildcard = value.startswith("*.")
    if wildcard:
        value = value[2:]
    if not value or any(c in value for c in ";/\\:@?#<>"):
        raise ValueError("Enter a domain such as example.com or *.example.com, without a URL, port or path")
    value = value.rstrip(".").encode("idna").decode("ascii")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise ValueError("Domain exceptions require a hostname, not an IP address")
    labels = value.split(".")
    if len(labels) < 2 or len(value) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        raise ValueError("Invalid domain name")
    return ("*." if wildcard else "") + value


def domain_matches(host: str, patterns: list[str]) -> bool:
    host = host.lower().rstrip(".")
    if ":" in host:
        try:
            host = urlsplit("//" + host).hostname or ""
        except ValueError:
            return False
    return any(host == p or (p.startswith("*.") and host.endswith(p[1:]) and host != p[2:]) for p in patterns)
