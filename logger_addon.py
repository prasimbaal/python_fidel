from mitmproxy import http, ctx
import time
from urllib.parse import urlsplit
from proxy_logging import is_sensitive_header, safe_url

LOG_FILE = "filtered_traffic.log"
MAX_BODY_PREVIEW_BYTES = 65536

class FilteredLogger:
    def load(self, loader):
        # Register a custom option '--set target_sites=...'
        loader.add_option(
            name="target_sites",
            typespec=str,
            default="",
            help="Comma-separated list of domains to log (e.g., google.com,example.org)",
        )
        loader.add_option(
            name="log_sensitive_content",
            typespec=bool,
            default=False,
            help="Opt in to logging HTTP request/response bodies, which may contain credentials or personal data",
        )

    def log_entry(self, message):
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {message}\n")

    def should_log(self, flow: http.HTTPFlow) -> bool:
        targets = ctx.options.target_sites
        if not targets:
            return True
        try:
            host = (urlsplit(flow.request.pretty_url).hostname or "").rstrip(".").casefold()
        except ValueError:
            return False
        target_list = []
        for target in targets.split(","):
            domain = target.strip().casefold()
            if domain.startswith("*."):
                domain = domain[2:]
            domain = domain.rstrip(".")
            if domain:
                target_list.append(domain)
        return any(host == domain or host.endswith("." + domain) for domain in target_list)

    @staticmethod
    def safe_headers(headers):
        return {name: "[REDACTED]" if is_sensitive_header(name) else value
                for name, value in headers.items()}

    @staticmethod
    def include_sensitive_content():
        return bool(getattr(ctx.options, "log_sensitive_content", False))

    @staticmethod
    def body_preview(content):
        encoded = content.encode("utf-8", errors="replace")
        text = encoded[:MAX_BODY_PREVIEW_BYTES].decode("utf-8", errors="replace")
        if len(encoded) > MAX_BODY_PREVIEW_BYTES:
            text += "\n[Body preview truncated]"
        return text

    def request(self, flow: http.HTTPFlow):
        if self.should_log(flow):
            entry = f"\n{'='*10} REQUEST {'='*10}\n"
            entry += f"URL: {safe_url(flow.request.pretty_url)}\n"
            entry += f"Headers: {self.safe_headers(flow.request.headers)}\n"
            if flow.request.content and self.include_sensitive_content():
                entry += f"Body: {self.body_preview(flow.request.get_text(strict=False))}\n"
            elif flow.request.content:
                entry += "Body: [omitted; opt in with log_sensitive_content]\n"
            self.log_entry(entry)

    def response(self, flow: http.HTTPFlow):
        if self.should_log(flow):
            entry = f"\n{'-'*10} RESPONSE {'-'*10}\n"
            entry += f"Status: {flow.response.status_code}\n"
            if flow.response.content and self.include_sensitive_content():
                entry += f"Body: {self.body_preview(flow.response.get_text(strict=False))}\n"
            elif flow.response.content:
                entry += "Body: [omitted; opt in with log_sensitive_content]\n"
            self.log_entry(entry)

addons = [FilteredLogger()]
