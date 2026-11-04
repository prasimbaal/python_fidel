from mitmproxy import http, ctx
import time

LOG_FILE = "filtered_traffic.log"

class FilteredLogger:
    def load(self, loader):
        # Register a custom option '--set target_sites=...'
        loader.add_option(
            name="target_sites",
            typespec=str,
            default="",
            help="Comma-separated list of domains to log (e.g., google.com,example.org)",
        )

    def log_entry(self, message):
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {message}\n")

    def should_log(self, flow: http.HTTPFlow) -> bool:
        targets = ctx.options.target_sites
        if not targets:
            return True # Log everything if no targets specified
        
        target_list = [t.strip() for t in targets.split(",")]
        # Check if any target domain is inside the request's pretty URL
        return any(domain in flow.request.pretty_url for domain in target_list)

    def request(self, flow: http.HTTPFlow):
        if self.should_log(flow):
            entry = f"\n{'='*10} REQUEST {'='*10}\n"
            entry += f"URL: {flow.request.pretty_url}\n"
            entry += f"Headers: {dict(flow.request.headers)}\n"
            if flow.request.content:
                entry += f"Body: {flow.request.get_text(strict=False)}\n"
            self.log_entry(entry)

    def response(self, flow: http.HTTPFlow):
        if self.should_log(flow):
            entry = f"\n{'-'*10} RESPONSE {'-'*10}\n"
            entry += f"Status: {flow.response.status_code}\n"
            if flow.response.content:
                # Truncate large binary or text bodies to avoid giant logs
                body = flow.response.get_text(strict=False)
                entry += f"Body: {body[:2000]}... [truncated]\n"
            self.log_entry(entry)

addons = [FilteredLogger()]
