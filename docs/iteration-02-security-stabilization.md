# Iteration 2: Phase 1 baseline refresh and Phase 2 security stabilization

**Status:** Phase 1 verified; Phase 2 implementation complete  
**Scope:** Repository baseline confirmation and proxy/logging/Windows-integration hardening  
**Database migrations:** None  
**Runtime dependencies:** None added

## Phase 1 — baseline confirmation

Re-ran the existing test suite before code changes:

```powershell
.\.venv-sentinel\Scripts\python.exe -B -m unittest discover -s tests -v
```

Result: **38 tests passed**. The baseline architecture, feature gaps, security findings, and staged implementation plan remain recorded in [Iteration 1](iteration-01-baseline.md). This refresh did not change database contents or Windows settings.

## Phase 2 — changes

### Safe proxy defaults and access logging

- Changed `proxy_server.py` library and command-line defaults to bind to `127.0.0.1`. Remote-interface binding remains an explicit `--host` choice; `proxy_common.serve` emits an unauthenticated-listener warning for non-loopback hosts.
- Kept `details_proxy.py` loopback by default and made its help text consistent with the explicit remote-bind warning.
- Removed request paths and query strings from routine access logs, including `BaseHTTPRequestHandler`'s default request-line logging.
- Added a shared `proxy_logging.py` helper to redact sensitive HTTP headers and request targets from detailed log entries.
- Disabled request/response body logging by default in both the detailed proxy and the mitmproxy addon. Body previews remain available only through explicit opt-in flags/options and are bounded to 64 KiB. URLs in addon logs retain only their origin. The addon target filter now uses exact hostname/subdomain boundaries instead of arbitrary URL substring matching.
- Existing log files are preserved as requested; older entries are not retroactively redacted.

### Connection and input limits

- Added a per-listener default cap of **64 active connections** to the shared proxy. Operators using `create_server` can choose up to 1,024; excess clients receive HTTP 503 and are closed. This bounds concurrent HTTP handlers and CONNECT tunnels without imposing a short idle timeout on valid tunnels.
- Validate listen host, port, HTTP timeout (positive and at most one hour), and configured connection count before opening the listener.

### Windows proxy integration safeguards

- Validate the WinINet proxy port before acquiring ownership or changing settings.
- Validate proxy lease journal state before recovery and validate the captured current state before creating a lease. Invalid journal contents are reported, preserved for manual recovery, and do not trigger a write to WinINet settings.
- No local tenant database schema, authentication model, or isolation behavior was changed.

## Tests and verification

Focused checks after implementation:

```powershell
.\.venv-sentinel\Scripts\python.exe -B -m unittest tests.test_proxy_security tests.test_profiles -v
```

Result: **26 tests passed**. These cover safe binding defaults, the non-loopback warning, redacted request logging, opt-in and bounded body previews, addon hostname filtering, connection saturation/503 behavior, input validation, and invalid WinINet recovery state.

Final full-suite check:

```powershell
.\.venv-sentinel\Scripts\python.exe -B -m unittest discover -s tests -v
```

Result: **50 tests passed**. `compileall` passed for all changed Python source and test files, `git diff --check` passed, and an editable install completed successfully; `proxy_logging` imported from the installed project environment.

The mitmproxy addon test uses a stub API because mitmproxy is not an application dependency. It verifies the addon's logging decisions but is not a substitute for testing against a deployed mitmproxy release. Pylance syntax validation was unavailable because the Pylance workspace reported no user files; `compileall` was used instead.

## Security and privacy effects

- The default listening surface is now loopback-only for both legacy proxy entry points. Explicit non-loopback binding is still unauthenticated; the warning is not an access control. Use only with a trusted network and suitable firewall policy.
- Routine logs no longer store request paths/query strings. Sensitive header names are redacted; destination host fields remain visible; body contents are omitted unless explicitly enabled. Header-name redaction is a minimization measure, not a guarantee against secrets embedded in nonsensitive headers or bodies.
- Explicit body logging may retain credentials or personal data. It requires a deliberate option and remains capped at 64 KiB per preview.
- Old `proxy_traffic.log`, `detailed_proxy.log`, or `filtered_traffic.log` entries may still contain sensitive information. They were deliberately not deleted or rewritten.
- The 64-connection cap limits resource exhaustion per listener; it does not authenticate or authorize clients.

## Compatibility, dependencies, and limitations

- No third-party dependencies or database migrations were introduced. `proxy_logging` was added to the existing setuptools `py-modules` list so the shared logging helpers are included with the existing proxy module.
- `proxy_server.py` keeps its interactive logging and port prompts; only the unsafe bind default changed. Existing clients using a prior non-loopback default must now explicitly pass `--host`.
- Detailed-proxy body previews and mitmproxy-addon body logs are now opt-in. This intentional default change reduces inadvertent retention while preserving an explicit diagnostic path.
- Real Windows WinINet behavior, corporate policy interactions, and recovery on Windows were not exercised; these tests use the repository's fake backend.
- Live Npcap capture, full Windows packaged builds, remote-proxy authentication, and server-side tenant isolation remain outside Phase 2.

## Exit status and next dependencies

Phase 2 code and regression tests are complete. Continue to Phase 3 only after reviewing the verified full test results and these outstanding platform checks. Phase 3 event normalization, ancestry, network attribution, and correlation can use the current observation contracts, but should not imply authenticated organization tenancy. Authentication, RBAC, remote enrollment, and cross-device isolation remain Phase 4 security architecture work and require a separate threat model and design decision before implementation.
