# Iteration 1: Baseline and repository assessment

**Status:** Complete  
**Scope:** Phase 1 from the project brief  
**Implementation changes:** Documentation only  
**Dependencies or migrations:** None

## Objective and method

Establish what is implemented before changing security-sensitive behavior. The review covered the Sentinel Desk modules, legacy proxy entry points, supporting scripts, packaging configuration, documentation, and all test files. The existing suite was run with:

```powershell
.\.venv-sentinel\Scripts\python.exe -B -m unittest discover -s tests -v
```

Result: **38 tests passed**. Tests use local fixtures and fake Windows settings; this does not establish that live Windows proxy integration, packet capture, or an executable build works in the current environment.

## Architecture and current functionality

The application is a Windows-oriented PyQt6 desktop with dependency-light models and an `InspectionService` that sends observations through a declarative `RuleEngine` into bounded in-memory findings. Process, binary, packet, and proxy adapters live under `sentinel/collectors/`; `sentinel/ui/workers.py` runs collection and inspection outside the GUI thread. The UI and orchestration are primarily in `sentinel/ui/window.py`.

Implemented functionality includes:

- Process and socket inventory, selected process heuristics, and background executable inspection. Binary inspection hashes files and checks PE headers and, on Windows, Authenticode signatures.
- Passive packet decoding and bounded PCAP import; packet payloads are reduced to selected metadata rather than retained as raw observations.
- Twelve built-in deterministic rules, custom JSON rules, settings, exclusions, and bounded finding aggregation.
- Local SQLite organization profiles, tenant-scoped findings/settings/session history, and per-user Windows proxy configuration with a recovery journal.
- A loopback companion proxy integrated with the Sentinel observation pipeline.
- A PyQt6 desktop, demo mode, command-line scan/import entry points, and Windows packaging scripts.
- Separate legacy command-line proxies that share the standard-library `proxy_common.py` implementation. `logger_addon.py` is a separate mitmproxy addon; the small socket and image scripts are not part of Sentinel Desk.

## Gaps against the product direction

- Organization profiles are local records in one Windows user's database. There is no server tenancy, user authentication, RBAC, remote device enrollment/management, fleet-wide policy, or cross-device synchronization.
- AI is deliberately deferred: `DeferredAIReviewer.review` raises `NotImplementedError`; no provider integration or inference is implemented.
- Separate Simple/Professional modes, normalized investigation context, process ancestry beyond a parent name, network-to-process attribution, event correlation, and ATT&CK mapping are not implemented.
- Packet inspection is passive and packet-oriented; it does not reconstruct streams or decrypt TLS. The application does not implement automatic blocking, process termination, quarantine, or external reputation feeds.
- Local tenant labels do not establish an authorization or isolation boundary. The database and exported reports are local data, not a remotely secured tenant service.

These are confirmed scope gaps, not claims that the current application is malfunctioning. The existing docs, especially [SENTINEL.md](../SENTINEL.md) and [BUILD_WINDOWS.md](../BUILD_WINDOWS.md), already describe several of these limitations.

## Security and reliability findings for later phases

The following are assessment findings and follow-up priorities. **No security-sensitive code changes were made in this iteration.**

| Priority | Finding | Evidence and impact | Phase 2 direction |
|---|---|---|---|
| High | Legacy proxy listeners are unauthenticated and may bind to all interfaces. | `proxy_server.py` defaults to `0.0.0.0`; `details_proxy.py` accepts `--host 0.0.0.0`. Both use `ThreadingHTTPServer` through `proxy_common.py`. A reachable listener can be used by other clients as a forward proxy. The Sentinel companion proxy instead binds to `127.0.0.1`. | Review safe bind defaults, explicit exposure warnings, and access controls before enabling network exposure. |
| High | Detailed proxy logging can persist sensitive HTTP content. | `details_proxy.py` writes request headers and bounded body previews; the shared proxy supplies Authorization/Cookie headers and body bytes to its detail callback. The legacy `logger_addon.py` also logs request headers and bodies. This can persist credentials, tokens, or personal data. | Define a redaction/minimization policy and add regression tests for sensitive headers and bodies before changing logging behavior. |
| Medium | Proxy concurrency and tunnel lifetime are not globally bounded. | `ThreadingHTTPServer` creates request threads without an application-level connection cap. CONNECT tunnels intentionally have no short idle timeout. A large number of slow or idle clients can consume threads and sockets. | Evaluate bounded admission and lifecycle limits while preserving legitimate long-lived tunnel behavior. |
| Medium | Organization tenancy is not a security boundary. | `sentinel/tenants.py` scopes SQLite queries by tenant ID but has no user identity or authorization layer. `BUILD_WINDOWS.md` states profiles share one Windows account and do not provide authenticated server tenancy. | Keep the local profile feature distinct from any future authenticated organization service; design authorization and isolation before remote tenancy. |
| Medium | Windows and packaged runtime paths have only partial automated coverage. | The proxy settings tests use a fake backend; packaging tests check selected build safeguards but do not build/run the Windows executable. Live capture also depends on Npcap and is not exercised by these tests. | Add platform-specific integration/build checks as part of the relevant implementation and release iterations. |

These priorities are preliminary engineering triage, not a claim that the repository has undergone a formal penetration test.

## Existing tests and regression boundaries

The 38 passing tests cover rule validation/evaluation, aggregation, settings, binary hashing/cache behavior, packet decoding and PCAP limits, proxy HTTP routing/metadata, local tenant scoping, fake-backend Windows proxy lease/recovery behavior, UI rendering/worker shutdown, and selected packaging checks.

Important unverified areas include real WinINet behavior and policy interaction, Windows proxy restoration under external changes, live Npcap capture, actual PyInstaller output/startup on a clean Windows machine, load limits for concurrent proxy clients, and sensitive-data behavior in the legacy detailed logs.

## Incremental implementation plan

1. **Phase 2 — Security stabilization:** first address the proxy exposure and sensitive logging findings with focused regression tests; assess bounded connection/tunnel behavior and Windows integration without changing unrelated functionality.
2. **Phase 3 — Core event architecture:** introduce only the event context, attribution, and correlation changes justified by concrete requirements and compatibility needs.
3. **Phase 4 — Multi-tenant architecture:** treat authentication, authorization, remote tenancy, enrollment, and isolation as a separate security-sensitive design/implementation milestone; preserve local Personal behavior.
4. **Phases 5–8:** edition/UI modes, AI foundation and workflows, then production readiness and packaging, with feature status kept explicit.

Each subsequent implementation iteration should update its own engineering record with objective, scope, implementation, tests, security/privacy implications, dependency changes, migration/backward-compatibility effects, and known limitations. Do not describe planned work as implemented.
