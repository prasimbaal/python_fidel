# Iteration 3: Phase 3 core event architecture

**Status:** Implemented; automated verification passed
**Database migration:** None
**New runtime dependencies:** None

## Architecture and data model

Collectors continue to emit immutable `Observation` objects. The envelope now also carries its source and a deterministic observation ID derived from its content and timestamp. `ProcessIdentity` combines PID with process creation time, preventing PID reuse from joining distinct process lifetimes. Process observations include the captured parent identity when available; a candidate parent created after its child is rejected as a reused PID. Ancestry stops safely when a parent is missing, inaccessible, terminated, reused, or cyclic.

`CorrelationService` runs before deterministic rules in `InspectionService`. It keeps bounded in-memory process, connection, event, and pending-packet state per service/tenant. Packet-to-process attribution requires a unique OS-reported process identity, an exact protocol and local/remote endpoint tuple, and event timestamps within 30 seconds. When packet capture arrives before socket ownership, the packet may be enriched later. Hostname, DNS-name, or IP-only matches are never enough to infer ownership. Missing or conflicting telemetry remains unattributed.

Findings can carry an `InvestigationContext` with tenant ID, focus process, bounded ancestry, correlation window, timestamps, and allowlisted `EvidenceReference` summaries. Late attribution updates matching in-memory findings and their persisted payloads. The UI presents this context and provenance without storing packet payloads or command-line strings in it.

## Files changed or created

- `sentinel/models.py` — process identity, observation provenance/ID, evidence, investigation context, and optional finding context.
- `sentinel/correlation.py` — bounded deterministic correlation, ancestry, exact-tuple ownership, pending packet resolution, and context construction.
- `sentinel/collectors/processes.py` — parent process identity and socket ownership mapping; rejects temporally inconsistent parent PIDs and rechecks process creation time before socket attribution.
- `sentinel/collectors/packets.py` — packet source labels and capture/PCAP timestamps.
- `sentinel/collectors/binaries.py`, `sentinel/collectors/proxy.py` — observation source labels.
- `sentinel/rules.py` — accepts normalized connection observations in custom rules.
- `sentinel/service.py` — correlation before rules, finding enrichment, tenant-scoped persistence updates.
- `sentinel/store.py`, `sentinel/tenants.py` — association and round-trip of investigation context in existing finding JSON; rejects tenant-mismatched context and loads legacy payloads.
- `sentinel/ui/workers.py`, `sentinel/ui/window.py` — connection ingestion and investigation provenance presentation.
- `tests/test_correlation.py` — stable identity, PID reuse, ancestry, exact tuple, missing/out-of-order telemetry, unrelated events, and evidence association.
- `tests/test_adapters.py` — process/socket identity, PID reuse, permissions, termination, command-line privacy, and collector behavior.
- `tests/test_profiles.py` — context serialization, legacy payload compatibility, and tenant isolation.
- `tests/test_ui.py` — investigation context rendering.
- `SENTINEL.md`, `README.md` — architecture, limitations, setup, run commands, and iteration references.

## Persistence, dependencies, and security/privacy

There are no schema changes, destructive migrations, or data conversion steps. Investigation context is serialized into the existing tenant-keyed finding JSON payload; legacy findings without a context still load. No dependency was added.

Process command lines are inspected transiently only to derive existing detection flags and are not included in observations or investigation evidence. Evidence summaries use per-kind allowlists and omit raw packet payloads and executable paths. Persisted investigation context can include process names/identities, network endpoints, DNS names, timestamps, and provenance; ordinary finding observations retain their existing fields. Exported reports can include existing finding data such as executable paths and hashes. Store and export locations should be handled as sensitive host telemetry.

Correlation is deterministic and independent of AI. Persistent service use still requires an explicit tenant ID; contexts are checked against the current tenant before association. This is local profile isolation, not authenticated server-side organizational tenancy.

## Validation

Executed after the final implementation changes:

- `.\.venv-sentinel\Scripts\python.exe -B -m unittest discover -s tests -v` — **71 tests passed**.
- `.\.venv-sentinel\Scripts\python.exe -B -m compileall -q sentinel tests` — passed.
- `git diff --check` — passed.

The test suite includes PID reuse between process sampling and socket attribution, reused parent PIDs created after their child, parent termination during sampling, ambiguous and unrelated endpoints, missing and delayed telemetry, DNS tuple attribution, legacy finding loading, and cross-tenant context rejection.

## Limitations and remaining risks

Windows socket ownership and process metadata are subject to permission restrictions and process termination races. Socket ownership is verified against process creation time immediately after the OS socket snapshot, but the OS APIs do not provide an atomic process-lifetime/socket snapshot; a very narrow race cannot be eliminated. Access-denied, unavailable, ambiguous, or stale data is left unattributed.

DNS attribution works only when a captured DNS packet's full transport tuple matches a recent socket record. Short-lived or unconnected UDP sockets, NAT/interface address differences, packet loss, capture permissions, and sampling gaps can prevent correlation. The design intentionally prefers missing attribution over a potentially false association. Correlation state is bounded and in-memory; it is not a durable event history or a complete process tree.

## How to run Sentinel Desk

From the repository root in PowerShell:

```powershell
python -m venv .venv-sentinel
.\.venv-sentinel\Scripts\python.exe -m pip install -e .
.\.venv-sentinel\Scripts\python.exe -m sentinel
```

For a synthetic preview without starting collectors:

```powershell
.\.venv-sentinel\Scripts\python.exe -m sentinel --demo
```

For build/package setup, live capture prerequisites, proxy behavior, headless scans, and test commands, see `SENTINEL.md` and `BUILD_WINDOWS.md`.

## Next dependency: Phase 4 plan (not started)

Phase 4 should evolve local organization profiles into full organizational multi-tenancy without weakening the current tenant-keyed storage boundary:

1. Define the deployment and trust model first: local desktop versus shared service, identity provider, organization membership, roles, and tenant lifecycle.
2. Establish authenticated principals and authorization checks at each service/repository boundary; never trust a UI-selected tenant ID as authorization.
3. Inventory and test tenant scoping for every read/write path, including settings, findings, sessions, exports, evidence, and background tasks; add adversarial cross-tenant tests.
4. Specify retention, deletion, backup/restore, audit logging, and tenant export/import behavior before changing persistence.
5. Design a non-destructive migration/upgrade strategy and validate it against copied databases before rollout; preserve existing local profiles and provide rollback.
6. Only after the trust model and migration review, implement changes incrementally with documentation, focused tests, and a full regression run.

No Phase 4 code or database changes have been started.
