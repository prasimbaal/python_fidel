# Iteration 3: Phase 3 core event architecture

**Status:** Implemented; automated verification passed
**Database migration:** None
**New runtime dependencies:** None

## Architecture and data model

Collectors continue to emit immutable `Observation` objects. The envelope carries a source and a deterministic observation ID derived from its content and timestamp. `ProcessIdentity` combines PID with process creation time, so PID reuse cannot join distinct process lifetimes. Parent identity is captured only when the reported PID and creation time are available and the candidate parent predates the child. Missing, inaccessible, terminated, reused, or cyclic ancestry stops safely.

`CorrelationService` runs before deterministic rules in `InspectionService`. It keeps bounded in-memory process, connection, event, and pending-packet state per service/tenant. Packet-to-process attribution requires OS-reported process ownership, an exact protocol and local/remote endpoint tuple, and event timestamps within 30 seconds. Packets may be enriched if socket ownership arrives later. Hostname, DNS-name, IP-only, or temporal-proximity matches never attribute a process. Missing or conflicting telemetry remains unattributed.

Findings can carry an `InvestigationContext` with tenant ID, focus process, bounded ancestry, correlation window, timestamps, and allowlisted `EvidenceReference` summaries. Late attribution updates matching in-memory findings and persisted payloads. The UI presents the context and provenance without storing packet payloads or command-line strings in the investigation summary.

## Files changed or created

- `sentinel/models.py` — process identity, observation provenance/ID, evidence, investigation context, and optional finding context.
- `sentinel/correlation.py` — bounded deterministic correlation, ancestry, exact-tuple ownership, pending packet resolution, and context construction.
- `sentinel/collectors/processes.py` — parent identities, temporal validation against child creation time, and socket ownership validation against the current process lifetime.
- `sentinel/collectors/packets.py` — capture/PCAP provenance and packet timestamps.
- `sentinel/collectors/binaries.py`, `sentinel/collectors/proxy.py` — observation source labels.
- `sentinel/rules.py` — accepts normalized connection observations in custom rules.
- `sentinel/service.py` — correlation before rules, finding enrichment, tenant-scoped persistence updates.
- `sentinel/store.py`, `sentinel/tenants.py` — investigation association and backward-compatible round-trip through existing tenant-keyed finding JSON.
- `sentinel/ui/workers.py`, `sentinel/ui/window.py` — connection ingestion and investigation provenance display.
- `tests/test_adapters.py` — identity, PID reuse, permission, termination, and collector provenance.
- `tests/test_correlation.py` — ancestry, exact tuple, stale/ambiguous ownership, missing/delayed telemetry, and evidence association.
- `tests/test_profiles.py` — context serialization, legacy payload compatibility, and tenant isolation.
- `tests/test_ui.py` — investigation context rendering.
- `README.md`, `SENTINEL.md` — run instructions, architecture, limits, and iteration references.

## Persistence, dependencies, and security/privacy

There are no schema changes, destructive migrations, or new dependencies. Investigation context is serialized into the existing tenant-keyed finding JSON payload; legacy findings without a context remain loadable.

Command lines are inspected transiently only for existing derived flags and are not included in observations or investigation evidence. Evidence summaries use per-kind allowlists and omit raw packet payloads and executable paths. Persisted investigation context may contain process names/identities, endpoints, DNS names, timestamps, and provenance. Existing finding observations may contain their previous fields, and exports may include paths and hashes; handle stored and exported host telemetry accordingly.

Correlation is deterministic and independent of AI. Persistent service use still requires an explicit tenant ID, and context association verifies the active tenant. This remains local profile isolation, not authenticated server-side organizational tenancy.

## Validation

- `python -B -m unittest discover -s tests -v` — **65 passed, 7 skipped** (72 tests discovered; Scapy and PyQt6 were unavailable).
- `python -B -m compileall -q sentinel tests` — passed.
- `git diff --check` — passed.

Coverage includes PID reuse between process sampling and socket attribution, reused parent PIDs created after their child, termination during sampling, unrelated/ambiguous endpoints, delayed and missing telemetry, DNS tuple attribution, persistence compatibility, and tenant isolation.

## Limitations

Windows socket ownership and process metadata are subject to permission and process-termination races. The OS does not provide an atomic process-lifetime/socket snapshot; a narrow race remains after identity verification. Access-denied, stale, unavailable, or ambiguous data is left unattributed.

DNS attribution works only when a captured DNS packet's full transport tuple matches a recent socket record. Short-lived or unconnected UDP sockets, NAT/interface address differences, packet loss, capture permissions, and sampling gaps can prevent correlation. Correlation state is bounded and in-memory; it is not a durable event history or a complete process tree.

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

See `SENTINEL.md` and `BUILD_WINDOWS.md` for live capture prerequisites, packaging, and headless workflows.

## Phase 4 plan (not started)

Before full organizational multi-tenancy, define the deployment trust model, identity provider, membership and role model. Then enforce authorization at service and repository boundaries rather than trusting a UI-selected tenant. Audit all tenant-scoped paths, specify retention/deletion/export/backup requirements, and design a tested non-destructive migration strategy. Phase 4 remains unauthorized until Phase 3 results are reported and the user approves it.
