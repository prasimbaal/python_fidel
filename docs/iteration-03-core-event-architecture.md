# Iteration 3: Phase 3 core event architecture

**Status:** Partially implemented; process identity and collector provenance bundle complete
**Database migration:** None
**New runtime dependencies:** None

## Bundle 1: process identity and collector provenance

`ProcessIdentity` combines PID with process creation time, so PID reuse creates a different process identity. `ProcessCollector` captures parent PID and stable parent identity only when the parent snapshot is available, matches the reported parent PID, and predates the child. This prevents a reused PID that now belongs to a later-created process from being treated as the child's ancestor. Parent termination, permission restrictions, and incomplete data remain non-fatal and do not produce a PID-only ancestry link.

Collectors now attach source provenance to observations. Packet captures use their collection timestamp, and PCAP observations use the recorded packet time; invalid PCAP times are not replaced with the current time. Socket ownership is matched to the process identity observed in the process sample and rechecked against the current process creation time. A mismatch or inaccessible process remains unattributed.

Command-line text continues to be inspected only transiently for existing derived flags and is not included in persisted process observations.

## Files changed in this bundle

- `sentinel/models.py` — stable `ProcessIdentity`, source-aware observations, and deterministic observation IDs.
- `sentinel/collectors/processes.py` — stable process and parent identities, temporal parent validation, and verified socket ownership.
- `sentinel/collectors/packets.py`, `sentinel/collectors/binaries.py`, `sentinel/collectors/proxy.py` — observation source labels and packet timestamps.
- `tests/test_adapters.py` — process/parent PID reuse, termination, permission, and provenance coverage.
- `README.md`, `SENTINEL.md` — iteration reference and current identity/collector behavior.

## Validation

- `.\.venv-sentinel\Scripts\python.exe -B -m unittest tests.test_adapters -v` — **10 tests passed**.
- No database schema changes or dependency additions.

## Remaining Phase 3 work

The deterministic correlation engine, finding association and persistence, tenant-context verification, investigation UI, and their tests are pending in subsequent bundles. Phase 3 is not yet complete; Phase 4 has not started.
