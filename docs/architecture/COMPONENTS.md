# Component relationships

## Implemented

- `sentinel/collectors/` produces normalized observations for process, binary, packet, and proxy activity.
- `sentinel/models.py` defines observations, findings, process identity, and investigation evidence.
- `sentinel/service.py`, `sentinel/rules.py`, and `sentinel/correlation.py` perform local deterministic analysis.
- `sentinel/store.py` bounds in-memory findings and exports.
- `sentinel/tenants.py` stores local tenant profiles and tenant-scoped history in SQLite; it is not an authenticated backend.
- `sentinel/ui/` hosts the PyQt6 desktop and background workers.
- `sentinel/server/models.py` defines the separate organization-server persistence schema.
- `sentinel/server/database.py` requires PostgreSQL for server use and records transaction-local identity/organization scope for RLS.
- `sentinel/server/migrations/` contains the initial organization schema, RLS policies, composite device-ownership constraints, and append-only audit-row trigger.
- `sentinel/server/auth.py` implements Argon2id password checks, throttled login, and expiring hashed bearer sessions.
- `sentinel/server/permissions.py` maps membership roles to service permissions.
- `sentinel/server/services.py` implements first-owner bootstrap, invitations, membership listing/changes, owner protections, and audit writes.
- `sentinel/server/api.py` exposes bounded HTTP authentication and membership routes; `sentinel/server/bootstrap.py` provides one-time interactive owner setup.

## Planned Organization Edition components not yet implemented

| Component | Responsibility | Trust boundary |
|---|---|---|
| `sentinel.remote.outbox` | Bounded local queue and idempotent retry | Endpoint-local storage; sensitive payload minimization |
| Device API/services | Enrollment, credential rotation/revocation, heartbeat, event ingestion | Device identity is distinct from user sessions |

The API currently covers user authentication and membership administration only. The service is not production-ready: no PostgreSQL runtime integration test has been run, and the device/outbox/desktop portions remain planned.
