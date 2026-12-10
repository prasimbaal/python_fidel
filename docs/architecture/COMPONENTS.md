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
- `sentinel/server/migrations/` contains the organization schema, exact-credential RLS lookup policies, composite device-ownership constraints, and append-only audit-row trigger.
- `sentinel/server/auth.py` implements Argon2id password checks, throttled login, and expiring hashed bearer sessions.
- `sentinel/server/permissions.py` maps membership roles to service permissions.
- `sentinel/server/services.py` implements first-owner bootstrap, invitations, membership and device management, owner protections, and audit writes.
- `sentinel/server/devices.py` authenticates independent device credentials and validates/batches idempotent observation uploads.
- `sentinel/server/api.py` exposes bounded user and device routes; `sentinel/server/bootstrap.py` provides one-time interactive owner setup.

## Planned Organization Edition components not yet implemented

| Component | Responsibility | Trust boundary |
|---|---|---|
| `sentinel.remote.outbox` | Durable local queue and retry across offline periods | Endpoint-local storage; sensitive payload minimization |
| Desktop organization integration | Configure server, enroll devices, and drain the outbox over TLS | Optional remote connection; Personal Edition remains local |

The API now covers user authentication/membership and device enrollment/revocation/heartbeat/event ingestion. The service is not production-ready: no PostgreSQL runtime integration test has been run, and local outbox/desktop integration remain planned.
