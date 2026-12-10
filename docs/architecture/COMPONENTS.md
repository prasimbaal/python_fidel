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

## Planned Organization Edition components not yet implemented

| Component | Responsibility | Trust boundary |
|---|---|---|
| `sentinel.server.api` | HTTP validation, dependency wiring, status codes | Internet-facing only with explicit TLS configuration |
| `sentinel.server.auth` | User login, revocable user sessions, device credentials | Never trusts a caller-supplied tenant ID |
| `sentinel.server.permissions` | Role-to-permission policy and authorization checks | Service layer, independent of UI visibility |
| `sentinel.server.services` | Organization, membership, device, ingestion, and audit business rules | Receives verified principal and scoped transaction |
| `sentinel.remote.outbox` | Bounded local queue and idempotent retry | Endpoint-local storage; sensitive payload minimization |

The API, authentication, permission/service layer, outbox, and all desktop integration remain planned. The database foundation is not yet a usable organization service; in particular, no PostgreSQL runtime integration test has been run.
