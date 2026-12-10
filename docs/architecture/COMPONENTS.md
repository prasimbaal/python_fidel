# Component relationships

## Implemented

- `sentinel/collectors/` produces normalized observations for process, binary, packet, and proxy activity.
- `sentinel/models.py` defines observations, findings, process identity, and investigation evidence.
- `sentinel/service.py`, `sentinel/rules.py`, and `sentinel/correlation.py` perform local deterministic analysis.
- `sentinel/store.py` bounds in-memory findings and exports.
- `sentinel/tenants.py` stores local tenant profiles and tenant-scoped history in SQLite; it is not an authenticated backend.
- `sentinel/ui/` hosts the PyQt6 desktop and background workers.

## Planned Organization Edition components

| Component | Responsibility | Trust boundary |
|---|---|---|
| `sentinel.server.api` | HTTP validation, dependency wiring, status codes | Internet-facing only with explicit TLS configuration |
| `sentinel.server.auth` | User login, revocable user sessions, device credentials | Never trusts a caller-supplied tenant ID |
| `sentinel.server.permissions` | Role-to-permission policy and authorization checks | Service layer, independent of UI visibility |
| `sentinel.server.services` | Organization, membership, device, ingestion, and audit business rules | Receives verified principal and scoped transaction |
| `sentinel.server.database` | SQLAlchemy sessions, migrations, tenant context, RLS | PostgreSQL role must not bypass RLS |
| `sentinel.remote.outbox` | Bounded local queue and idempotent retry | Endpoint-local storage; sensitive payload minimization |

These are planned module boundaries; no server package currently exists. Do not present them as implemented until code and tests exist.
